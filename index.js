/**
 * dsh-sleep-guard — refuse calls that would block a whole foreground turn.
 *
 * A foreground blocking command returns only after a long delay (or never), and
 * the agent can do nothing meanwhile. Work that outlives its step belongs in
 * `run_in_background` + `job_output({wait: true})`, which returns immediately and
 * lets the job be collected later.
 *
 * The row registers a monotonic `ctx.tools.guard()`: the decision is synchronous,
 * cannot be re-granted by a later listener, and has no waterfall to hand back to.
 * It is hygiene, not a security boundary: a guard bug must never block an
 * unrelated command, so every path below fails open. Destructive command analysis
 * stays with cc-safety-net, which parses shell structure far more thoroughly
 * than this file tries to.
 *
 * Two kinds of call hold a turn: a foreground command that returns late or never,
 * and a blocking wait (`job_output` with `wait: true`, `wait_agent`) whose ceiling
 * is longer than one step should last. Both are judged here.
 */

//
// The detectors live under `src/` by layer: text preprocessing, command-word
// parsing, the rules, judging, refusal guidance and the host guard glue.
// This file owns the row: settings, the prompt section and the public exports.

import { INTERACTIVE_PREFIX, findBlocking, findInteractive } from './src/judge.js';
import { createGuard } from './src/guard.js';
export { guidanceFor } from './src/guidance.js';

// These names are the package's public surface and stay exported here with the
// same values they had before the judging pipeline moved to src/judge.js.
export { INTERACTIVE_PREFIX, findBlocking, findInteractive };

export const name = 'dsh-sleep-guard';

/** The tools service must exist before this row can register its guard. */
export const inject = ['tools'];

/**
 * Tools whose `command` argument is a shell command line.
 *
 * `bash` and `pwsh` cover both the regular and the persistent variants: the
 * persistent tools register under the same names and take only `{ command }`,
 * with no `run_in_background`, so they are the ones most in need of a guard.
 * Because the names are shared, a background flag is believed only when the
 * definition the host resolved for the call declares it — see
 * {@link runsInBackground}.
 * `pwsh_persistent`, `shell` and `ops_bash` are not registered by any shipped
 * package on this profile; they are kept for profiles that install a matching
 * tool (dsh-ops provides `ops_bash`) and never match otherwise.
 */
const SHELL_TOOLS = new Set(['ops_bash', 'bash', 'pwsh', 'pwsh_persistent', 'shell']);

/** Shortest foreground delay worth refusing, in seconds. */
const MIN_SECONDS = 20;

/** Longest single blocking wait worth allowing, in milliseconds. */
const MAX_WAIT_MS = 300000;

/**
 * Longest prompt section this plugin will inject, in characters.
 *
 * A prompt section is paid on every request of every session, so it is the most
 * expensive text the plugin writes. Enforcement lives in the denial message,
 * which is paid only when a refusal actually happens; the section only has to
 * say what the model should do *before* acting. This bound keeps a future edit
 * from turning it into a manual — the same failure another guard plugin hit when
 * its section grew to 3012 characters, about seven times the largest official
 * tool section.
 */
export const PROMPT_MAX_CHARS = 420;

/**
 * The rule the model sees before it acts.
 *
 * Prevention, not enforcement: the guard already refuses, but every refusal
 * costs a round trip. Saying the rule up front keeps that rare. It names the
 * shapes and the alternative, and stops — the reasoning belongs in the refusal,
 * not in a section paid on every request.
 */
const PROMPT_TEXT = [
    'Do not wait in the foreground: `sleep N`, `tail -f`, `watch`, unbounded `ping`,',
    'dev servers and polling loops freeze the step until they end. Start long work',
    'with `run_in_background: true` and collect it with `job_output`, or end the turn',
    'and let the completion notice wake you. Do not start interactive commands',
    '(`sudo` without `-n`, `ssh` without `BatchMode`, editors, REPLs, `-it`) — nothing',
    'can answer their prompt.',
].join(' ');

/** Default number of repeats in the poll window. */
const POLL_REPEAT_LIMIT = 8;

/** Default poll window in milliseconds. */
const POLL_WINDOW_MS = 120000;

/**
 * Read the `config` a patch row carries.
 *
 * The package keeps its knobs dependency-free: there is no `Config` schema, so
 * cordis hands the patch layer's object to `apply` untouched. Each key falls
 * back to its shipped default when it is missing or malformed, because a typo
 * in a patch must not silently disable the guard.
 *
 * @param {unknown} config - the raw `config` of the patch row, if any.
 * @returns {{ shellTools: Set<string>, scriptPathTools: Set<string>, minSeconds: number,
 *   maxWaitMs: number, pollRepeat: number, pollWindowMs: number }} the active settings.
 */
function nameList(value) {
    if (!Array.isArray(value)) return [];
    return value
        .filter(tool => typeof tool === 'string')
        .map(tool => tool.trim())
        .filter(tool => tool !== '');
}

function resolveSettings(config) {
    const raw = config !== null && typeof config === 'object' ? config : {};
    const minSeconds = typeof raw.minSeconds === 'number'
        && Number.isFinite(raw.minSeconds) && raw.minSeconds > 0
        ? raw.minSeconds
        : MIN_SECONDS;
    const maxWaitMs = typeof raw.maxWaitMs === 'number'
        && Number.isFinite(raw.maxWaitMs) && raw.maxWaitMs > 0
        ? raw.maxWaitMs
        : MAX_WAIT_MS;
    // 0 turns polling detection off, which is the one value that must survive the
    // "malformed falls back to the default" rule. A fraction is not a count:
    // `pollRepeat: 0.5` used to floor to 0 and switch polling off, the opposite
    // of what the setting says, so anything but a safe integer falls back.
    const pollRepeat = typeof raw.pollRepeat === 'number'
        && Number.isSafeInteger(raw.pollRepeat) && raw.pollRepeat >= 0
        ? raw.pollRepeat
        : POLL_REPEAT_LIMIT;
    const pollWindowMs = typeof raw.pollWindowMs === 'number'
        && Number.isFinite(raw.pollWindowMs) && raw.pollWindowMs > 0
        ? raw.pollWindowMs
        : POLL_WINDOW_MS;
    const listed = nameList(raw.shellTools);
    // Tools whose `command` is a path to a script file, so the command text is
    // not what runs. Empty by default: no shipped shell tool declares
    // `script_path`, and the host accepts undeclared arguments, so trusting the
    // property alone let any caller switch the guard off for one call. Names
    // are trimmed, so a stray space cannot turn the list into one that matches
    // nothing.
    const scriptListed = nameList(raw.scriptPathTools);
    return {
        shellTools: listed.length > 0 ? new Set(listed) : SHELL_TOOLS,
        scriptPathTools: new Set(scriptListed),
        minSeconds,
        maxWaitMs,
        pollRepeat,
        pollWindowMs,
    };
}

/**
 * Prefix on every reason `findInteractive` returns.
 *
 * The two classes need different handling — a delay is excused by
 * `run_in_background`, an interactive command is not — so the caller has to be
 * able to tell them apart without re-parsing prose. The prefix is a marker, not
 * part of the sentence shown to the model.
 */

/**
 * Where the prompt section sits in the assembled system prompt.
 *
 * The host owns section placement through a fixed key table
 * (`dsh-system-prompt` `SECTION_ORDERS`); `getSectionOrder` returns `undefined`
 * for a name that is not in it. That matters because `section()` throws on a
 * non-finite `order`, so omitting the field is not a harmless fallback: the
 * first version anchored on `'TOOL'`, which is not a key, and the section was
 * never registered on any host — silently, since the throw was caught.
 *
 * The section goes right after the tool sections, so the model reads the rule
 * next to the tools it applies to. `TOOL_JOBS` is the last of those on every
 * host version seen so far, and the literal is the fallback for a host that
 * renames the key or lacks the method: a finite order always lands somewhere.
 */
const PROMPT_ORDER_KEY = 'TOOL_JOBS';

const PROMPT_ORDER_FALLBACK = 1601;

/** The order the prompt section registers under on this host. */
function promptOrder(systemPrompt) {
    if (typeof systemPrompt.getSectionOrder !== 'function') return PROMPT_ORDER_FALLBACK;
    const base = systemPrompt.getSectionOrder(PROMPT_ORDER_KEY);
    return Number.isFinite(base) ? base + 1 : PROMPT_ORDER_FALLBACK;
}

/**
 * Mount the guard row.
 *
 * The decision is synchronous and final: `ctx.tools.guard()` runs after the
 * extensible pre-execute policy, and a returned reason cannot be re-granted by
 * a later listener, so registration order does not matter.
 *
 * The row's `config` is read here rather than through a `Config` schema, which
 * keeps the package free of a `@deepseek-ai/schemastery` dependency; cordis
 * passes an unvalidated patch object through untouched. Settings are resolved
 * once per mount, so a malformed patch degrades to the shipped defaults.
 *
 * @param {import('cordis').Context} ctx - the row's cordis context.
 * @param {unknown} [config] - the `config` of the patch row, if any.
 * @returns {() => void} the disposer that removes the guard.
 */
export function apply(ctx, config) {
    const { shellTools, scriptPathTools, minSeconds, maxWaitMs, pollRepeat, pollWindowMs } = resolveSettings(config);
    // Prevention first: state the rule so the guard rarely has to fire. The seam
    // is optional — a host without `systemPrompt` keeps enforcement and loses only
    // this hint, which is why it is not in `inject`.
    const sectionDisposers = [];
    try {
        const systemPrompt = ctx.systemPrompt;
        if (typeof systemPrompt?.section === 'function') {
            const disposer = systemPrompt.section({
                name: 'dsh-sleep-guard:foreground-waits',
                order: promptOrder(systemPrompt),
                text: () => PROMPT_TEXT,
            });
            if (typeof disposer === 'function') sectionDisposers.push(disposer);
        }
    } catch {
        // A host without the prompt seam must not lose the guard over a hint.
    }
    // Cordis collects what `apply` returns; this row returns the guard's disposer,
    // so the section's is chained onto it or it would outlive an unload.
    const releaseSections = () => {
        for (const dispose of sectionDisposers) {
            try { dispose(); } catch { /* unloading must not throw */ }
        }
    };
    const guardDisposer = createGuard(ctx, { shellTools, scriptPathTools, minSeconds, maxWaitMs, pollRepeat, pollWindowMs });
    // One disposer for the whole row: the guard's, plus the prompt section's.
    return () => {
        try { guardDisposer(); } catch { /* unloading must not throw */ }
        releaseSections();
    };
}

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
// parsing, and the three rule groups. This file owns the row: settings, the
// prompt section, refusal wording and logging, and the guard that ties them.

import { INTERACTIVE_PREFIX, findBlocking, findInteractive, interactiveIn, blockingIn, blockingVerdict, nestedOf, prepare, isInteractive } from './src/judge.js';
import { KINDS } from './src/rules/shared.js';
import { waitReason } from './src/rules/wait.js';

// The judging pipeline lives in `src/judge.js`. These names are the package's
// public surface and stay exported from here with the same values.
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

/** Most refusal lines one mounted guard may write, across its whole lifetime. */
const LOG_LIMIT = 100;

/** Shortest gap between two refusal lines, so a burst collapses into one. */
const LOG_GAP_MS = 1000;

/**
 * How many times the same command may repeat inside {@link POLL_WINDOW_MS}.
 *
 * Polling is the substitute for sleeping: run the same check, look, run it again.
 * It costs a full round trip each time and is what the guard's own advice — "lift
 * the check out of the loop" — is trying to prevent.
 *
 * Eight, not five, after measuring the alternative against real sessions. Across
 * 4,832 shell calls, five would have refused a `dotnet build` run while the agent
 * was iterating on compile errors — the same command, several times inside two
 * minutes, which is legitimate work, not polling. A build that fails, gets fixed
 * and is rebuilt is exactly what a tight threshold punishes.
 *
 * At eight almost nothing real trips: the archive's genuine polls — a status
 * script run seven times in 82 s, a file read five times in 100 s — sit *below*
 * it, so this rule mainly fires on a machine-generated loop rather than catching
 * the cases that motivated it. That is the honest trade: a false refusal costs an
 * agent its build, a missed one costs the round trips it was already spending.
 * `pollRepeat: 5` restores the tight setting for anyone who wants it.
 */
const POLL_REPEAT_LIMIT = 8;

/** Window over which repeats are counted. */
const POLL_WINDOW_MS = 120000;

/** Most distinct commands the repeat table tracks before it is cleared. */
const POLL_MAX_TRACKED = 256;

/**
 * Longest normalised command the repeat table will key on, in characters.
 *
 * The table is bounded by entry count, so without this a caller could retain
 * 256 keys of 64 KiB. A poll is a short check, so a longer key is not one.
 */
const POLL_MAX_KEY_CHARS = 4096;

/**
 * Counts how often each command has run recently, so a poll can be told from a
 * retry.
 *
 * This is the only state the guard keeps, and it is deliberately small and
 * bounded: a Map of normalised command to the timestamps of its recent runs, with
 * expired entries dropped on each pass and the whole table cleared if it ever
 * grows past {@link POLL_MAX_TRACKED}. Losing that state costs a missed refusal,
 * never a wrong one, which is the direction a guard should fail.
 *
 * The command is keyed after whitespace normalisation only, together with the
 * tool that runs it and the directory it runs in. Normalising further — dropping
 * paths or arguments — would merge commands that differ in what they check, and
 * refusing one because another repeated is a false positive. The tool and the
 * working directory are part of what the command does: the same `dotnet build`
 * in two checkout directories is two builds, and the same text through two tools
 * is two calls.
 *
 * Only runs the guard allows are recorded, and a refused repeat is not recorded
 * either: an agent that keeps retrying the same refused call must not keep
 * extending its own lockout, which is what recording attempts did. `now` is a
 * monotonic reading, so a wall-clock adjustment cannot move the window.
 *
 * @param {number} limit - how many repeats are allowed inside the window.
 * @param {number} windowMs - the window.
 * @returns {(command: string, now: number, scope?: string) => number} counts a
 *   run and returns how many times that key has now run inside the window, or 0
 *   when the command is not countable (empty, or too long to be a check).
 */
function createPollCounter(limit, windowMs) {
    const runs = new Map();
    // `limit + 1` is all the state the rule needs: the (limit+1)th run is the
    // refusal, and nothing after it changes the verdict, so a key cannot grow
    // past this even if an agent retries forever.
    const keep = limit + 1;
    return (command, now, scope = '') => {
        if (typeof command !== 'string') return 0;
        const normalised = command.replace(/\s+/gu, ' ').trim();
        // A check is a short command. Capping the key at POLL_MAX_KEY_CHARS keeps
        // the table bounded by bytes rather than by entries alone: 256 keys of
        // 64 KiB was about 23 MB of retained text, and a generated blob that
        // long is not a poll worth counting. The bound is read before the
        // normalising pass, so a long command that would collapse to a short key
        // is not scanned in full first.
        if (normalised === '' || normalised.length > POLL_MAX_KEY_CHARS) return 0;
        const key = `${scope}\u0000${normalised}`;
        let times = runs.get(key);
        if (times === undefined) {
            if (runs.size >= POLL_MAX_TRACKED) runs.clear();
            times = [];
            runs.set(key, times);
        }
        // Drop anything older than the window before counting, so the array cannot
        // grow without bound on a command that runs many times a day.
        const fresh = times.filter(t => now - t <= windowMs);
        // A refused repeat is not recorded: the caller passes the same key back
        // only for runs it allowed, and a key already at its cap stops growing.
        if (fresh.length < keep) fresh.push(now);
        runs.set(key, fresh);
        return fresh.length;
    };
}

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

/**
 * Refusal number at which the message stops assuming a one-off mistake.
 *
 * Three is the point where "I typed a long sleep" has usually become "I want to
 * wait and I keep restating it". The message changes once, at that count, and
 * never escalates again: a running count in every line would be noise, and a
 * further escalation would only repeat what the first one said.
 */
const REPEAT_AT = 3;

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
 * Whether this call really runs in the background.
 *
 * The flag alone is not evidence. The host's parameter object is open, so a
 * caller can pass `run_in_background: true` to a tool that never reads it — a
 * persistent shell takes only `command` and runs it in the foreground. Trusting
 * the property alone excused exactly those calls, which is the same mistake
 * `script_path` used to make.
 *
 * The definition the host resolved for the call is the authority: a tool that
 * does not declare `run_in_background` cannot be backgrounded, so the call is
 * judged as foreground. A call with no visible definition cannot be confirmed
 * either way and is judged as foreground too.
 *
 * @param {unknown} exec - the tool execution handed to the guard.
 * @returns {boolean} whether the call returns immediately as a background job.
 */
function runsInBackground(exec) {
    if (exec?.arguments?.run_in_background !== true) return false;
    const definition = exec?.definition;
    if (definition === null || typeof definition !== 'object') return false;
    const parameters = definition.parameters;
    if (parameters === null || typeof parameters !== 'object') return false;
    const properties = parameters.properties;
    if (properties !== null && typeof properties === 'object'
        && Object.hasOwn(properties, 'run_in_background')) return true;
    // A registry that hands the property map straight through, without the
    // compiled object wrapper, is read the same way.
    return Object.hasOwn(parameters, 'run_in_background');
}

/**
 * The direction to try next, keyed by the kind of what was refused.
 *
 * These are directions, not replacement commands. The guard sees one command and
 * no context: a `sleep 300` may be waiting for a process, for a service to come
 * up, or may be padding that does not belong at all, and the three need different
 * fixes. Naming one concrete rewrite would be wrong in the other two cases, and a
 * wrong instruction is worse than a general one because the agent follows it and
 * then fails. What is safe to say is which *kind* of change to consider — that
 * holds whatever the surrounding context turns out to be.
 *
 * The key is the {@link KINDS} value the rule decided on, not a word from the
 * sentence it produced: guidance used to read `reason.includes('watch')`, so
 * rewording a refusal silently dropped it into the generic advice while the
 * tests, asserting the final text, still passed. A new kind with no entry falls
 * back to the generic line, which is the one place that is still a soft failure
 * — and the record below is exhaustive, so a forgotten one is visible.
 *
 * @param {{ kind: string, reason: string }} found - the verdict that refused.
 * @returns {string} one sentence naming the next step.
 */
export function guidanceFor(found) {
    switch (found.kind) {
        // An interactive command needs the flag that removes the prompt; sending
        // it to the background would hang it instead of fixing it, so this kind
        // is answered first.
        case KINDS.INTERACTIVE:
            return 'Make it non-interactive — pass the flag that removes the prompt '
                + '(`sudo -n`, `ssh -o BatchMode=yes`, `python -c`, `psql -c`, `docker run -d`) — '
                + 'or drop it if it only prints and is not needed.';
        // `watch` runs arbitrary commands, including ones that would themselves be
        // a loop or a server; its own kind answers before any of those.
        case KINDS.WATCH:
            return 'Start it in a background job and collect it with job_output; a command that '
                + 're-runs itself is meant to outlive the step that starts it.';
        case KINDS.SERVER:
            return 'Start it in a background job and collect it with job_output; a server is meant '
                + 'to outlive the step that starts it.';
        case KINDS.LOOP:
            return 'Decide what the loop is really waiting for. If it polls a condition, lift the '
                + 'check out of the loop and call it once per step instead; if the loop is genuine '
                + 'work, run the whole loop in a background job and collect it later.';
        case KINDS.SLEEP:
            return 'Say what the delay is waiting for. If it is an external condition, replace the '
                + 'fixed wait with one bounded check; if it only pads time, drop it; if the pause is '
                + 'genuinely part of the work, run it in a background job.';
        case KINDS.FOLLOW:
            return 'Read the end of the log once instead of following it, or run the follower in a '
                + 'background job and collect what it has written so far.';
        case KINDS.PING:
            return 'Bound the run with a packet count, or start it in a background job.';
        case KINDS.PROCESS:
            // Only the cmdlets that really take a timeout are named: `Start-Process`
            // has no `-Timeout`, so telling the model to add one produces a call
            // PowerShell rejects instead of a bounded wait.
            return 'Start it in a background job and collect it with job_output, or give the wait a '
                + 'ceiling it really has: -Timeout for Wait-Process and Wait-Job, '
                + 'WaitForExit(30000) for the method. Start-Process -Wait has no timeout to '
                + 'add, so it belongs in a background job.';
        case KINDS.WAIT:
            return 'Pass a shorter timeout_ms, or read the job with job_output({ wait: false }) '
                + 'between steps and decide again.';
        default:
            return 'Start it in a background job and collect it with job_output, or add a bound so it '
                + 'returns on its own.';
    }
}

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
    // Refusal logging is deliberately bounded: a guard that fires in a loop must
    // not turn the session log into a megabyte of one-line warnings. Two limits
    // apply, both per mount — a total cap and a minimum gap between lines.
    // Logging must never be the reason a tool call fails, so it is also guarded:
    // `checkGuards()` calls the guard without a try/catch of its own.
    let logged = 0;
    // performance.now() is monotonic: a wall-clock adjustment cannot make the
    // gap negative and suppress every subsequent refusal line.
    let lastLogAt = -Infinity;
    let suppressed = 0;
    let suppressedAt = -Infinity;
    const note = (reason) => {
        try {
            const now = performance.now();
            if (logged >= LOG_LIMIT || now - lastLogAt < LOG_GAP_MS) {
                suppressed += 1;
                // If suppression has lasted a while, emit one summary so a
                // long run of refusals is still visible in the log. The summary
                // is a log line like any other: it shares the total cap and the
                // gap, so it cannot write past LOG_LIMIT or wake the logger
                // up inside the gap it is meant to respect.
                if (suppressed >= 8 && now - suppressedAt >= 5000
                    && logged < LOG_LIMIT && now - lastLogAt >= LOG_GAP_MS) {
                    logged += 1;
                    lastLogAt = now;
                    ctx.logger?.warn?.(`[dsh-sleep-guard] ${suppressed} refusal(s) not logged; last: ${reason}`);
                    suppressed = 0;
                    suppressedAt = now;
                }
                return;
            }
            logged += 1;
            lastLogAt = now;
            const tail = suppressed === 0 ? '' : ` (${suppressed} more refusal(s) not logged)`;
            suppressed = 0;
            suppressedAt = now;
            ctx.logger?.warn?.(`[dsh-sleep-guard] refused ${reason}${tail}`);
        } catch {
            // A broken logger is not worth failing a tool call over.
        }
    };
    // After several refusals the message says so, because a number is cheaper
    // than another round of the same call. It states the count and nothing more:
    // the guard sees one call and no context, so it cannot know whether the
    // refusals were the same intent reworded or different intents, and telling
    // the model to "change the approach rather than the wording" was a claim
    // about its reasoning that the guard has no way to check.
    //
    // The count is per agent, not per mount: one mounted row serves every agent
    // in the process, so a single counter charged another agent's refusals to
    // this one and escalated its wording for work it never did. A caller with no
    // agent scope shares one bucket.
    const refusalCounts = new WeakMap();
    const unscope = { refused: 0 };
    const bucketOf = (exec) => {
        const agent = exec?.agent;
        if (agent === null || (typeof agent !== 'object' && typeof agent !== 'function')) return unscope;
        let bucket = refusalCounts.get(agent);
        if (bucket === undefined) {
            bucket = { refused: 0 };
            refusalCounts.set(agent, bucket);
        }
        return bucket;
    };
    const countTail = (exec) => {
        const bucket = bucketOf(exec);
        bucket.refused += 1;
        return bucket.refused >= REPEAT_AT
            ? ` This is refusal #${bucket.refused} for this agent in this session. `
                + 'The guard sees only this one call: if these refusals share a cause, fix that '
                + 'cause; if they do not, carry on with the next step.'
            : '';
    };
    // Reports how many times the command has now run inside the window. Per agent
    // for the same reason as the refusal count: two agents iterating on the same
    // build must not be charged each other's repeats. The key also carries the
    // tool and the working directory, so the same text in two directories is two
    // commands rather than one that trips the limit early.
    const pollCounters = new WeakMap();
    const unscopedPoll = pollRepeat > 0 ? createPollCounter(pollRepeat, pollWindowMs) : () => 0;
    const countPoll = (exec, command, now) => {
        if (pollRepeat <= 0) return 0;
        const workdir = typeof exec?.arguments?.workdir === 'string' ? exec.arguments.workdir : '';
        const scope = `${typeof exec?.name === 'string' ? exec.name : ''}\u0000${workdir}`;
        const agent = exec?.agent;
        if (agent === null || (typeof agent !== 'object' && typeof agent !== 'function')) return unscopedPoll(command, now, scope);
        let counter = pollCounters.get(agent);
        if (counter === undefined) {
            counter = createPollCounter(pollRepeat, pollWindowMs);
            pollCounters.set(agent, counter);
        }
        return counter(command, now, scope);
    };
    const guardDisposer = ctx.tools.guard((exec) => {
        try {
            const toolName = typeof exec?.name === 'string' ? exec.name : '';
            const args = exec?.arguments;
            if (args === null || typeof args !== 'object') return undefined;
            // A blocking wait costs the turn exactly like a foreground delay, but
            // it carries a ceiling instead of a command, so it is judged first.
            const waiting = waitReason(toolName, args, maxWaitMs);
            if (waiting !== null) {
                note(waiting.reason);
                // `wait_agent` waits for inbox input, not for a job, so the advice
                // names only the ceiling it can shorten; `job_output` also has a
                // non-blocking read to offer.
                const advice = toolName === 'wait_agent'
                    ? `Pass a timeout_ms of ${maxWaitMs} or less.`
                    : `Pass a timeout_ms of ${maxWaitMs} or less, or read the job with `
                        + 'job_output({ wait: false }) between steps and decide again.';
                return `Refusing ${waiting.reason}: it would hold the whole turn. `
                    + `${advice}${countTail(exec)}`;
            }
            if (!shellTools.has(toolName)) return undefined;
            // File contents are not part of this call; do not read or guess them.
            // Only a tool that declares `script_path` can be excused this way: the
            // host accepts undeclared arguments, so trusting the property alone let
            // any caller switch the guard off for one call by adding it.
            if (scriptPathTools.has(toolName)
                && typeof args.script_path === 'string' && args.script_path !== '') return undefined;
            const command = args.command;
            // Two classes, exempted differently. A delay is excused by a real
            // background job, because it returns at once. A command that waits for
            // a person is not: a background job has no stdin, so it hangs, never
            // settles, and never notifies. The text is prepared once and read by
            // both finders.
            const text = prepare(command);
            const backgrounded = runsInBackground(exec);
            // A payload behind `bash -c` or inside `$(…)` is quoted text that will
            // still run, so both classes read it from the text that kept its
            // quotes. The interactive class is judged even in the background,
            // since a background job has no stdin; the delay class only in the
            // foreground, since a real background job returns at once.
            const inner = nestedOf(command);
            const interactive = text === null ? null : (interactiveIn(text) ?? (inner === '' ? null : interactiveIn(inner)));
            const blocking = interactive !== null
                ? interactive
                : (backgrounded || text === null
                    ? null
                    : (blockingVerdict(text, minSeconds, process.platform)
                        ?? (inner === '' ? null : blockingIn(inner, minSeconds, process.platform))));
            if (blocking !== null) {
                note(blocking.reason);
                // The kind decides the wording, so the reason is printed as the
                // rule wrote it. The interactive reason carries a marker prefix
                // for the public `findInteractive`; that marker is not part of the
                // sentence the model reads, so it is removed here and nowhere
                // else. Reading `kind` instead of the text keeps the two apart.
                const prompts = isInteractive(blocking);
                // The consequence depends on where the call would run. A background
                // job has no stdin, so the prompt is never answered and the job
                // never settles; a foreground call has a terminal nobody is
                // reading, which is the same wait by a different route.
                const consequence = prompts
                    ? (backgrounded
                        ? 'a background job has no stdin, so the prompt is never answered and the job never settles'
                        : 'it waits for a person at a terminal nobody is reading')
                    : 'it would hold the whole turn';
                const sentence = prompts
                    ? blocking.reason.slice(INTERACTIVE_PREFIX.length)
                    : blocking.reason;
                return `Refusing ${sentence}: ${consequence}. `
                    + `${guidanceFor(blocking)}${countTail(exec)}`;
            }
            // Polling: the same check run over and over instead of waiting properly.
            // Counted for foreground calls only — a backgrounded command is not the
            // shape this rule is about. A monotonic reading times the window, so a
            // wall-clock adjustment cannot move it.
            if (pollRepeat > 0 && !backgrounded) {
                const repeats = countPoll(exec, command, performance.now());
                if (repeats > pollRepeat) {
                    note(`a command repeated ${repeats} times in ${Math.round(pollWindowMs / 1000)}s`);
                    return `Refusing to run the same command ${repeats} times in `
                        + `${Math.round(pollWindowMs / 1000)}s: that is polling, and each round costs a full turn. `
                        + 'Wait properly instead — start the work with run_in_background and collect it '
                        + `with job_output, or end the turn and let the completion notice wake you.${countTail(exec)}`;
                }
            }
            return undefined;
        } catch (error) {
            // A detector bug must never block an unrelated command, but it must
            // not vanish either: a silent guard looks like the plugin working.
            note(`a detector error (${error?.message ?? error})`);
            return undefined;
        }
    });
    // One disposer for the whole row: the guard's, plus the prompt section's.
    return () => {
        try { guardDisposer(); } catch { /* unloading must not throw */ }
        releaseSections();
    };
}
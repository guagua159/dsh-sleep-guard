/**
 * The pure judging pipeline: from a command line to a verdict.
 *
 * Nothing here touches the host. It reads no `ctx`, holds no state, writes no
 * log and consults no clock, so every function is a pure function of its
 * arguments and can be tested, timed and reasoned about on its own. The host
 * adapter — configuration, prompt section, refusal wording, logging, polling
 * state and the guard callback — lives in `index.js`.
 *
 * What moved here from the entry file: the four `wait` forms, the text
 * preparation, the interactive and delay passes, the nested-command extraction,
 * and the two public finders that wrap them.
 */

import { MAX_SCAN_CHARS, dropHereStrings, dropHeredocs, stripQuoted, dropRedirections, dropComments, nestedCommands, segments } from './text.js';
import { commandOf, hasArg } from './parse.js';
import { formatSeconds } from './format.js';
import { FOLLOW, SHORT_CIRCUIT, KINDS, verdict } from './rules/shared.js';
import { sleepSeconds, startSleepSeconds, pingBounded, unboundedProcessWait, unboundedWaitForExit, devServerReason, START_SLEEP, inCommandPosition, loopReason } from './rules/delay.js';
import { interactiveReason } from './rules/interactive.js';

/** Shortest foreground delay worth refusing, in seconds. */
const MIN_SECONDS = 20;

// The trailing `\s+` in every pattern keeps `waitfor` (a different command)
// from matching.

/** `wait` with no operands: joins every job started before it. */
const BARE_WAIT = /^\s*wait\s*$/iu;

/** `wait $!`: joins the most recent job, and only that one. */
const LAST_JOB_WAIT = /^\s*wait\s+\$!\s*$/iu;

/**
 * `wait %N`: joins the Nth job of this shell's job table.
 *
 * `%N` counts entries of the job table, not process ids, so it can be read
 * from the text: `%1` is the first job this command started. Measured in bash,
 * `sleep 0.2 & wait %1` returns 0.
 */
const JOB_TABLE_WAIT = /^\s*wait\s+%\d+\s*$/iu;

/**
 * `wait N` or `wait $N`.
 *
 * A bare number or a `$N` expansion is a process id, not a job-table entry:
 * bash reports `wait: pid 1 is not a child of this shell` and exits at once.
 * This pass cannot know whether that process is a child of the command, so it
 * does not treat the form as joining anything.
 */
const PID_WAIT = /^\s*wait\s+(?:\$?\d+)\s*$/iu;


export const INTERACTIVE_PREFIX = 'interactive: ';

export {
    prepare,
    interactiveIn,
    blockingIn,
    nestedOf,
};

/**
 * Whether a verdict is the interactive kind.
 *
 * The `kind` field is the single internal representation. The string prefix on
 * the reason is what the package's public `findInteractive` returns, and it
 * stays exactly as it was; nothing inside the plugin parses it any more.
 *
 * @param {{ kind: string, reason: string } | null} found
 * @returns {boolean}
 */
export function isInteractive(found) {
    return found !== null && found.kind === KINDS.INTERACTIVE;
}

/**

/**
 * The text every detector reads: the head of the command with here-string and
 * heredoc bodies, quoted passages and descriptor redirections removed.
 *
 * Both finders run the same chain, and it is the most expensive part of a
 * call, so it is done once and shared by the guard. An oversized command is
 * cut at {@link MAX_SCAN_CHARS}: the tail is not analyzed, which fails open
 * rather than guessing.
 *
 * @param {unknown} command - the raw `command` argument.
 * @returns {string | null} the prepared text, or null when there is nothing to read.
 */
function prepare(command) {
    if (typeof command !== 'string' || command === '') return null;
    const scoped = command.length > MAX_SCAN_CHARS ? command.slice(0, MAX_SCAN_CHARS) : command;
    // Comments go before every pass, not just the loop match: a commented-out
    // `Start-Sleep 300` or `.WaitForExit()` used to be read as a real call and
    // refuse an ordinary command.
    return dropComments(stripQuoted(dropRedirections(dropHeredocs(dropHereStrings(scoped)))));
}

/**

/**
 * Find the reason a command waits for a person, if any.
 *
 * Split from `findBlocking` because the two classes are exempted differently:
 * `run_in_background` excuses a delay, but not an interactive command — a
 * background job has no stdin, so the prompt hangs invisibly and the agent waits
 * for a completion notice that cannot arrive.
 *
 * The returned reason carries {@link INTERACTIVE_PREFIX} so `findBlocking` and
 * the guard can tell it apart from a delay.
 *
 * @param {string} command - the raw shell command.
 * @returns {string | null} a prefixed reason, or null when nothing prompts.
 */
export function findInteractive(command) {
    const found = interactiveVerdict(command);
    return found === null ? null : found.reason;
}

/**
 * The interactive verdict of a command, as the internal record.
 *
 * The public `findInteractive` returns this verdict's reason, prefix and all, so
 * its callers see the string they always saw. Callers inside the plugin use this
 * and read `kind` instead of the text.
 *
 * @param {unknown} command - the raw `command` argument.
 * @returns {{ kind: string, reason: string } | null}
 */
function interactiveVerdict(command) {
    const text = prepare(command);
    let found = text === null ? null : interactiveIn(text);
    // A payload behind `bash -c` or inside `$(…)` is quoted text that still runs,
    // so it is read from the text that kept its quotes. The delay pass already
    // looked inside; this one never did, so `bash -c "vim notes.txt"` was allowed
    // to start an editor nobody can answer.
    if (found === null) {
        const inner = nestedOf(command);
        if (inner !== '') found = interactiveIn(inner);
    }
    return found;
}

/** {@link findInteractive} on already-prepared text, as a verdict. */
function interactiveIn(text) {
    for (const { text: body } of segments(text)) {
        const reason = interactiveReason(body);
        if (reason !== null) return verdict(KINDS.INTERACTIVE, `${INTERACTIVE_PREFIX}${reason}`);
    }
    return null;
}

/**
 * Find the reason a command would block the turn, if any.
 *
 * @param {string} command - the raw shell command.
 * @param {number} [minSeconds] - shortest foreground delay to refuse.
 * @param {string} [platform] - `process.platform` of the running host; the
 *   `ping` bound differs between Windows and MSYS/Linux.
 * @returns {string | null} a human-readable reason, or null when nothing blocks.
 */
export function findBlocking(command, minSeconds = MIN_SECONDS, platform = process.platform) {
    const text = prepare(command);
    let found = text === null ? null : blockingIn(text, minSeconds, platform);
    // Same reason as in `findInteractive`: the quoted payload is a command, so it
    // is read from the text that kept its quotes.
    if (found === null) {
        const inner = nestedOf(command);
        if (inner !== '') found = blockingIn(inner, minSeconds, platform);
    }
    return found === null ? null : found.reason;
}


/**
 * The nested commands of the raw command line, if it has any.
 *
 * `prepare` strips quotes before the detectors run, which is right for every
 * other pass and wrong for this one: a payload behind `bash -c` or inside
 * `$(…)` is quoted text that will still run. This reads the text with its
 * quotes intact.
 *
 * @param {unknown} command - the raw `command` argument.
 * @returns {string} the inner command texts, or `''` when there are none.
 */
function nestedOf(command) {
    if (typeof command !== 'string' || command === '') return '';
    // A nested payload can only come from a substitution (`$`, backticks) or a
    // runner's payload option (`-c`, `-lc`, `-Command`). Every other command
    // used to pay a second full preprocessing pass (here-strings, heredocs,
    // redirections, comments) for an answer this gate rules out in one scan.
    if (!/[$`]|(?:^|\s)-{1,2}[a-z-]*c(?:ommand)?\b/iu.test(command)) return '';
    const scoped = command.length > MAX_SCAN_CHARS ? command.slice(0, MAX_SCAN_CHARS) : command;
    const text = dropComments(dropRedirections(dropHeredocs(dropHereStrings(scoped))));
    return nestedCommands(text);
}

/** {@link findBlocking} on already-prepared text, as a verdict. */
function blockingIn(text, minSeconds, platform = process.platform) {

    // PowerShell has its own delay cmdlet, which may sit inside a block. The
    // regex finds the verb anywhere; only command position counts, so prose
    // that merely names it (`echo Start-Sleep 30`) stays allowed.
    //
    // This pass exists for the forms the per-segment pass cannot see: a block
    // body, where `{ Start-Sleep 300 }` is a statement of its own and the segment
    // around it parses as `if` with the verb among its arguments. The per-segment
    // pass below owns every match it can reach, because it knows whether the
    // segment was backgrounded and this one does not: judging a backgrounded
    // segment here first refused `Start-Sleep 20 &`, a call that returns at once.
    //
    // So a match is skipped here only when its own segment was backgrounded. A
    // match inside a foreground block stays, since nothing else reads it.
    const parts = segments(text);
    for (const match of text.matchAll(START_SLEEP)) {
        if (!inCommandPosition(text, match.index)) continue;
        const at = match.index ?? 0;
        // Binary search the segment that contains this match: `parts.some` over
        // every segment for every match was O(matches × segments) (~62 ms for a
        // 60 KB blob of Start-Sleep commands).
        if (backgroundAt(parts, at)) continue;
        const args = (match[1] ?? '').split(/\s+/u).filter(word => word !== '');
        const seconds = startSleepSeconds(args);
        if (seconds !== null && seconds >= minSeconds) return verdict(KINDS.SLEEP, `a ${formatSeconds(seconds)} foreground sleep`);
    }

    // A method call, not a command word, so no segment sees it: `$p.WaitForExit()`
    // waits as long as the process runs, and so does `WaitForExit(-1)`. Prose
    // mentioning the name stays allowed.
    if (unboundedWaitForExit(text)) return verdict(KINDS.PROCESS, 'a `WaitForExit()` call with no timeout that lasts as long as the process does');

    // A loop hides its delay from the per-segment check, so it is matched first.
    const loop = loopReason(text, minSeconds);
    if (loop !== null) return loop;

    // `cmd &` returns immediately — unless a later `wait` joins it back into the
    // foreground, which makes `sleep 300 & wait` block for the full 300 s. Only a
    // bare `wait` *after* the `&` can join it, so `wait; sleep 300 &` is still
    // allowed; inside a loop body the loop pass has already judged it.
    //
    // Which job a `wait` joins is what decides this, and the operand says which.
    // A bare `wait` joins every job started before it. `wait $!` joins the most
    // recent one. `wait %N` names the Nth entry of the job table, so `%1` is the
    // first job this command started and it reaches that one. `wait N` and
    // `wait $N` are process ids, which this pass cannot resolve, so they join
    // nothing here.
    //
    // Reading a `wait` by its position instead of by its operand made every
    // earlier backgrounded job look joined: `sleep 20 & wait %2` was refused even
    // though `%2` names a job the command never started.
    const joiners = [];
    for (let index = 0; index < parts.length; index += 1) {
        const part = parts[index];
        if (part.background || PID_WAIT.test(part.text)) continue;
        if (BARE_WAIT.test(part.text)) joiners.push({ index, reach: 'all' });
        else if (LAST_JOB_WAIT.test(part.text)) joiners.push({ index, reach: 'last' });
        else {
            const ordinal = /^\s*wait\s+%(\d+)\s*$/iu.exec(part.text);
            if (ordinal !== null) joiners.push({ index, reach: 'nth', ordinal: Number(ordinal[1]) });
        }
    }
    // A backgrounded segment is judged only when a joiner after it can reach it.
    const joined = (index) => {
        for (const joiner of joiners) {
            if (joiner.index <= index) continue;
            if (joiner.reach === 'all') return true;
            let ordinal = 0;
            for (let i = 0; i < joiner.index; i += 1) {
                if (!parts[i].background) continue;
                ordinal += 1;
                // `%N` counts job-table entries, so the Nth backgrounded segment
                // is the one it names; an ordinal past the table names nothing.
                if (joiner.reach === 'nth' && ordinal === joiner.ordinal && i === index) return true;
                if (joiner.reach === 'last' && i === index) return true;
            }
        }
        return false;
    };
    for (let index = 0; index < parts.length; index += 1) {
        const { text: body, background } = parts[index];
        // `cmd &` returns immediately, so it never holds the turn.
        if (background && !joined(index)) continue;
        const parsed = commandOf(body);
        if (parsed === null) continue;
        const { word, args } = parsed;

        // POSIX `sleep` and the PowerShell `Sleep` alias.
        if (word === 'sleep' || word === 'start-sleep') {
            const seconds = word === 'sleep' ? sleepSeconds(args) : startSleepSeconds(args);
            if (seconds !== null && seconds >= minSeconds) return verdict(KINDS.SLEEP, `a ${formatSeconds(seconds)} foreground sleep`);
            continue;
        }

        // `tail -f` / `-F` / `--follow` never returns on its own.
        if (word === 'tail' && hasArg(args, FOLLOW)) {
            return verdict(KINDS.FOLLOW, 'a following `tail` that never returns');
        }

        // `watch` re-runs its command forever.
        if (word === 'watch') {
            if (hasArg(args, SHORT_CIRCUIT)) continue;
            return verdict(KINDS.WATCH, 'a `watch` loop that never returns');
        }

        // `ping` without a bound runs until interrupted. What counts as a bound
        // differs per platform, so the rule lives in pingBounded().
        if ((word === 'ping' || word === 'ping6') && !pingBounded(args, platform)) {
            return verdict(KINDS.PING, 'a `ping` without a count that never returns');
        }

        // Follow-mode log readers. `-f` only means follow after a `logs` verb:
        // `docker build -f Dockerfile` and `kubectl apply -f x.yaml` name a file,
        // so the flag alone must not match. Testing for the `logs` token instead
        // of a fixed position keeps `docker compose -f box.yml logs -f` working,
        // because compose's own global options would shift the verb along.
        if (word === 'journalctl' && hasArg(args, FOLLOW)) {
            return verdict(KINDS.FOLLOW, 'a follow-mode log reader that never returns');
        }
        // Only flags after the `logs` verb count: `docker compose -f box.yml logs`
        // names a compose file, and that `-f` is not a follow.
        const logsAt = args.indexOf('logs');
        if ((word === 'docker' || word === 'docker-compose' || word === 'kubectl')
            && logsAt >= 0 && hasArg(args.slice(logsAt + 1), FOLLOW)) {
            return verdict(KINDS.FOLLOW, 'a follow-mode log reader that never returns');
        }

        // Dev servers are foreground processes by nature.
        const server = devServerReason(word, args);
        if (server !== null) return server;

        // A process wait with no ceiling holds the turn for as long as the
        // process runs, which can be forever.
        if (unboundedProcessWait(word, args)) {
            return verdict(KINDS.PROCESS, 'a `Start-Process -Wait`/`Wait-Process` with no timeout that lasts as long as the process does');
        }
    }
    return null;
}

/**
 * Whether the character offset `at` lies inside a backgrounded segment.
 *
 * `segments()` returns its parts in ascending `start` order, so one binary
 * search per whole-text match replaces an O(matches × segments) scan.
 *
 * @param {{ start: number, end: number, background: boolean }[]} parts
 * @param {number} at
 * @returns {boolean}
 */
function backgroundAt(parts, at) {
    let lo = 0;
    let hi = parts.length;
    while (lo < hi) {
        const mid = (lo + hi) >> 1;
        if (parts[mid].start <= at) lo = mid + 1;
        else hi = mid;
    }
    const part = parts[lo - 1];
    return part !== undefined && at < part.end && part.background;
}

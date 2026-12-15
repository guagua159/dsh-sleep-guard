/**
 * Delays: `sleep`/`Start-Sleep`, a `ping` with no count, follow-mode readers,
 * dev servers, and loops whose sleeps add up to a hold.
 */

import { PACKAGE_MANAGERS, hasArg, positionals } from '../parse.js';
import { SHORT_CIRCUIT, KINDS, verdict } from './shared.js';
import { formatSeconds } from '../format.js';

// `toSeconds` is the unit parser used only inside this file; the rule that
// reads a delay from a command line is `sleepSeconds`, which is what other
// modules import.
export {
    sleepSeconds,
    startSleepSeconds,
    pingBounded,
    unboundedProcessWait,
    unboundedWaitForExit,
    devServerReason,
    START_SLEEP,
    inCommandPosition,
    loopReason,
};

const UNIT_SECONDS = Object.freeze({ '': 1, s: 1, m: 60, h: 3600, d: 86400 });

/** PowerShell accepts any unambiguous prefix of `-Seconds` / `-Milliseconds`. */
const SECOND_FLAG = /^-(?:s|se|sec|seco|secon|second|seconds)(?:[:=](.*))?$/iu;

const MILLI_FLAG = /^-(?:m|mi|mil|mill|milli|millis|millise|millisec|milliseco|millisecond|milliseconds)(?:[:=](.*))?$/iu;

/**
 * Parse a delay written the way `sleep` and `Start-Sleep` accept it.
 *
 * @param {string} text - a bare number, optionally with a POSIX unit suffix.
 * @returns {number | null} seconds, or null when the text is not a literal delay.
 */
function toSeconds(text) {
    const match = /^(\d+(?:\.\d+)?(?:e[+-]?\d+)?)([smhd]?)$/iu.exec(text ?? '');
    if (match === null) return null;
    const value = Number(match[1]);
    const unit = UNIT_SECONDS[(match[2] ?? '').toLowerCase()];
    if (!Number.isFinite(value) || unit === undefined) return null;
    return value * unit;
}

/**
 * The foreground delay a POSIX `sleep` invocation asks for.
 *
 * GNU sleep accepts several operands and waits for their sum (`sleep 12 12`
 * is 24 s), so every literal operand is accumulated. A non-literal argument
 * such as `$t` is not evaluated, and an unknown operand ends the sum: POSIX
 * sleep has no other parameters, so failing open is safer than guessing.
 *
 * @param {string[]} args
 * @returns {number | null} seconds, or null when no literal delay is present.
 */
function sleepSeconds(args) {
    let total = 0;
    let found = false;
    for (const token of args) {
        if (token.startsWith('-')) continue; // unrelated flag, fail open on its intent
        const seconds = toSeconds(token);
        if (seconds === null) return null;
        total += seconds;
        found = true;
    }
    return found ? total : null;
}

/**
 * The foreground delay a PowerShell `Start-Sleep` / `sleep` alias asks for.
 *
 * Handles the flag form (`-Seconds 60`, `-Milliseconds:30000`, the `-s` / `-m`
 * prefixes PowerShell allows), the positional form (`Start-Sleep 60`) and the
 * other parameters (`-ErrorAction Stop`, `-Verbose`): their values are not
 * duration operands, so unknown words are skipped rather than ending the sum.
 * Kept separate from {@link sleepSeconds} because the two syntaxes disagree
 * exactly there — a shared `lenient` switch hid which caller got which rule.
 *
 * @param {string[]} args
 * @returns {number | null} seconds, or null when no literal delay is present.
 */
function startSleepSeconds(args) {
    let total = 0;
    let found = false;
    for (let i = 0; i < args.length; i += 1) {
        const token = args[i];
        let matched = false;
        for (const [pattern, scale] of [[SECOND_FLAG, 1], [MILLI_FLAG, 0.001]]) {
            const match = pattern.exec(token);
            if (match === null) continue;
            const value = match[1] ?? args[i + 1];
            const seconds = toSeconds(value);
            if (seconds === null) return null;
            total += seconds * scale;
            if (match[1] === undefined) i += 1; // flag consumed its separate value
            found = true;
            matched = true;
            break;
        }
        if (matched) continue;
        if (token.startsWith('-')) continue; // unrelated parameter, fail open on its intent
        const seconds = toSeconds(token);
        if (seconds === null) continue; // another parameter value, not a duration
        total += seconds;
        found = true;
    }
    return found ? total : null;
}

/** `ping` flags that bound the run: a numeric count, joined or separate. */
const PING_COUNT_FLAGS = new Set(['-c', '-n', '--count']);

/**
 * Whether a `ping` invocation carries a packet count.
 *
 * Windows spells the count `-n 4`; MSYS/Linux spells it `-c 4`. A bare `-n`
 * with no number after it is the Linux "numeric output" flag, which does not
 * bound the run, so the value has to be checked rather than the flag alone.
 *
 * @param {string[]} args
 * @returns {boolean}
 */
function pingHasCount(args) {
    for (let i = 0; i < args.length; i += 1) {
        const arg = args[i];
        if (PING_COUNT_FLAGS.has(arg) && /^\d+$/u.test(args[i + 1] ?? '')) return true;
        if (/^-[cn]\d+$/u.test(arg)) return true;
        if (arg.startsWith('--count=') && /^\d+$/u.test(arg.slice('--count='.length))) return true;
    }
    return false;
}

/**
 * Whether a `ping` invocation is bounded without an explicit count.
 *
 * The two `ping` implementations disagree here, so the rule is per platform:
 *
 * - Windows `ping.exe` sends four echoes and returns on its own (measured
 *   3035 ms for `ping 127.0.0.1`); only `-t` runs until interrupted. An
 *   unreachable host costs about 15 s, still under the 20 s threshold.
 * - MSYS/Linux `ping` runs until interrupted unless `-c` bounds it.
 *
 * `platform` is the host OS, not the binary that will run. The two agree on
 * every profile checked so far — measured here, PowerShell and Git Bash both
 * resolve `ping` to `C:\WINDOWS\system32\PING.EXE`, whose usage lists `-n` and
 * `-t` and no `-c` — so the platform is a sound stand-in for the implementation
 * *on a Windows host with no POSIX ping earlier on PATH*. A profile that does
 * put one first would be judged by the wrong rule: the Linux rule would refuse a
 * call that returns in about 3 s, or the Windows rule would allow a call that
 * never returns. This pass cannot resolve the binary — it does no filesystem
 * lookup — so the assumption is stated rather than silently trusted.
 *
 * `-h` / `--help` / `-V` / `--version` print usage and return in milliseconds on
 * both, and were the one false refusal found in the real command corpus. Windows
 * `ping.exe` rejects `--help` as a bad option but still prints its usage and
 * returns at once, so the exemption holds.
 *
 * @param {string[]} args
 * @param {string} platform - `process.platform` of the running host.
 * @returns {boolean} whether the invocation ends on its own.
 */
function pingBounded(args, platform) {
    if (hasArg(args, [/^--?h(?:elp)?$/u, /^--version$/u, /^-V$/u, /^-\?$/u])) return true;
    // Windows `ping -t` followed by a count still pings until interrupted:
    // `-n` limits how many echoes are sent, not whether `-t` stops.
    if (platform === 'win32' && args.includes('-t')) return false;
    if (pingHasCount(args)) return true;
    return platform === 'win32' && !args.includes('-t');
}

/**
 * Whether a process-waiting command holds the turn with no stated ceiling.
 *
 * `Start-Process -Wait`, `Wait-Process` and `Wait-Job` hold the turn exactly
 * like a `sleep`, but with no duration in the text: a hung process waits
 * forever. The family was invisible to an earlier version, which read
 * `Start-Process` as an ordinary word — the reported shape was a build
 * followed by a `-Wait` run whose output is collected at the end.
 *
 * A bounded form is allowed where the cmdlet really has one: `Wait-Process` and
 * `Wait-Job` take `-Timeout 60` and end on their own, and so does
 * `Start-Process` without `-Wait`. `Start-Process -Wait` has no timeout at all —
 * the cmdlet has no `-Timeout` parameter — so it is always unbounded, and the
 * advice must never tell the model to add one. `$p.WaitForExit()` is judged
 * separately by the caller, because it is a method call, not a command word.
 *
 * @param {string} word - lower-cased command word.
 * @param {string[]} args - the arguments after the command word.
 * @returns {boolean} whether the invocation waits without a ceiling.
 */
function unboundedProcessWait(word, args) {
    // `-Wait` alone waits; `-Wait:$false` / `-Wait:0` does not, and `-Wait:$true`
    // does. Reading the joined value keeps the two apart.
    const hasFlag = (name) => args.some((arg) => {
        const match = new RegExp(`^-${name}(?::(\\S+))?$`, 'iu').exec(arg);
        if (match === null) return false;
        const value = match[1];
        return value === undefined || !/^(?:\$false|0|false)$/iu.test(value);
    });
    const hasTimeout = () => {
        for (let i = 0; i < args.length; i += 1) {
            if (/^-Timeout(?::(\d+))?$/iu.test(args[i])) return true;
            if (/^-Timeout$/iu.test(args[i]) && /^\d+(?:\.\d+)?$/u.test(args[i + 1] ?? '')) return true;
        }
        return false;
    };

    if (word === 'start-process') {
        // `-NoNewWindow -Wait -PassThru` is the shape agents write to run a
        // program and read its exit code; without `-Wait` it returns at once.
        // There is no `-Timeout` to add: `Get-Command Start-Process` lists no
        // such parameter, so a `-Timeout` here is a typo PowerShell rejects, not
        // a bound.
        // `-Wait` inside `-ArgumentList` / `-Args` is text for the child
        // process, not a Start-Process switch; skip that value.
        const own = [];
        for (let i = 0; i < args.length; i += 1) {
            const arg = args[i];
            if (/^-(?:ArgumentList|Args)$/iu.test(arg)) { i += 1; continue; }
            own.push(arg);
        }
        const waiting = own.some(arg => {
            const match = /^-Wait(?::(\S+))?$/iu.exec(arg);
            if (match === null) return false;
            const value = match[1];
            return value === undefined || !/^(?:\$false|0|false)$/iu.test(value);
        });
        return waiting;
    }
    if (word === 'wait-process' || word === 'wait-job') {
        // `-Timeout` bounds the wait; without it the cmdlet waits forever.
        return !hasTimeout();
    }
    return false;
}

/**
 * A `.WaitForExit(…)` call in command position, with the text inside its
 * parentheses.
 *
 * The call must sit in *command position* — at the start of the command or
 * after a statement separator — because a method call is a statement, and prose
 * that merely names it (`echo $p.WaitForExit()`) is not. Requiring the position
 * rather than blacklisting a few printing verbs keeps the rule honest for
 * `ls; $proc.WaitForExit()` without inventing a list to maintain.
 */
const WAIT_FOR_EXIT_CALL = /(?:^|[;&|({\n=])\s*[$\w.]+\s*\.\s*WaitForExit\s*\(\s*([^()]*?)\s*\)/giu;

/**
 * Whether the text holds a `.WaitForExit` call with no ceiling.
 *
 * .NET reads the argument as milliseconds: no argument waits as long as the
 * process runs, `-1` means the same, and a non-negative integer is a real
 * timeout. An earlier version matched only the empty form, so `WaitForExit(-1)`
 * — an unbounded wait spelled out — was allowed.
 *
 * Anything else is left alone: a variable, an expression or a `TimeSpan` is not
 * something this pass can evaluate, so it fails open rather than refusing a
 * call it cannot read.
 *
 * @param {string} text - quote-stripped, heredoc-free command text.
 * @returns {boolean} whether a call waits as long as the process does.
 */
function unboundedWaitForExit(text) {
    for (const match of text.matchAll(WAIT_FOR_EXIT_CALL)) {
        const argument = (match[1] ?? '').trim();
        if (argument === '' || argument === '-1') return true;
    }
    return false;
}

/** Script names that start a long-running dev server. */
const DEV_SCRIPTS = new Set(['start', 'dev', 'serve', 'watch']);

/** `vite` subcommands that build and exit. */
const VITE_ONE_SHOT = new Set(['build', 'optimize']);

/** Vite CLI options that consume the following word as their value. */
const VITE_VALUE_OPTIONS = new Set(['--config', '-c', '--base', '--host', '--port', '--open', '--logLevel', '--mode', '--outDir', '--assetsDir', '--minify', '--sourcemap', '--watch', '--filter', '--debug']);

/** Package-manager options that consume the following word as their value. */
const PM_VALUE_OPTIONS = new Map([
    ['npm', new Set(['--prefix', '--workspace', '--workspaces', '-w', '--registry', '--loglevel', '--userconfig', '--cache', '--omit', '--include', '--tag', '--access', '--token', '--otp', '--before', '--save-prefix', '--script-shell', '--location'])],
    ['pnpm', new Set(['-C', '--dir', '--filter', '-F', '--filter-prod', '--registry', '--store-dir', '--workspace-concurrency', '--reporter', '--config', '--lockfile-dir'])],
    ['yarn', new Set(['--cwd', '--modules-folder', '--cache-folder', '--registry', '--mutex', '--network-concurrency'])],
    ['bun', new Set(['--cwd', '--filter', '-F'])],
]);


/**
 * Whether a command starts a dev server that never returns on its own.
 *
 * @param {string} word - lower-cased command word.
 * @param {string[]} args
 * @returns {{ kind: string, reason: string } | null} a verdict, or null when the
 *   command returns.
 */
function devServerReason(word, args) {
    const server = verdict(KINDS.SERVER, 'a dev server that never returns');
    // `--version` / `--help` make the tool print and return, whichever
    // subcommand they follow: `webpack serve --help` never starts a server. The
    // check comes first for every tool here, as the README says of all of them.
    if (hasArg(args, SHORT_CIRCUIT)) return null;
    if (word === 'vite') {
        // `vite --config vite.config.ts build` is a build, not a server: the
        // value of --config is not a subcommand. Consume the value options.
        const sub = positionals(args, VITE_VALUE_OPTIONS)[0] ?? '';
        return VITE_ONE_SHOT.has(sub) ? null : server;
    }
    if (word === 'nodemon') {
        return server;
    }
    if (word === 'webpack') {
        return args.includes('serve') ? server : null;
    }
    if (PACKAGE_MANAGERS.has(word)) {
        // Package-manager global options take values (`pnpm -C app dev`, `npm
        // --prefix web run dev`, `yarn --cwd web dev`); skip the value, or the
        // directory/name was read as the script and the dev server was missed.
        const positional = positionals(args, PM_VALUE_OPTIONS.get(word) ?? new Set());
        const first = positional[0] ?? '';
        const script = first === 'run' || first === 'run-script' ? positional[1] ?? '' : first;
        return DEV_SCRIPTS.has(script) ? server : null;
    }
    return null;
}

/**
 * `Start-Sleep` and the arguments that follow it.
 *
 * The regex only finds the verb; whether it sits in *command position* is
 * decided by {@link inCommandPosition}, because that needs the text before the
 * match. Prose or search text that merely names the verb (`echo Start-Sleep 30`,
 * `grep Start-Sleep src/`) is not in command position and stays allowed, while
 * `Start-Sleep 30`, `ls; Start-Sleep 30` and `$out = Start-Sleep 30` are.
 */
const START_SLEEP = /\bStart-Sleep(?=\s|$)([^\n;|&})]*)/giu;

/**
 * Whether the word starting at `index` is in command position.
 *
 * True at the start of the text, after a statement separator, after a pipeline
 * or `&&`/`||`, and on the right-hand side of a PowerShell assignment. False
 * after an ordinary word, which is what keeps `echo Start-Sleep 30` allowed.
 *
 * @param {string} text
 * @param {number} index - offset of the word being judged.
 * @returns {boolean}
 */
function inCommandPosition(text, index) {
    // Only the tail before the word decides, and the longest shape it can hold is
    // a PowerShell assignment — `$name = ` plus whitespace, well under 32
    // characters. Slicing from the start of the text made a line of many
    // `Start-Sleep` mentions scan its own length once per mention: 65 KiB of them
    // cost about 77 ms.
    const before = (index >= 128 ? text.slice(index - 128, index) : text.slice(0, index)).replace(/\s+$/u, '');
    if (before === '') return true;
    if (/[;&|({\n]$/u.test(before)) return true;
    return /\$[\w.:]+\s*=\s*$/u.test(before);
}

/**
 * How far past a loop head the `do` may sit, and how far past the `do` the
 * `done` may sit, in characters.
 *
 * Both windows used to be narrow (300 and 2000), and a loop that exceeded either
 * was invisible to this pass *and* to the per-segment pass, so a generated
 * `for` over a long list with a `sleep` in the body was allowed outright. They
 * are wider now, and bounded by {@link LOOP_HEAD_BUDGET} rather than by length:
 * the rescans this pass can ask for are capped, so a wider window costs nothing
 * on a pathological text.
 */
const LOOP_HEADER_CHARS = 4096;

const LOOP_BODY_CHARS = 16384;

/**
 * Every loop keyword in the text, with its offsets.
 *
 * `segments()` runs first and splits `do sleep 30; done` at its separators, so
 * the body is already in pieces by the time a per-segment check sees it. What
 * those pieces still share is the loop that encloses them, which is why the loop
 * is read on the whole text before segmenting.
 *
 * The iteration count is only read when it is written literally: `$(seq 1 40)`
 * or a plain word list. `while true` has no count, so one pass is assumed — the
 * command is still refused, because a loop whose sleep is already over the
 * threshold blocks at least that long per pass.
 */
// Lower-case only: `DONE` in `until grep -q DONE log; do ... done` is an
// argument to grep, not the end of a loop. The old case-insensitive scan read
// it as `done` and dropped the whole loop.
const LOOP_WORD = /\b(?:for|while|until|do|done)\b/gu;

/** Loop heads the loop pass may scan before the rest of the text is skipped. */
const LOOP_HEAD_BUDGET = 64;

/**
 * The `for`/`while`/`until` → `do` → `done` loops in the text, in head order.
 *
 * One pass collects every loop keyword. A second pass pairs each `do` with its
 * matching `done` by nesting depth (a stack), so an inner loop's `done` no
 * longer ends the outer body: `for i in $(seq 1 40); do for f in a b; do echo
 * $f; done; sleep 30; done` keeps its 30 s sleep inside the outer body. The old
 * scanner paired a head with the first later `done`, so everything after an
 * inner `done` was lost and the outer iteration count was never applied.
 *
 * The stack is bounded by a depth and head budget; an unbalanced head or `done`
 * is skipped rather than guessed at (fail open).
 *
 * @param {string} text - quote-stripped, heredoc-free command text.
 * @returns {Generator<{ word: string, header: string, body: string }>} the head
 *   keyword and its header and body text.
 */
function* loopPassages(text) {
    const words = [];
    for (const match of text.matchAll(LOOP_WORD)) {
        words.push({
            word: match[0].toLowerCase(),
            at: match.index,
            end: match.index + match[0].length,
        });
    }
    // pairs: { headIndex, doIndex, doneIndex } collected while scanning with a
    // stack of open loops. `do` opens the current loop's body; `done` closes the
    // most recently opened `do`. A head keyword inside a body is pushed as soon
    // as it is seen, so nesting comes for free.
    const pairs = [];
    const open = [];
    let heads = 0;
    for (let idx = 0; idx < words.length; idx += 1) {
        const token = words[idx];
        if (token.word === 'for' || token.word === 'while' || token.word === 'until') {
            heads += 1;
            if (heads > LOOP_HEAD_BUDGET) break;
            open.push({ headIndex: idx, doIndex: -1 });
            continue;
        }
        if (token.word === 'do') {
            // The innermost head without a `do` yet takes this body opener.
            for (let k = open.length - 1; k >= 0; k -= 1) {
                if (open[k].doIndex < 0) { open[k].doIndex = idx; break; }
            }
            continue;
        }
        if (token.word === 'done') {
            while (open.length > 0) {
                const loop = open.pop();
                if (loop.doIndex >= 0) {
                    pairs.push({ ...loop, doneIndex: idx });
                    break;
                }
            }
        }
    }
    pairs.sort((a, b) => a.headIndex - b.headIndex);
    for (const pair of pairs) {
        const head = words[pair.headIndex];
        const doToken = words[pair.doIndex];
        const done = words[pair.doneIndex];
        if (doToken.at - head.end > LOOP_HEADER_CHARS) continue;
        if (done.at - doToken.end > LOOP_BODY_CHARS) continue;
        yield {
            word: head.word,
            header: text.slice(head.end, doToken.at),
            body: text.slice(doToken.end, done.at),
            bodyStart: doToken.end,
            bodyEnd: done.at,
        };
    }
}

/**
 * A foreground `sleep N` inside a loop body: not in a comment.
 *
 * Whether the sleep is backgrounded is decided by the caller, not here: the
 * same `sleep 30 &` is harmless in `sleep 30 & echo ok` and blocking in
 * `while true; do sleep 30 & wait; done`, and only the body around it tells
 * the two apart.
 */
const LOOP_BODY_SLEEP = /(?:^|[;&|(\n]|\bdo\b|\bthen\b|\belse\b)\s*sleep\s+(\d+(?:\.\d+)?)([smhd]?)?\b/giu;

/**
 * A loop header whose condition is a literal that never changes.
 *
 * `true` is the constant `while` runs on, and `:` is the shell's no-op command,
 * which always succeeds. Both are matched as a whole header, so `until true` —
 * the same words in the other order — is not one of them.
 */
const UNBOUNDED_LOOP = /^\s*(?:true|:)\s*;?\s*$/iu;

/**
 * A loop body that leaves the loop on its own.
 *
 * `while true; do break; done` runs the body once and returns. Reading the
 * header alone called it an infinite loop and refused a call that ends at once.
 * `break` is only recognised where it stands as a statement, so a word that
 * merely contains it does not count.
 */
const LOOP_BODY_BREAK = /(?:^|[;&|(\n])\s*(?:break|exit)\b/iu;

/**
 * `wait` in a loop body: the backgrounded sleeps are joined, so the pass blocks.
 *
 * No `g` flag: it is only ever used through `test()`, and a global regex keeps
 * its `lastIndex` between calls, which made the second loop in a command miss
 * its `wait`.
 */
const LOOP_BODY_WAIT = /(?:^|[;&|(\n]|\bdo\b|\bthen\b|\belse\b)\s*wait\b/iu;

/** The iteration count a `for` header states, or 1 when it cannot be read. */
function loopIterations(header) {
    const counted = /\$\(\s*seq\s+1\s+(\d+)\s*\)/iu.exec(header);
    if (counted !== null) return Number(counted[1]);
    const list = /\bin\s+([\s\S]*)$/iu.exec(header);
    if (list === null) return 1;
    // Bash brace ranges: `for i in {1..40}` runs 40 times. One word is not one
    // pass; read the endpoints and the optional step (negative steps count down).
    const range = /\{\s*(-?\d+)\.\.(-?\d+)(?:\.\.(-?\d+))?\s*\}/u.exec(list[1]);
    if (range !== null) {
        const from = Number(range[1]);
        const to = Number(range[2]);
        const step = range[3] === undefined ? (from <= to ? 1 : -1) : Number(range[3]);
        if (step !== 0) return Math.max(1, Math.floor(Math.abs(to - from) / Math.abs(step)) + 1);
    }
    // The text is already quote-stripped, so every quoted item is the one
    // placeholder word `quoted` and a plain word count is exact.
    const words = (list[1].match(/\S+/gu) ?? [])
        // The `;` that ends the header is not an item of the list. Counting it
        // read `for i in a b ; do …` as three iterations, so a loop that runs
        // twice was timed as three passes and refused on a 14 s hold.
        .filter(word => word !== ';');
    return Math.max(1, words.length);
}

/**
 * Sum of the literal sleeps in one passage, or null when it has none.
 *
 * A sleep the shell backgrounds (`sleep 30 &`) returns at once and is not
 * counted — unless `waits` is set, because a `wait` in the same body joins it
 * and the pass then blocks for the full sleep.
 *
 * @param {string} text - a loop body or header, quote-stripped.
 * @param {boolean} [waits] - whether a backgrounded sleep is waited on.
 * @returns {number | null}
 */
function sleepTotal(text, waits = false) {
    let total = null;
    for (const sleep of text.matchAll(LOOP_BODY_SLEEP)) {
        const rest = text.slice((sleep.index ?? 0) + sleep[0].length);
        // A trailing `&` backgrounds the command; `&&` is a conjunction and the
        // command in front of it runs in the foreground. Testing for a single
        // `&` made `sleep 10 && echo ok` look backgrounded, so a loop that
        // blocks was allowed.
        if (!waits && /^\s*&(?!&)/u.test(rest)) continue;
        // `sleep 6 6` waits for both operands, the way GNU sleep adds them, so
        // every literal operand after the first counts too. An operand this pass
        // cannot read ends the sum for that call rather than guessing at it.
        let amount = toSeconds(`${sleep[1]}${sleep[2] ?? ''}`);
        if (amount === null) continue;
        for (const operand of rest.split(/[\s;&|)]/u)) {
            if (operand === '') continue;
            const more = toSeconds(operand);
            if (more === null) break;
            amount += more;
        }
        total = (total ?? 0) + amount;
    }
    return total;
}

/**
 * The reason a loop holds the turn for at least `minSeconds`, if any.
 *
 * The hold is the whole loop, not one pass: `for i in $(seq 1 30); do sleep 10;
 * done` is five minutes of a frozen turn even though no single sleep crosses the
 * threshold. So the per-pass sleep is multiplied by the iteration count before
 * the comparison.
 *
 * The sleep may sit in the condition rather than the body: `while sleep 60; do
 * …; done` checks, then runs, then checks again, and the check itself is the
 * delay. So the header is read when the body has no sleep of its own.
 *
 * A loop with no sleep anywhere is skipped: `for f in *.txt; do wc -l "$f";
 * done` finishes when the glob does, and `while read -r line; do …; done < f`
 * ends at EOF. `while true` has no exit path at all, so it is refused whatever
 * its body does — a `while true; do echo x; done` never returns either.
 *
 * A backgrounded sleep inside a loop body normally costs nothing, but a `wait`
 * in the same body joins it, and the pass then blocks for the full sleep.
 *
 * Only the sleep is counted. Everything else in the body is assumed to cost
 * nothing, which makes the figure a lower bound and keeps the estimate from
 * inventing time it cannot see. A nested loop is counted innermost-first, its
 * own total multiplied into the outer loop's per-pass cost, so each sleep is
 * multiplied by every enclosing iteration count exactly once (loopPassages
 * pairs `do`/`done` by depth and loopReason masks nested bodies).
 *
 * @param {string} text - quote-stripped, heredoc-free command text.
 * @param {number} minSeconds - shortest foreground hold worth refusing.
 * @returns {string | null}
 */
function loopReason(text, minSeconds) {
    // Nothing can match without a `done`, so its absence ends the pass at once.
    // The walk is forward-only and bounded by LOOP_HEAD_BUDGET, so a generated
    // blob cannot turn it into a synchronous stall; past that bound the text is
    // treated as not a loop, which fails open.
    if (!text.includes('done')) return null;
    if (!/\b(?:for|while|until)\b/iu.test(text)) return null;
    // Innermost/earliest loop first. Once a loop has its own verdict the outer
    // loop containing it would otherwise double-count the same sleep text.
    const loops = [...loopPassages(text)];
    // Innermost first: a nested loop's total becomes part of the outer loop's
    // per-pass cost, so `for 2 x for 2 x sleep 5` is 20 s (2 x (2 x 5)), not 10.
    const subtotal = new Array(loops.length).fill(null);
    for (let i = loops.length - 1; i >= 0; i -= 1) {
        const { word, header, body, bodyStart, bodyEnd } = loops[i];
        // `until COND` runs the body only while COND fails, so `until true` never
        // runs it at all. Reading the header the way `while` is read refused a
        // loop that does nothing.
        const unbounded = word === 'while' && UNBOUNDED_LOOP.test(header)
            && !LOOP_BODY_BREAK.test(body);
        if (unbounded) return verdict(KINDS.LOOP, 'a `while true` loop that never returns');
        if (word === 'until' && UNBOUNDED_LOOP.test(header)) continue;
        // `sleep 30 &` returns at once — unless the body waits for it.
        const waits = LOOP_BODY_WAIT.test(body);
        // A nested loop's sleep text is part of the outer body too. Blank the
        // nested loop spans out of this body before summing, so each sleep is
        // multiplied by the nested loop's own iteration count, not by the outer
        // count as well (`for 2 x for 2 x sleep 5` must not read as 4 x 10).
        let maskedBody = body;
        for (let j = 0; j < loops.length; j += 1) {
            if (j === i) continue;
            const inner = loops[j];
            if (inner.bodyStart >= bodyStart && inner.bodyEnd <= bodyEnd) {
                const from = inner.bodyStart - bodyStart;
                const to = inner.bodyEnd - bodyStart;
                maskedBody = maskedBody.slice(0, from) + ' '.repeat(to - from) + maskedBody.slice(to);
            }
        }
        let nestedTotal = 0;
        for (let j = i + 1; j < loops.length; j += 1) {
            if (loops[j].bodyStart >= bodyStart && loops[j].bodyEnd <= bodyEnd) {
                nestedTotal += subtotal[j] ?? 0;
            }
        }
        const perPass = (sleepTotal(maskedBody, waits) ?? 0) + (sleepTotal(header, waits) ?? 0) + nestedTotal;
        if (perPass === 0) continue;
        const iterations = loopIterations(header);
        const total = perPass * iterations;
        subtotal[i] = total;
        if (total < minSeconds) continue;
        return verdict(KINDS.LOOP, iterations > 1
            ? `a loop holding ${formatSeconds(total)} in the foreground (${iterations} x ${formatSeconds(perPass)})`
            : `a ${formatSeconds(total)} foreground sleep in a loop`);
    }
    return null;
}

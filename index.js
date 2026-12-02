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

export const name = 'dsh-sleep-guard';

/** The tools service must exist before this row can register its guard. */
export const inject = ['tools'];

/**
 * Tools whose `command` argument is a shell command line.
 *
 * `bash` and `pwsh` cover both the regular and the persistent variants: the
 * persistent tools register under the same names and take only `{ command }`,
 * with no `run_in_background`, so they are the ones most in need of a guard.
 * `pwsh_persistent`, `shell` and `ops_bash` are not registered by any shipped
 * package on this profile; they are kept for profiles that install a matching
 * tool (dsh-ops provides `ops_bash`) and never match otherwise.
 */
const SHELL_TOOLS = new Set(['ops_bash', 'bash', 'pwsh', 'pwsh_persistent', 'shell']);

/** Shortest foreground delay worth refusing, in seconds. */
const MIN_SECONDS = 20;

/**
 * Tools that block the turn with a `timeout_ms` wait instead of a command.
 *
 * `wait_agent` always blocks; `job_output` blocks only when `wait: true`. Both
 * return the moment their condition is met, so a large timeout is a ceiling, not
 * a planned delay — which is why the limit below is generous and why the refusal
 * targets the requested ceiling rather than the time actually spent.
 */
const WAIT_TOOLS = new Set(['wait_agent', 'job_output']);

/** Longest single blocking wait worth allowing, in milliseconds. */
const MAX_WAIT_MS = 300000;

/** The timeout the host applies to a blocking wait that names none. */
const DEFAULT_WAIT_MS = 30000;

const UNIT_SECONDS = Object.freeze({ '': 1, s: 1, m: 60, h: 3600, d: 86400 });

/**
 * Longest command line analyzed in full.
 *
 * Real shell calls sit around a few hundred characters; the longest one seen in
 * this profile was 2.5 KB. A command past this bound is almost certainly a
 * generated blob, and scanning it whole costs milliseconds per tool call for no
 * benefit. The head is analyzed and the tail is not, which fails open: a delay
 * past the cut is allowed rather than guessed at.
 */
const MAX_SCAN_CHARS = 65536;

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
 * Counts how often each command has run recently, so a poll can be told from a
 * retry.
 *
 * This is the only state the guard keeps, and it is deliberately small and
 * bounded: a Map of normalised command to the timestamps of its recent runs, with
 * expired entries dropped on each pass and the whole table cleared if it ever
 * grows past {@link POLL_MAX_TRACKED}. Losing that state costs a missed refusal,
 * never a wrong one, which is the direction a guard should fail.
 *
 * The command is keyed after whitespace normalisation only. Normalising further —
 * dropping paths or arguments — would merge commands that differ in what they
 * check, and refusing one because another repeated is a false positive.
 *
 * @param {number} limit - how many repeats are allowed inside the window.
 * @param {number} windowMs - the window.
 * @returns {(command: string, now: number) => number} records a run and returns
 *   how many times that command has now run inside the window, or 0 when the
 *   command is not countable (empty, or too long to be a check).
 */
function createPollCounter(limit, windowMs) {
    const runs = new Map();
    return (command, now) => {
        if (typeof command !== 'string') return 0;
        const key = command.replace(/\s+/gu, ' ').trim();
        if (key === '' || key.length > MAX_SCAN_CHARS) return 0;
        let times = runs.get(key);
        if (times === undefined) {
            if (runs.size >= POLL_MAX_TRACKED) runs.clear();
            times = [];
            runs.set(key, times);
        }
        // Drop anything older than the window before counting, so the array cannot
        // grow without bound on a command that runs many times a day.
        const fresh = times.filter(t => now - t <= windowMs);
        fresh.push(now);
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
 * @returns {{ shellTools: Set<string>, minSeconds: number, maxWaitMs: number }} the active settings.
 */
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
    // "malformed falls back to the default" rule.
    const pollRepeat = typeof raw.pollRepeat === 'number'
        && Number.isFinite(raw.pollRepeat) && raw.pollRepeat >= 0
        ? Math.floor(raw.pollRepeat)
        : POLL_REPEAT_LIMIT;
    const pollWindowMs = typeof raw.pollWindowMs === 'number'
        && Number.isFinite(raw.pollWindowMs) && raw.pollWindowMs > 0
        ? raw.pollWindowMs
        : POLL_WINDOW_MS;
    const listed = Array.isArray(raw.shellTools)
        ? raw.shellTools.filter(tool => typeof tool === 'string' && tool !== '')
        : [];
    return {
        shellTools: listed.length > 0 ? new Set(listed) : SHELL_TOOLS,
        minSeconds,
        maxWaitMs,
        pollRepeat,
        pollWindowMs,
    };
}

/** Flags that make an otherwise long-running command print something and return. */
const SHORT_CIRCUIT = [/^--version$/u, /^--help$/u, /^-v$/u, /^-h$/u];

/** Follow-mode flags shared by the log readers (`-F` is tail's `--follow --retry`). */
const FOLLOW = [/^-f$/u, /^-F$/u, /^--follow(=.*)?$/u];

/**
 * Blank out the lines between an opener and its terminator.
 *
 * Heredoc bodies and PowerShell here-string bodies are the same shape to this
 * file: file contents or source text, not commands. Reading the body as a
 * command line refuses an innocent script writer, and — worse — an embedded
 * loop reads as a shell loop and the apostrophes inside it close `stripQuoted`
 * at the wrong place, exposing the rest of the body to every later stage.
 *
 * The opener is found by `openOf`, which returns the terminator a line opens
 * or `''` when it opens none. The terminator line is blanked too; what follows
 * it is a command again.
 *
 * @param {string} command - the raw shell command.
 * @param {(line: string) => string} openOf - finds the opener on one line.
 * @returns {string} the command with the bodies blanked out.
 */
function dropBodies(command, openOf) {
    const lines = command.split('\n');
    if (lines.length === 1) return command;
    const kept = [];
    let terminator = '';
    for (const line of lines) {
        if (terminator !== '') {
            if (line.trim() === terminator) terminator = '';
            kept.push('');
            continue;
        }
        kept.push(line);
        const opened = openOf(line);
        if (opened !== '') terminator = opened;
    }
    return kept.join('\n');
}

/**
 * The terminator a line's PowerShell here-string opener names, or `''`.
 *
 * `$script = @' … '@` — and the `@" … "@` form — opens at the end of a line.
 *
 * @param {string} line
 * @returns {string}
 */
function hereStringTerminator(line) {
    const opened = /@(['"])\s*$/u.exec(line);
    return opened === null ? '' : `${opened[1]}@`;
}

/**
 * Drop PowerShell here-string bodies.
 *
 * @param {string} command - the raw shell command.
 * @returns {string} the command with here-string bodies blanked out.
 */
function dropHereStrings(command) {
    if (!command.includes("@'") && !command.includes('@"')) return command;
    return dropBodies(command, hereStringTerminator);
}

/**
 * Drop heredoc bodies.
 *
 * `cat > run.sh <<'EOF'` is followed by file contents, not by commands.
 *
 * @param {string} command - the raw shell command.
 * @returns {string} the command with heredoc bodies blanked out.
 */
function dropHeredocs(command) {
    if (!command.includes('<<')) return command;
    return dropBodies(command, (line) => line.includes('<<<') ? '' : heredocTerminator(line));
}

/**
 * Find a heredoc opener in one line, ignoring `<<` inside quotes and arithmetic.
 *
 * `echo "a << b"` is an echo of four characters, not the start of a heredoc.
 * Taking it as one blanks the following line and hides a real block.
 *
 * `x=$((1<<n))` is a bit shift, not a heredoc, and treating it as one would
 * blank the line after it — which is how `x=$((1<<n))` followed by `sleep 300`
 * used to slip through.
 *
 * @param {string} line
 * @returns {string} the delimiter, or an empty string when the line opens none.
 */
function heredocTerminator(line) {
    let quote = '';
    // `$((1<<n))` and `(( x = 1<<3 ))` shift bits; that `<<` opens no heredoc.
    let arithmetic = 0;
    for (let i = 0; i < line.length; i += 1) {
        const char = line[i];
        if (quote !== '') {
            if (char === quote) quote = '';
            continue;
        }
        if (char === '"' || char === "'") {
            quote = char;
            continue;
        }
        if (char === '(' && line[i + 1] === '(') {
            arithmetic += 1;
            i += 1;
            continue;
        }
        if (arithmetic > 0 && char === ')' && line[i + 1] === ')') {
            arithmetic -= 1;
            i += 1;
            continue;
        }
        if (char !== '<' || line[i + 1] !== '<') continue;
        if (arithmetic > 0) continue;
        const match = /^<<-?\s*(?:'([^']*)'|"([^"]*)"|([A-Za-z_][A-Za-z0-9_]*))/u.exec(line.slice(i));
        if (match !== null) return match[1] ?? match[2] ?? match[3] ?? '';
    }
    return '';
}

/**
 * Remove quoted text so `echo "sleep 240"` is not read as a sleep call.
 *
 * A quote only opens a passage when a matching quote follows it. Taking a lone
 * apostrophe as an opening quote — `git commit -m don't` — would blank out the
 * rest of the line and hide a real block, so an unpaired quote stays literal
 * text and the tail keeps being analyzed.
 *
 * The passage is replaced with one placeholder word rather than a single space,
 * so a quoted argument still counts as one word: in `for m in "" "-M:8G"; do …
 * done` the list length decides how many times the body runs, and collapsing the
 * quotes to nothing would read the loop as a single pass.
 *
 * @param {string} command
 * @returns {string}
 */
function stripQuoted(command) {
    let out = '';
    let i = 0;
    while (i < command.length) {
        const char = command[i];
        if (char === '"' || char === "'") {
            const closing = command.indexOf(char, i + 1);
            if (closing < 0) {
                out += char;
                i += 1;
                continue;
            }
            out += ' quoted ';
            i = closing + 1;
            continue;
        }
        out += char;
        i += 1;
    }
    return out;
}

/**
 * Remove descriptor redirections so `2>&1` is not mistaken for a background `&`.
 *
 * @param {string} text - quote-stripped command line.
 * @returns {string}
 */
function dropRedirections(text) {
    return text
        .replace(/\d*>&\d*/gu, ' ')
        .replace(/&>>?/gu, ' ')
        .replace(/<\d*&/gu, ' ');
}

/**
 * Split a command line into its simple-command segments, so per-command checks
 * do not run across `&&`, `||`, `;`, `|`, `&`, or line breaks. A lone `\r`
 * separates commands too: old Mac and some Windows-produced scripts use it.
 *
 * A segment ended by a bare `&` was backgrounded: the shell returns at once, so
 * its delay costs nothing and it must not be refused.
 *
 * @param {string} text - quote-stripped command line.
 * @returns {{ text: string, background: boolean }[]}
 */
function segments(text) {
    const parts = text.split(/(&&|\|\||[;|\r\n]|&)/u);
    const out = [];
    for (let i = 0; i < parts.length; i += 2) {
        const body = (parts[i] ?? '').trim();
        if (body === '') continue;
        out.push({ text: body, background: parts[i + 1] === '&' });
    }
    return out;
}

/** Words that may precede the real command in a segment. */
const WRAPPERS = new Set(['sudo', 'env', 'nohup', 'time', 'command', 'exec', 'nice', 'stdbuf']);

/**
 * Options each wrapper consumes a separate value for, so that value is skipped
 * instead of being read as the command word (`sudo -u root sleep 300`).
 */
const WRAPPER_VALUE_OPTIONS = new Map([
    ['sudo', new Set(['-u', '--user', '-g', '--group', '-p', '--prompt', '-C', '--close-from', '-r', '--role', '-t', '--type', '-D', '--chdir', '-R', '--chroot', '-T', '--command-timeout', '-U', '--other-user'])],
    ['env', new Set(['-u', '--unset', '-C', '--chdir', '-S', '--split-string', '-P', '--path'])],
    ['nice', new Set(['-n', '--adjustment'])],
    ['time', new Set(['-f', '--format', '-o', '--output'])],
    ['stdbuf', new Set(['-i', '--input', '-o', '--output', '-e', '--error'])],
    ['exec', new Set(['-a'])],
]);

/** Busybox-style dispatchers: the applet that follows is the real command. */
const MULTICALL = new Set(['busybox']);

/** Runners that execute the command named after them. */
const LAUNCHERS = new Set(['npx', 'bunx', 'pnpx']);
const LAUNCHER_VALUE_OPTIONS = new Set(['-p', '--package', '-c', '--call']);

/** Package managers, whose `dlx`/`exec` subcommand runs another command. */
const PACKAGE_MANAGERS = new Set(['npm', 'pnpm', 'yarn', 'bun']);

/** The basename of a path-like word, without a Windows executable suffix. */
function basename(word) {
    const base = word.split(/[\\/]/u).pop() ?? '';
    return base.replace(/\.(?:exe|cmd|bat)$/iu, '').toLowerCase();
}

/**
 * Step over a wrapper and its own options.
 *
 * @param {string} wrapper - lower-cased wrapper word.
 * @param {string[]} words - the segment's words.
 * @param {number} start - index just after the wrapper.
 * @returns {number | null} index of the wrapper's command, or null when the
 *   wrapper never runs a command (`command -v sleep` only prints a path).
 */
function skipWrapperOptions(wrapper, words, start) {
    const valueOptions = WRAPPER_VALUE_OPTIONS.get(wrapper);
    let i = start;
    while (i < words.length) {
        const token = words[i];
        if (token === '--') return i + 1;
        if (!token.startsWith('-')) return i;
        // `command -v` / `-V` look the command up instead of running it.
        if (wrapper === 'command' && (token === '-v' || token === '-V')) return null;
        i += valueOptions !== undefined && valueOptions.has(token) ? 2 : 1;
    }
    return i;
}

/**
 * Step over a runner and its options.
 *
 * @param {string[]} words - the segment's words.
 * @param {number} start - index just after the runner.
 * @returns {number} index of the command the runner will start.
 */
function skipLauncherOptions(words, start) {
    let i = start;
    while (i < words.length && words[i].startsWith('-')) {
        i += LAUNCHER_VALUE_OPTIONS.has(words[i]) ? 2 : 1;
    }
    return i;
}

/**
 * Strip a leading PowerShell assignment, leaving the statement it assigns.
 *
 * PowerShell writes `$out = sleep 300`, and the value after `=` may itself be a
 * command — the assignment does not hide it, it only prefixes it. Splitting on
 * whitespace leaves `$out`, `=`, `sleep`, so a word-level test would either take
 * `$out` for the command or drop `sleep` along with the operator. Stripping the
 * prefix from the text keeps `sleep 300` as the statement, which is what runs.
 *
 * Also covers the no-space form (`$out=sleep 300`), member and scoped targets
 * (`$a.b`, `$script:x`, `$env:PATH`) and `$null =`. Only a `$`-prefixed left side
 * is stripped: `$x sleep 300` is not valid PowerShell, and leaving it alone keeps
 * the rule from guessing.
 *
 * @param {string} segment
 * @returns {string} the segment with any leading assignment prefix removed.
 */
function stripAssignment(segment) {
    let text = segment;
    // A few in a row is legal (`$a = $b = sleep 300`); the cap stops a pathological
    // line from spinning the loop.
    for (let i = 0; i < 8; i += 1) {
        const stripped = text.replace(/^\s*\$[\w.:]+\s*=\s*/u, '');
        if (stripped === text) break;
        text = stripped;
    }
    return text;
}

/**
 * The command word of a segment, with leading assignments, wrappers, and
 * command runners skipped.
 *
 * The word is reduced to its basename so `/usr/bin/sleep`, `./sleep`, `../bin/sleep`
 * and `C:/Windows/System32/PING.EXE` all compare as `sleep` / `ping`. Only a plain
 * basename is produced; no filesystem lookup happens here.
 *
 * @param {string} segment
 * @returns {{ word: string, args: string[] } | null} null when the segment never
 *   runs a command.
 */
function commandOf(segment) {
    const words = stripAssignment(segment).split(/\s+/u).filter(word => word !== '');
    let i = 0;
    while (i < words.length) {
        const word = basename(words[i]);
        // `VAR=value` prefixes are not the command itself.
        if (/^[A-Za-z_][A-Za-z0-9_]*=/u.test(words[i])) { i += 1; continue; }
        if (MULTICALL.has(word)) { i += 1; continue; }
        if (WRAPPERS.has(word)) {
            const next = skipWrapperOptions(word, words, i + 1);
            if (next === null) return null;
            i = next;
            continue;
        }
        if (LAUNCHERS.has(word)) { i = skipLauncherOptions(words, i + 1); continue; }
        if (PACKAGE_MANAGERS.has(word) && (words[i + 1] === 'dlx' || words[i + 1] === 'exec')) {
            i += 2;
            continue;
        }
        break;
    }
    const raw = words[i] ?? '';
    return { word: basename(raw), args: words.slice(i + 1) };
}

/** Whether any argument matches one of the given patterns. */
function hasArg(args, patterns) {
    return args.some(arg => patterns.some(pattern => pattern.test(arg)));
}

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
 * The foreground delay a `sleep` / `Start-Sleep` invocation asks for.
 *
 * Handles the flag form (`-Seconds 60`, `-Milliseconds:30000`, the `-s` / `-m`
 * prefixes PowerShell allows) and the positional form (`Start-Sleep 60`). A
 * non-literal argument such as `$t` is not evaluated, which fails open.
 *
 * @param {string[]} args
 * @returns {number | null} seconds, or null when no literal delay is present.
 */
function sleepSeconds(args) {
    for (let i = 0; i < args.length; i += 1) {
        const token = args[i];
        for (const [pattern, scale] of [[SECOND_FLAG, 1], [MILLI_FLAG, 0.001]]) {
            const match = pattern.exec(token);
            if (match === null) continue;
            const seconds = toSeconds(match[1] ?? args[i + 1]);
            return seconds === null ? null : seconds * scale;
        }
        if (!token.startsWith('-')) return toSeconds(token);
    }
    return null;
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
 * `-h` / `--help` / `-V` / `--version` print usage and return in milliseconds on
 * both, and were the one false refusal found in the real command corpus.
 *
 * @param {string[]} args
 * @param {string} platform - `process.platform` of the running host.
 * @returns {boolean} whether the invocation ends on its own.
 */
function pingBounded(args, platform) {
    if (hasArg(args, [/^--?h(?:elp)?$/u, /^--version$/u, /^-V$/u, /^-\?$/u])) return true;
    if (pingHasCount(args)) return true;
    return platform === 'win32' && !args.includes('-t');
}

/** Script names that start a long-running dev server. */
const DEV_SCRIPTS = new Set(['start', 'dev', 'serve', 'watch']);

/** `vite` subcommands that build and exit. */
const VITE_ONE_SHOT = new Set(['build', 'optimize']);

/**
 * Whether a command starts a dev server that never returns on its own.
 *
 * @param {string} word - lower-cased command word.
 * @param {string[]} args
 * @returns {string | null} a reason, or null when the command returns.
 */
function devServerReason(word, args) {
    if (word === 'vite') {
        if (hasArg(args, SHORT_CIRCUIT)) return null;
        const sub = args.find(arg => !arg.startsWith('-')) ?? '';
        return VITE_ONE_SHOT.has(sub) ? null : 'a dev server that never returns';
    }
    if (word === 'nodemon') {
        return hasArg(args, SHORT_CIRCUIT) ? null : 'a dev server that never returns';
    }
    if (word === 'webpack') {
        return args.includes('serve') ? 'a dev server that never returns' : null;
    }
    if (PACKAGE_MANAGERS.has(word)) {
        const positional = args.filter(arg => !arg.startsWith('-'));
        const first = positional[0] ?? '';
        const script = first === 'run' || first === 'run-script' ? positional[1] ?? '' : first;
        return DEV_SCRIPTS.has(script) ? 'a dev server that never returns' : null;
    }
    return null;
}

/** `Start-Sleep` anywhere in a command, including inside a PowerShell block. */
const START_SLEEP = /(?:^|[;&|({\n]|\s)Start-Sleep(?=\s|$)([^\n;|&}]*)/giu;

/**
 * Commands that stop and wait for a person instead of returning on their own.
 *
 * A different failure from a sleep: the delay has no end, and the prompt is
 * usually invisible — the agent sees a call that simply never returns. `sudo`
 * without `-n` asks for a password on a terminal nobody reads; `ssh` without
 * `BatchMode` asks the same; `vim` and `less` wait for keystrokes.
 *
 * Recognised by the command word plus the flag that would make it
 * non-interactive. The `safe` list holds only flags that genuinely remove the
 * prompt; anything absent is refused rather than guessed at.
 */
const INTERACTIVE_TOOLS = new Map([
    ['sudo', { safe: [/^-n$/u, /^--non-interactive$/u], why: '`sudo` waits for a password' }],
    ['ssh', { safe: [/^-o$/u, /^-T$/u], why: '`ssh` waits for a password or host-key answer' }],
    ['scp', { safe: [/^-o$/u], why: '`scp` waits for a password or host-key answer' }],
    ['sftp', { safe: [/^-o$/u], why: '`sftp` waits for a password' }],
    ['less', { safe: [/^-[A-Za-z]*F[A-Za-z]*$/u, /^--quit-if-one-screen$/u], why: '`less` waits for keystrokes' }],
    ['more', { safe: [], why: '`more` waits for keystrokes' }],
    ['vi', { safe: [], why: '`vi` is a full-screen editor' }],
    ['vim', { safe: [], why: '`vim` is a full-screen editor' }],
    ['nvim', { safe: [], why: '`nvim` is a full-screen editor' }],
    ['nano', { safe: [], why: '`nano` is a full-screen editor' }],
    ['emacs', { safe: [/^--batch$/u], why: '`emacs` at a terminal waits for keystrokes' }],
    ['top', { safe: [/^-b$/u, /^--batch-mode$/u], why: '`top` runs a full-screen display' }],
    ['htop', { safe: [], why: '`htop` runs a full-screen display' }],
    ['man', { safe: [], why: '`man` opens a pager' }],
]);

/**
 * Interpreters whose bare form reads stdin forever.
 *
 * Handled apart from {@link INTERACTIVE_TOOLS} because the decision is not a flag
 * lookup: `node test/x.mjs` and `python setup.py` run a file and exit, which is
 * exactly what a batch call looks like. Only the form with no script argument
 * waits.
 */
const INTERPRETERS = new Set(['node', 'python', 'python3', 'irb', 'psql', 'mysql', 'redis-cli', 'sqlite3', 'ghci']);

/**
 * Flags that put an interpreter in batch mode instead of a REPL.
 *
 * Help and version flags are not listed: `interactiveReason` checks
 * {@link SHORT_CIRCUIT} on every interpreter before it looks at the first
 * argument, so a `--version` here would be unreachable.
 */
const BATCH_FLAGS = new Set([
    '-c', '--command', '--eval', '-e', '-m', '--module', '-p', '--print',
    '-f', '--file', '--execute', '-q', '--quiet', '-batch', '--batch',
]);

/**
 * Interpreters that take a database or module name as their first argument and
 * still open a prompt — `psql mydb` connects and waits, it does not run a file.
 *
 * They are excluded from the "a bare non-flag argument means batch" shortcut,
 * which is right for `node script.mjs` and wrong here.
 */
const PROMPT_WITH_ARGUMENT = new Set(['psql', 'mysql', 'redis-cli', 'sqlite3', 'ghci', 'irb']);

/** Flags that make a file command ask before each action. */
const CONFIRM_FLAGS = [/^-i$/u, /^--interactive$/u];

/** Commands whose `-i` prompts before each action. */
const CONFIRM_TOOLS = new Set(['rm', 'cp', 'mv', 'ln']);

/**
 * The first word of a segment, before any wrapper is skipped.
 *
 * `commandOf` steps over `sudo` to reach the command it runs, which is right for
 * a delay — `sudo sleep 300` blocks because of the sleep — but wrong for an
 * interactive check, where `sudo` itself is the thing that prompts. The
 * wrapper's own flags are still needed, so this returns the bare word and its
 * arguments without following it anywhere.
 *
 * @param {string} segment
 * @returns {{ word: string, args: string[] } | null}
 */
function headOf(segment) {
    const words = stripAssignment(segment).split(/\s+/u).filter(word => word !== '');
    let i = 0;
    while (i < words.length && /^[A-Za-z_][A-Za-z0-9_]*=/u.test(words[i])) i += 1;
    if (i >= words.length) return null;
    return { word: basename(words[i]), args: words.slice(i + 1) };
}

/**
 * The reason a command waits for a person, if any.
 *
 * @param {string} segment - one simple command, quote-stripped.
 * @returns {string | null} a reason, or null when the command runs unattended.
 */
function interactiveReason(segment) {
    const parsed = headOf(segment);
    if (parsed === null) return null;
    const { word, args } = parsed;

    const tool = INTERACTIVE_TOOLS.get(word);
    if (tool !== undefined) {
        // `--version` / `--help` print and return for every one of these.
        if (hasArg(args, SHORT_CIRCUIT)) return null;
        if (tool.safe.some(pattern => hasArg(args, [pattern]))) return null;
        return tool.why;
    }

    if (CONFIRM_TOOLS.has(word) && hasArg(args, CONFIRM_FLAGS)) {
        return `\`${word} -i\` asks before each action`;
    }

    // An interpreter asked to run a file exits when the file ends; only a form with
    // no script and no batch flag reads stdin. `node test/x.mjs` and `python
    // setup.py` are batch; a database client given a name is not — it connects and
    // waits for input.
    if (INTERPRETERS.has(word)) {
        if (hasArg(args, SHORT_CIRCUIT)) return null;
        const first = args.find(arg => arg !== '');
        if (first === undefined) return `an interactive \`${word}\` reads stdin forever`;
        if (BATCH_FLAGS.has(first)) return null;
        const prompts = PROMPT_WITH_ARGUMENT.has(word);
        // A bare script argument runs a file and exits, unless this client treats
        // its first argument as a database to open.
        if (!first.startsWith('-') && !prompts) return null;
        if (/^-i$/u.test(first) || /^--interactive$/u.test(first)) {
            return `\`${word} -i\` starts an interactive session`;
        }
        if (prompts) return `\`${word}\` without a batch flag opens a prompt`;
        // Unknown flag: the run may still be a script (`-X utf8 file.py`), so this
        // fails open rather than refusing a batch invocation.
        return null;
    }

    // `docker run/exec -it` hands the container the terminal.
    if (word === 'docker' || word === 'podman') {
        const verb = args.find(arg => !arg.startsWith('-')) ?? '';
        if ((verb === 'run' || verb === 'exec') && hasArg(args, [/^-[a-z]*i[a-z]*$/u, /^--interactive$/u])) {
            return `\`${word} ${verb} -i\` attaches an interactive terminal`;
        }
    }

    return null;
}

/**
 * A `for`/`while`/`until` loop body that reaches a foreground `sleep N`.
 *
 * `segments()` runs first and splits `do sleep 30; done` at its separators, so
 * the body is already in pieces by the time a per-segment check sees it. What
 * those pieces still share is the loop that encloses them, which is why the loop
 * is matched on the whole text before segmenting.
 *
 * The iteration count is only read when it is written literally: `$(seq 1 40)`
 * or a plain word list. `while true` has no count, so one pass is assumed — the
 * command is still refused, because a loop whose sleep is already over the
 * threshold blocks at least that long per pass.
 */
const LOOP_SLEEP = /\b(?:for|while|until)\b([\s\S]{0,300}?)\bdo\b([\s\S]{0,2000}?)\bdone\b/giu;

/**
 * A foreground `sleep N` inside a loop body: not in a comment.
 *
 * Whether the sleep is backgrounded is decided by the caller, not here: the
 * same `sleep 30 &` is harmless in `sleep 30 & echo ok` and blocking in
 * `while true; do sleep 30 & wait; done`, and only the body around it tells
 * the two apart.
 */
const LOOP_BODY_SLEEP = /(?:^|[;&|(\n]|\bdo\b|\bthen\b|\belse\b)\s*sleep\s+(\d+(?:\.\d+)?)([smhd]?)?\b/giu;

/** A loop header whose condition is a literal that never changes. */
const UNBOUNDED_LOOP = /^\s*(?:true|:)\s*;?\s*$/iu;

/**
 * Drop whole-line comments.
 *
 * The per-segment pass never mistakes `# sleep 300` for a sleep — `#` is
 * the command word there — but the loop match runs on the whole text and
 * reads a commented-out loop as a real one. Only a `#` at the start of a
 * line (after whitespace) is a comment; heredoc bodies are already gone by
 * this point, so a `#` inside one was never a command anyway.
 *
 * @param {string} text - quote-stripped command text.
 * @returns {string}
 */
function dropCommentLines(text) {
    return text.replace(/^[ \t]*#[^\n]*/gmu, '');
}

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
    // The text is already quote-stripped, so every quoted item is the one
    // placeholder word `quoted` and a plain word count is exact.
    const words = list[1].match(/\S+/gu) ?? [];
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
        const amount = toSeconds(`${sleep[1]}${sleep[2] ?? ''}`);
        if (amount === null) continue;
        if (!waits && /^\s*&/u.test(text.slice((sleep.index ?? 0) + sleep[0].length))) continue;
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
 * inventing time it cannot see. A nested loop is matched by the outer one and
 * its body sleeps are summed, which errs toward refusing a genuinely long call.
 *
 * @param {string} text - quote-stripped, heredoc-free command text.
 * @param {number} minSeconds - shortest foreground hold worth refusing.
 * @returns {string | null}
 */
function loopReason(text, minSeconds) {
    for (const match of dropCommentLines(text).matchAll(LOOP_SLEEP)) {
        const header = match[1] ?? '';
        const body = match[2] ?? '';
        const unbounded = UNBOUNDED_LOOP.test(header);
        // `sleep 30 &` returns at once — unless the body waits for it.
        const waits = LOOP_BODY_WAIT.test(body);
        let perPass = sleepTotal(body, waits);
        if (perPass === null) perPass = sleepTotal(header);
        if (unbounded) return 'a `while true` loop that never returns';
        if (perPass === null) continue;
        const iterations = loopIterations(header);
        const total = perPass * iterations;
        if (total < minSeconds) continue;
        return iterations > 1
            ? `a loop holding ${total}s in the foreground (${iterations} x ${perPass}s)`
            : `a ${total}s foreground sleep in a loop`;
    }
    return null;
}

/**
 * The reason a blocking wait is too long, if any.
 *
 * Both tools accept a `timeout_ms` ceiling and return the moment their condition
 * is met, so the requested ceiling is a budget, not a planned delay. Capping it
 * does not forbid waiting: it forces the wait back into a step boundary, where
 * the agent can look at the job and decide again instead of sitting frozen for
 * the whole ceiling. A malformed or absent `timeout_ms` takes the host default,
 * which fails open.
 *
 * This judge sees only the call, so it cannot know that the waited-on job has
 * already settled and the call would return at once; such a call is refused too.
 * That costs one extra tool call and no lost work, because the retry carries a
 * shorter ceiling and returns the output immediately.
 *
 * @param {string} toolName
 * @param {Record<string, unknown>} args
 * @param {number} maxWaitMs - longest blocking wait worth allowing.
 * @returns {string | null} a reason, or null when the wait is bounded.
 */
function waitReason(toolName, args, maxWaitMs) {
    if (!WAIT_TOOLS.has(toolName)) return null;
    // `job_output` without `wait: true` reads what is already there and returns.
    if (toolName === 'job_output' && args.wait !== true) return null;
    const requested = typeof args.timeout_ms === 'number' && Number.isFinite(args.timeout_ms)
        ? args.timeout_ms
        : DEFAULT_WAIT_MS;
    if (requested <= maxWaitMs) return null;
    return `a ${Math.round(requested / 1000)}s blocking wait`;
}

/**
 * Prefix on every reason `findInteractive` returns.
 *
 * The two classes need different handling — a delay is excused by
 * `run_in_background`, an interactive command is not — so the caller has to be
 * able to tell them apart without re-parsing prose. The prefix is a marker, not
 * part of the sentence shown to the model.
 */
export const INTERACTIVE_PREFIX = 'interactive: ';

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
    return stripQuoted(dropRedirections(dropHeredocs(dropHereStrings(scoped))));
}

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
    const text = prepare(command);
    return text === null ? null : interactiveIn(text);
}

/** {@link findInteractive} on already-prepared text. */
function interactiveIn(text) {
    for (const { text: body } of segments(text)) {
        const reason = interactiveReason(body);
        if (reason !== null) return `${INTERACTIVE_PREFIX}${reason}`;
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
    return text === null ? null : blockingIn(text, minSeconds, platform);
}

/** {@link findBlocking} on already-prepared text. */
function blockingIn(text, minSeconds, platform = process.platform) {

    // PowerShell has its own delay cmdlet, which may sit inside a block.
    for (const match of text.matchAll(START_SLEEP)) {
        const args = (match[1] ?? '').split(/\s+/u).filter(word => word !== '');
        const seconds = sleepSeconds(args);
        if (seconds !== null && seconds >= minSeconds) return `a ${seconds}s foreground sleep`;
    }

    // A loop hides its delay from the per-segment check, so it is matched first.
    const loop = loopReason(text, minSeconds);
    if (loop !== null) return loop;

    for (const { text: body, background } of segments(text)) {
        // `cmd &` returns immediately, so it never holds the turn.
        if (background) continue;
        const parsed = commandOf(body);
        if (parsed === null) continue;
        const { word, args } = parsed;

        // POSIX `sleep` and the PowerShell `Sleep` alias.
        if (word === 'sleep' || word === 'start-sleep') {
            const seconds = sleepSeconds(args);
            if (seconds !== null && seconds >= minSeconds) return `a ${seconds}s foreground sleep`;
            continue;
        }

        // `tail -f` / `-F` / `--follow` never returns on its own.
        if (word === 'tail' && hasArg(args, FOLLOW)) {
            return 'a following `tail` that never returns';
        }

        // `watch` re-runs its command forever.
        if (word === 'watch') {
            if (hasArg(args, SHORT_CIRCUIT)) continue;
            return 'a `watch` loop that never returns';
        }

        // `ping` without a bound runs until interrupted. What counts as a bound
        // differs per platform, so the rule lives in pingBounded().
        if ((word === 'ping' || word === 'ping6') && !pingBounded(args, platform)) {
            return 'a `ping` without a count that never returns';
        }

        // Follow-mode log readers. `-f` only means follow after a `logs` verb:
        // `docker build -f Dockerfile` and `kubectl apply -f x.yaml` name a file,
        // so the flag alone must not match. Testing for the `logs` token instead
        // of a fixed position keeps `docker compose -f box.yml logs -f` working,
        // because compose's own global options would shift the verb along.
        if (word === 'journalctl' && hasArg(args, FOLLOW)) {
            return 'a follow-mode log reader that never returns';
        }
        // Only flags after the `logs` verb count: `docker compose -f box.yml logs`
        // names a compose file, and that `-f` is not a follow.
        const logsAt = args.indexOf('logs');
        if ((word === 'docker' || word === 'docker-compose' || word === 'kubectl')
            && logsAt >= 0 && hasArg(args.slice(logsAt + 1), FOLLOW)) {
            return 'a follow-mode log reader that never returns';
        }

        // Dev servers are foreground processes by nature.
        const server = devServerReason(word, args);
        if (server !== null) return server;
    }
    return null;
}

/**
 * The direction to try next, keyed by the shape of what was refused.
 *
 * These are directions, not replacement commands. The guard sees one command and
 * no context: a `sleep 300` may be waiting for a process, for a service to come
 * up, or may be padding that does not belong at all, and the three need different
 * fixes. Naming one concrete rewrite would be wrong in the other two cases, and a
 * wrong instruction is worse than a general one because the agent follows it and
 * then fails. What is safe to say is which *kind* of change to consider — that
 * holds whatever the surrounding context turns out to be.
 *
 * The mapping reads the reason this file itself produced, so it stays in step with
 * the detector: a new reason that matches nothing falls back to the generic line.
 *
 * @param {string} reason - the reason `findBlocking` or `waitReason` returned.
 * @returns {string} one sentence naming the next step.
 */
function guidanceFor(reason) {
    // An interactive command needs the flag that removes the prompt; sending it to
    // the background would hang it instead of fixing it, so this comes first.
    if (reason.startsWith(INTERACTIVE_PREFIX)) {
        return 'Make it non-interactive — pass the flag that removes the prompt '
            + '(`sudo -n`, `ssh -o BatchMode=yes`, `python -c`, `psql -c`, `docker run -d`) — '
            + 'or drop it if it only prints and is not needed.';
    }
    // `watch date` says "loop" too, so the watch case is checked before the loop
    // case; the two need different advice, and the word overlap is unavoidable.
    if (reason.includes('watch')) {
        return 'Start it in a background job and collect it with job_output; a command that '
            + 're-runs itself is meant to outlive the step that starts it.';
    }
    // Checked before the sleep branch: a loop's reason also mentions a sleep.
    if (reason.includes('loop')) {
        return 'Decide what the loop is really waiting for. If it polls a condition, lift the '
            + 'check out of the loop and call it once per step instead; if the loop is genuine '
            + 'work, run the whole loop in a background job and collect it later.';
    }
    if (reason.includes('foreground sleep')) {
        return 'Say what the delay is waiting for. If it is an external condition, replace the '
            + 'fixed wait with one bounded check; if it only pads time, drop it; if the pause is '
            + 'genuinely part of the work, run it in a background job.';
    }
    if (reason.includes('follow') || reason.includes('tail')) {
        return 'Read the end of the log once instead of following it, or run the follower in a '
            + 'background job and collect what it has written so far.';
    }
    if (reason.includes('dev server')) {
        return 'Start it in a background job and collect it with job_output; a server is meant '
            + 'to outlive the step that starts it.';
    }
    if (reason.includes('ping')) {
        return 'Bound the run with a packet count, or start it in a background job.';
    }
    return 'Start it in a background job and collect it with job_output, or add a bound so it '
        + 'returns on its own.';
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
    const { shellTools, minSeconds, maxWaitMs, pollRepeat, pollWindowMs } = resolveSettings(config);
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
    let lastLogAt = 0;
    let suppressed = 0;
    const note = (reason) => {
        try {
            const now = Date.now();
            if (logged >= LOG_LIMIT || now - lastLogAt < LOG_GAP_MS) {
                suppressed += 1;
                return;
            }
            logged += 1;
            lastLogAt = now;
            const tail = suppressed === 0 ? '' : ` (${suppressed} more refusal(s) not logged)`;
            suppressed = 0;
            ctx.logger?.warn?.(`[dsh-sleep-guard] refused ${reason}${tail}`);
        } catch {
            // A broken logger is not worth failing a tool call over.
        }
    };
    // An agent that has been refused several times is usually rephrasing the same
    // intent rather than changing the approach. Saying so is cheaper than another
    // round of "a different command that blocks the same way", and it needs no
    // judgement about the command itself.
    let refused = 0;
    const countTail = () => {
        refused += 1;
        return refused >= REPEAT_AT
            ? ` This is refusal #${refused} in this session: rephrasing the same intent will keep `
                + 'failing, so change the approach rather than the wording.'
            : '';
    };
    // Records a run and reports how many times the command has now run inside the
    // window. Only reached for calls that are about to be allowed, so a refusal
    // never advances the count: a refused command did not run, and letting it
    // count would make the table grow from attempts rather than executions.
    const countPoll = pollRepeat > 0
        ? createPollCounter(pollRepeat, pollWindowMs)
        : () => 0;
    const guardDisposer = ctx.tools.guard((exec) => {
        try {
            const toolName = typeof exec?.name === 'string' ? exec.name : '';
            const args = exec?.arguments;
            if (args === null || typeof args !== 'object') return undefined;
            // A blocking wait costs the turn exactly like a foreground delay, but
            // it carries a ceiling instead of a command, so it is judged first.
            const waiting = waitReason(toolName, args, maxWaitMs);
            if (waiting !== null) {
                note(waiting);
                return `Refusing ${waiting}: it would hold the whole turn. `
                    + `Pass a timeout_ms of ${maxWaitMs} or less, or read the job with `
                    + `job_output({ wait: false }) between steps and decide again.${countTail()}`;
            }
            if (!shellTools.has(toolName)) return undefined;
            // File contents are not part of this call; do not read or guess them.
            if (typeof args.script_path === 'string' && args.script_path !== '') return undefined;
            const command = args.command;
            // Two classes, exempted differently. A delay is excused by
            // `run_in_background`, because the job returns at once. A command that
            // waits for a person is not: a background job has no stdin, so it
            // hangs, never settles, and never notifies. The text is prepared
            // once and read by both finders.
            const text = prepare(command);
            const interactive = text === null ? null : interactiveIn(text);
            const backgrounded = args.run_in_background === true;
            const blocking = interactive !== null
                ? interactive
                : (backgrounded || text === null ? null : blockingIn(text, minSeconds));
            if (blocking !== null) {
                note(blocking);
                const consequence = interactive !== null
                    ? 'a background job has no stdin'
                    : 'it would hold the whole turn';
                return `Refusing ${blocking.replace(INTERACTIVE_PREFIX, '')}: ${consequence}. `
                    + `${guidanceFor(blocking)}${countTail()}`;
            }
            // Polling: the same check run over and over instead of waiting properly.
            // Counted for foreground calls only — a backgrounded command is not the
            // shape this rule is about, and a refused command never ran, so it is
            // not counted either (see below).
            if (pollRepeat > 0 && !backgrounded) {
                const repeats = countPoll(command, Date.now());
                if (repeats > pollRepeat) {
                    note(`a command repeated ${repeats} times in ${Math.round(pollWindowMs / 1000)}s`);
                    return `Refusing to run the same command ${repeats} times in `
                        + `${Math.round(pollWindowMs / 1000)}s: that is polling, and each round costs a full turn. `
                        + 'Wait properly instead — start the work with run_in_background and collect it '
                        + `with job_output, or end the turn and let the completion notice wake you.${countTail()}`;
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

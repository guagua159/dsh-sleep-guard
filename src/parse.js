/**
 * Command words: wrappers, runners and the options each consumes, so the
 * real command behind `sudo -u root sleep 300` or `npx vite` is read.
 */

// Only what another module actually reads is exported. `WRAPPERS`, `basename`,
// `PACKAGE_MANAGERS`, `commandChain` and `hasArg` have callers outside this
// file; the rest are private to the walk below, and exporting them invited
// callers to reach past the chain instead of reading it.
export {
    WRAPPERS,
    PACKAGE_MANAGERS,
    basename,
    commandChain,
    commandOf,
    hasArg,
    firstOperand,
    ownOptions,
    positionals,
};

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

/**
 * Index of the first word that is neither an option nor the value of one.
 *
 * Shared by every CLI reader in this package: an option that takes a separate
 * value (`pnpm -C app dev`, `docker -H tcp://x run`) must consume that value, or
 * it is read as a subcommand / script name. Joined forms (`--opt=value`) need
 * no table entry.
 *
 * @param {string[]} words
 * @param {Set<string>} valueOptions
 * @returns {number}
 */
function firstOperand(words, valueOptions) {
    for (let i = 0; i < words.length; i += 1) {
        const word = words[i];
        if (!word.startsWith('-')) return i;
        if (word === '--') return i + 1;
        if (valueOptions.has(word) && i + 1 < words.length) i += 1;
    }
    return words.length;
}

/** The words before the first operand, the values of value options excluded. */
function ownOptions(words, valueOptions) {
    const own = [];
    for (let i = 0; i < words.length; i += 1) {
        const word = words[i];
        if (!word.startsWith('-')) break;
        own.push(word);
        if (valueOptions.has(word) && i + 1 < words.length) i += 1;
    }
    return own;
}

/** Positional (non-option) words, skipping the values of value options. */
function positionals(words, valueOptions) {
    const out = [];
    for (let i = firstOperand(words, valueOptions); i < words.length; i += 1) {
        const word = words[i];
        if (!word.startsWith('-')) out.push(word);
    }
    return out;
}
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
    const chain = commandChain(segment);
    if (chain === null) return null;
    const last = chain.at(-1);
    return { word: last.word, args: last.args };
}

/**
 * The commands a segment runs, outermost first, ending with the real one.
 *
 * A segment can name several commands in a row: `sudo -u root sleep 300` runs
 * `sudo`, which runs `sleep`. Each step is one entry, with the wrapper word and
 * the words left after its own options are stepped over.
 *
 * Both rule groups read this. The delay rules want the innermost command, which
 * is the one that blocks; the interactive rules have to stop at the step that is
 * itself prompting (`sudo` without `-n`) and read the command behind it only
 * when that step declared it will not prompt. Keeping two walkers meant two
 * wrapper tables, and they drifted: one treated `command -v sleep` as a lookup
 * and the other as running `sleep`.
 *
 * @param {string} segment
 * @returns {{ word: string, args: string[], index: number }[] | null} the chain,
 *   or null when no step runs a command (`command -v sleep` only prints a path).
 */
function commandChain(segment) {
    const words = stripAssignment(segment).split(/\s+/u).filter(word => word !== '');
    const chain = [];
    let i = 0;
    while (i < words.length) {
        const word = basename(words[i]);
        // `VAR=value` prefixes are not the command itself.
        if (/^[A-Za-z_][A-Za-z0-9_]*=/u.test(words[i])) { i += 1; continue; }
        if (MULTICALL.has(word)) { i += 1; continue; }
        if (WRAPPERS.has(word)) {
            const next = skipWrapperOptions(word, words, i + 1);
            if (next === null) return null;
            chain.push({ word, args: words.slice(i + 1, next), index: i });
            i = next;
            continue;
        }
        if (LAUNCHERS.has(word)) {
            const next = skipLauncherOptions(words, i + 1);
            chain.push({ word, args: words.slice(i + 1, next), index: i });
            i = next;
            continue;
        }
        if (PACKAGE_MANAGERS.has(word) && (words[i + 1] === 'dlx' || words[i + 1] === 'exec')) {
            chain.push({ word, args: words.slice(i + 1, i + 2), index: i });
            i += 2;
            continue;
        }
        break;
    }
    const raw = words[i];
    if (raw === undefined) return chain.length === 0 ? null : chain;
    chain.push({ word: basename(raw), args: words.slice(i + 1), index: i });
    return chain;
}

/** Whether any argument matches one of the given patterns. */
function hasArg(args, patterns) {
    return args.some(arg => patterns.some(pattern => pattern.test(arg)));
}

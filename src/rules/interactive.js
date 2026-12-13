/**
 * Commands that stop for a person: a password prompt, a pager, an editor, a
 * REPL, a container handed the terminal.
 */

import { basename, commandChain, hasArg } from '../parse.js';
import { SHORT_CIRCUIT } from './shared.js';

export {
    interactiveReason,
};

/**
 * `-o BatchMode=yes`, the one `-o` value that actually removes the prompt.
 *
 * An earlier version treated any `-o` as safe, so `ssh -o ConnectTimeout=5 host`
 * was allowed while it still asks for a password. The value is either joined
 * (`-oBatchMode=yes`) or the next word, and `=yes` is the only setting that
 * turns the prompt off.
 *
 * @param {string[]} args
 * @returns {boolean}
 */
function hasBatchMode(args) {
    for (let i = 0; i < args.length; i += 1) {
        const arg = args[i];
        if (/^-oBatchMode=yes$/iu.test(arg)) return true;
        if (arg === '-o' && /^BatchMode=yes$/iu.test(args[i + 1] ?? '')) return true;
    }
    return false;
}

/**
 * Commands that stop and wait for a person instead of returning on their own.
 *
 * A different failure from a sleep: the delay has no end, and the prompt is
 * usually invisible — the agent sees a call that simply never returns. `sudo`
 * without `-n` asks for a password on a terminal nobody reads; `ssh` without
 * `BatchMode` asks the same; `vim` and `less` wait for keystrokes.
 *
 * Recognised by the command word plus the flag that would make it
 * non-interactive. `safe` is a predicate, not a list of patterns, because the
 * flags are not independent: `-o ConnectTimeout=5` is not `-o BatchMode=yes`,
 * and only the pair decides. Anything the predicate does not cover is refused
 * rather than guessed at.
 */
const INTERACTIVE_TOOLS = new Map([
    ['sudo', {
        safe: (args) => hasArg(args, [/^-n$/u, /^--non-interactive$/u]),
        why: '`sudo` waits for a password',
    }],
    ['ssh', {
        // Only `BatchMode=yes` turns the prompt off. `-T` disables the
        // pseudo-terminal, which is a different thing: the password and host-key
        // questions are still asked, on stdin, and nothing answers them. It was
        // listed as an exemption by mistake.
        safe: (args) => hasBatchMode(args),
        why: '`ssh` waits for a password or host-key answer',
    }],
    ['scp', { safe: hasBatchMode, why: '`scp` waits for a password or host-key answer' }],
    ['sftp', { safe: hasBatchMode, why: '`sftp` waits for a password' }],
    ['less', {
        // Conditional, not unconditional: `-F` quits only when the content fits
        // one screen. A longer file still leaves the pager open on a terminal
        // nobody is reading, so this is kept as an exemption the user can rely on
        // for short output and is documented as such rather than as a guarantee.
        safe: (args) => hasArg(args, [/^-[A-Za-z]*F[A-Za-z]*$/u, /^--quit-if-one-screen$/u]),
        why: '`less` waits for keystrokes',
    }],
    ['more', { safe: () => false, why: '`more` waits for keystrokes' }],
    ['vi', { safe: () => false, why: '`vi` is a full-screen editor' }],
    ['vim', { safe: () => false, why: '`vim` is a full-screen editor' }],
    ['nvim', { safe: () => false, why: '`nvim` is a full-screen editor' }],
    ['nano', { safe: () => false, why: '`nano` is a full-screen editor' }],
    ['emacs', { safe: (args) => hasArg(args, [/^--batch$/u]), why: '`emacs` at a terminal waits for keystrokes' }],
    ['top', { safe: (args) => hasArg(args, [/^-b$/u, /^--batch-mode$/u]), why: '`top` runs a full-screen display' }],
    ['htop', { safe: () => false, why: '`htop` runs a full-screen display' }],
    ['man', {
        // `-P cat` / `--pager=cat` sends the page to a program instead of a pager,
        // so it returns. Only a program that is not itself a pager counts.
        safe: (args) => manPagedToProgram(args),
        why: '`man` opens a pager',
    }],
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
 * Wrappers that run their command with the same terminal attached.
 *
 * `commandOf` steps over every wrapper to find a delay, but an interactive check
 * must stop at the wrapper that *is* the thing prompting (`sudo`). These are the
 * ones that only pass the terminal through: `nohup sudo apt update` still asks
 * for a password, so the `sudo` behind them has to be reached.
 *
 * `sudo` is absent because it prompts itself — but `sudo -n` declares that it
 * will not, so the command behind it is the one that waits (`sudo -n vim x`).
 * `env` is here for the same reason: it sets variables and passes the terminal
 * along, and its own options are stepped over with their values.
 */
const TRANSPARENT_WRAPPERS = new Set(['nohup', 'time', 'nice', 'stdbuf', 'command', 'exec', 'env']);

/** Flags that make `sudo` declare that it will not prompt. */
const SUDO_NON_INTERACTIVE = new Set(['-n', '--non-interactive']);

/** Options these transparent wrappers consume a separate value for. */
const TRANSPARENT_VALUE_OPTIONS = new Map([
    ['nice', new Set(['-n', '--adjustment'])],
    ['time', new Set(['-f', '--format', '-o', '--output'])],
    ['stdbuf', new Set(['-i', '--input', '-o', '--output', '-e', '--error'])],
    ['exec', new Set(['-a'])],
    ['command', new Set()],
    ['env', new Set(['-u', '--unset', '-C', '--chdir', '-S', '--split-string', '-P', '--path'])],
]);

/**
 * The first word of a segment, after transparent wrappers are skipped.
 *
 * `commandOf` steps over `sudo` to reach the command it runs, which is right for
 * a delay — `sudo sleep 300` blocks because of the sleep — but wrong for an
 * interactive check, where `sudo` itself is the thing that prompts. So this
 * stops at a `sudo` that may prompt, and walks through one that said it will
 * not, and through the wrappers that only pass the terminal along.
 *
 * @param {string} segment
 * @returns {{ word: string, args: string[] } | null}
 */
function headOf(segment) {
    // The shared chain already stepped over every wrapper's own options, so this
    // only decides which step answers. It used to walk the words a second time
    // with its own wrapper table, and the two tables drifted on `command -v`:
    // this walker read the lookup as running the command it named.
    const chain = commandChain(segment);
    if (chain === null) return null;
    for (const step of chain) {
        // A `sudo` that may prompt is itself the answer; one that said it will
        // not is a transparent step, and the command behind it is what waits.
        if (step.word === 'sudo' && !step.args.some(arg => SUDO_NON_INTERACTIVE.has(arg))) {
            return { word: step.word, args: step.args };
        }
        if (step.word !== 'sudo' && !TRANSPARENT_WRAPPERS.has(step.word)) {
            return { word: step.word, args: step.args };
        }
    }
    return null;
}

/** Programs that print a page and exit, so `man -P <one>` does not wait. */
const MAN_NON_PAGERS = new Set(['cat', 'bat', 'col', 'true', 'tee']);

/**
 * Whether `man` was told to send its page to a program that just prints.
 *
 * `-P cat` and `--pager=cat` are the standard non-interactive forms; naming a
 * pager (`--pager=less`) still waits, so the value is checked and not the flag.
 *
 * @param {string[]} args
 * @returns {boolean}
 */
function manPagedToProgram(args) {
    for (let i = 0; i < args.length; i += 1) {
        const arg = args[i];
        const joined = /^--pager=(.*)$/iu.exec(arg);
        const value = joined !== null ? joined[1] : (arg === '-P' ? args[i + 1] : undefined);
        if (value === undefined) continue;
        if (MAN_NON_PAGERS.has(basename(value.replace(/^['"]|['"]$/gu, '')))) return true;
    }
    return false;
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
        if (tool.safe(args)) return null;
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
        const prompts = PROMPT_WITH_ARGUMENT.has(word);
        // A batch flag anywhere among the arguments ends the question: `psql mydb
        // -c "select 1"` connects, runs the statement and exits. Only the first
        // argument was read, so that call was refused as an interactive session.
        const batch = args.find(arg => BATCH_FLAGS.has(arg) || /^(?:-c|--command|--eval|-e|--execute)(?:=|.)/u.test(arg));
        if (batch !== undefined) return null;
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
        const verbAt = args.findIndex(arg => !arg.startsWith('-'));
        const verb = verbAt < 0 ? '' : args[verbAt];
        if (verb !== 'run' && verb !== 'exec') return null;
        // Only the container's own options count. `docker exec box grep -i key
        // log` passes `-i` to `grep`, which is the opposite of attaching a
        // terminal; scanning the whole argument list refused that call.
        const rest = args.slice(verbAt + 1);
        let imageAt = rest.findIndex(arg => !arg.startsWith('-'));
        const own = imageAt < 0 ? rest : rest.slice(0, imageAt);
        if (hasArg(own, [/^-[a-z]*i[a-z]*$/u, /^--interactive$/u])) {
            return `\`${word} ${verb} -i\` attaches an interactive terminal`;
        }
    }

    return null;
}

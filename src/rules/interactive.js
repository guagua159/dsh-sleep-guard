/**
 * Commands that stop for a person: a password prompt, a pager, an editor, a
 * REPL, a container handed the terminal.
 */

import { basename, stripAssignment, hasArg } from '../parse.js';
import { SHORT_CIRCUIT } from './shared.js';

export {
    interactiveReason,
};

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

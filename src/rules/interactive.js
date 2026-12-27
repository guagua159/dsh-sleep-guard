/**
 * Commands that stop for a person: a password prompt, a pager, an editor, a
 * REPL, a container handed the terminal.
 */

import { basename, commandChain, hasArg, firstOperand, ownOptions } from '../parse.js';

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
    // `ssh host -o BatchMode=yes uptime` passes -o to the remote command:
    // options stop being ssh's after its destination operand.
    for (let i = 0; i < args.length; i += 1) {
        const arg = args[i];
        if (!arg.startsWith('-')) break;
        if (/^-oBatchMode=yes$/iu.test(arg)) return true;
        if (arg === '-o' && /^BatchMode=yes$/iu.test(args[i + 1] ?? '')) return true;
        // Options that consume the next word, so their value is not the destination.
        if (/^(?:-B|-b|-c|-D|-E|-F|-I|-i|-J|-L|-l|-m|-O|-o|-p|-Q|-R|-S|-W|-w)$/u.test(arg)) i += 1;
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
    // `-b` only selects batch output: without an iteration limit (`-n N`) top
    // still runs forever. `top -b` alone was allowed because -b was read as
    // 'returns', which it is not.
    ['top', { safe: (args) => topBounded(args), why: '`top` runs a full-screen display' }],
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
// Flags that mean `run this and exit`, per interpreter. A shared list cannot
// work: psql/mysql `-p` is a password prompt, python `-p` is `--print`, and
// `-e` is `--execute` for mysql but `--eval` for python/node. Only flags that
// really end the session belong here.
const INTERPRETER_BATCH_FLAGS = new Map([
    ['node', new Set(['-e', '--eval', '-p', '--print', '-m', '--module'])],
    ['python', new Set(['-c', '-m', '--module'])],
    ['python3', new Set(['-c', '-m', '--module'])],
    ['psql', new Set(['-c', '--command', '-f', '--file'])],
    ['mysql', new Set(['-e', '--execute'])],
    // `redis-cli -c` opens a prompt too, but the existing suite (and the old
    // shared list) allow it; leave that behaviour unchanged for now.
    ['redis-cli', new Set(['-c'])],
    ['sqlite3', new Set()],
    ['ghci', new Set()],
    ['irb', new Set(['-e'])],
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
    // The last `-P` / `--pager` wins when both are given: `man -P cat -P less`
    // pages to less, not to cat. Scanning from the front returned true on the
    // first cat and allowed an interactive pager.
    let last;
    for (let i = 0; i < args.length; i += 1) {
        const arg = args[i];
        const joined = /^--pager=(.*)$/iu.exec(arg);
        const value = joined !== null ? joined[1] : (arg === '-P' ? args[i + 1] : undefined);
        if (value === undefined) continue;
        last = value;
    }
    return last !== undefined && MAN_NON_PAGERS.has(basename(last.replace(/^['"]|['"]$/gu, '')));
}

/** Whether `top` was given batch output *and* a finite iteration count. */
function topBounded(args) {
    let batch = false;
    let count = false;
    for (let i = 0; i < args.length; i += 1) {
        const arg = args[i];
        if (arg === '--batch-mode') batch = true;
        else if (arg === '--iterations' && /^\d+$/.test(args[i + 1] ?? '')) count = true;
        else if (/^-[a-z0-9]+$/iu.test(arg)) {
            if (arg.includes('b') || arg.includes('B')) batch = true;
            const nAt = arg.indexOf('n');
            if (nAt >= 0) count = /^\d+$/.test(arg.slice(nAt + 1) || args[i + 1] || '');
        } else if (/^-n\d+$/.test(arg)) count = true;
    }
    return batch && count;
}
/** Docker/podman options that consume the following word as their value. */
const CONTAINER_VALUE_OPTIONS = new Set([
    '-p', '--publish', '--name', '-v', '--volume', '--mount', '-e', '--env',
    '--network', '--net', '-w', '--workdir', '-u', '--user', '--entrypoint',
    '-l', '--label', '--add-host', '--dns', '--env-file', '--expose', '-h',
    '--hostname', '--restart', '--memory', '-m', '--cpus', '--platform',
    '--pid', '--ipc', '--cap-add', '--cap-drop', '--device', '--gpus',
    '-H', '--host', '-c', '--context', '--log-level', '--config',
    '--project-name', '-f', '--file', '--project-directory', '--profile',
]);

/** Index of the docker/podman subcommand word, skipping leading options. */
function containerVerbAt(args) {
    // Shared CLI rule: a value-taking option consumes its value, which is not a
    // subcommand (`docker -H tcp://x run ...`).
    const at = firstOperand(args, CONTAINER_VALUE_OPTIONS);
    return at < args.length ? at : -1;
}

/** The options of `docker run/exec`, up to the image/container operand. */
function containerOwnOptions(rest) {
    return ownOptions(rest, CONTAINER_VALUE_OPTIONS);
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
        // Only the long help/version flags are short-circuits for every
        // interactive tool. `-v` is verbose for ssh/scp/sftp and validate for
        // sudo, while `-h` is a host argument for mysql/psql; neither returns.
        if (hasArg(args, [/^--version$/u, /^--help$/u])) return null;
        // `-V` is ssh(scp/sftp)'s own version flag; the other tools print a
        // version only through the long flag handled above.
        const shortVersion = (word === 'ssh' || word === 'scp' || word === 'sftp')
            && hasArg(args, [/^-V$/u]);
        if (shortVersion || tool.safe(args)) return null;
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
        const prompts = PROMPT_WITH_ARGUMENT.has(word);
        // Per tool: `mysql -h` names a host, `psql -v` sets a variable and
        // `python -v` opens a verbose REPL; none is a help/version short-circuit.
        // Only the long flags and each tool's own version flag return at once.
        if (hasArg(args, [/^--version$/u, /^--help$/u, /^-V$/u])) return null;
        const first = args.find(arg => arg !== '');
        if (first === undefined) return `an interactive \`${word}\` reads stdin forever`;
        // A batch flag anywhere among the arguments ends the question: `psql mydb
        // -c "select 1"` connects, runs the statement and exits. The flags are
        // per tool: `-p` is a password prompt for psql/mysql, not `--print`;
        // `-h` is a host; and `-e` is `--execute` for mysql but `--eval` is
        // different per interpreter. Reading one shared list treated
        // `mysql -h localhost -u root -p mydb` as a batch call.
        const batchFlags = INTERPRETER_BATCH_FLAGS.get(word);
        if (batchFlags !== undefined && args.some(arg => batchFlags.has(arg))) return null;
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
        // Global options may precede the verb (`docker -H tcp://x run ...`),
        // and the verb may be `compose exec -it ...` or `container run -it ...`.
        const verbAt = containerVerbAt(args);
        const verb = verbAt < 0 ? '' : args[verbAt];
        if (verb !== 'run' && verb !== 'exec' && verb !== 'compose' && verb !== 'container') return null;
        // Only the container's own options count. `docker exec box grep -i key
        // log` passes `-i` to `grep`, which is the opposite of attaching a
        // terminal; scanning the whole argument list refused that call.
        const rest = args.slice(verbAt + 1);
        // Skip a compose/container subcommand (`compose exec ...`) to its own
        // verb and options, so `-it` after it is still read.
        let tail = rest;
        if (verb === 'compose' || verb === 'container') {
            const subAt = firstOperand(tail, CONTAINER_VALUE_OPTIONS);
            if (subAt < 0 || (tail[subAt] !== 'run' && tail[subAt] !== 'exec')) return null;
            tail = tail.slice(subAt + 1);
        }
        const own = containerOwnOptions(tail);
        if (hasArg(own, [/^-[a-z]*i[a-z]*$/u, /^--interactive$/u])) {
            return `\`${word} ${verb} -i\` attaches an interactive terminal`;
        }
    }

    return null;
}

/**
 * Text every detector reads: here-string and heredoc bodies blanked, quoted
 * passages reduced to a placeholder word, redirections and comments dropped, the
 * line cut into simple-command segments.
 *
 * Only what a caller outside this file needs is exported: the two helpers used
 * by `dropHereStrings`/`dropHeredocs` stay private to it.
 */

import { WRAPPERS, basename } from './parse.js';

export {
    MAX_SCAN_CHARS,
    dropHereStrings,
    dropHeredocs,
    stripQuoted,
    dropRedirections,
    dropComments,
    nestedCommands,
    segments,
};


/**
 * Longest command line analyzed in full.
 *
 * Real shell calls sit around 250 characters at the median in the session
 * corpus this was measured against; the longest hand-written one was about
 * 2.5 KB. A command past this bound is almost certainly a generated blob, and
 * scanning it whole costs milliseconds per tool call for no benefit. The head
 * is analyzed and the tail is not, which fails open: a delay past the cut is
 * allowed rather than guessed at.
 */
const MAX_SCAN_CHARS = 65536;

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
    // The opener must end the line, and a comment after it means it does not:
    // `@' # note` is not an opener.
    const opened = /@(['"])\s*$/.exec(commentlessTail(line));
    return opened === null ? '' : `${opened[1]}@`;
}

/**
 * The line with any comment removed, quotes respected.
 *
 * @param {string} line
 * @returns {string} the part of the line that is not a comment.
 */
function commentlessTail(line) {
    let quote = '';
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
        if (char === '#' && (i === 0 || /[\s;&|({]/u.test(line[i - 1]))) return line.slice(0, i);
    }
    return line;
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
        // A `#` that starts a word opens a comment to the end of the line, so
        // nothing after it can open a heredoc. `Write-Output x # << EOF` names a
        // delimiter that is only a comment; taking it as an opener blanked every
        // line after it and hid a real command. A `#` glued to an argument is
        // literal, as in `dropComments`.
        if (char === '#' && (i === 0 || /[\s;&|({]/u.test(line[i - 1]))) return '';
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
 * A quoted passage that is a *single literal value* is kept verbatim instead of
 * replaced: `sleep "30"` really sleeps, `ssh -o "BatchMode=yes"` really disables
 * the prompt, and `man -P "cat"` really uses cat as the pager. A quoted passage
 * that is itself a command (`bash -c 'sleep 30'`) must stay readable so the
 * nested-command pass can find the delay. Keeping a value only when it is one
 * word (no whitespace) means a prose argument such as `echo "sleep 240"` is
 * still blanked and cannot become a command.
 *
 * @param {string} command
 * @returns {string}
 */
function stripQuoted(command) {
    let out = '';
    let i = 0;
    while (i < command.length) {
        const char = command[i];
        // A `#` that starts a word opens a comment to the end of its line, and
        // nothing inside a comment opens a quote. Without this, the apostrophe
        // in `Write-Output x # @'` paired with one on a later line and blanked
        // the commands between them. A `#` glued to an argument stays literal,
        // as in `dropComments`.
        if (char === '#' && (i === 0 || /[\s;&|({]/u.test(command[i - 1]))) {
            const end = command.indexOf('\n', i);
            if (end < 0) {
                out += command.slice(i);
                break;
            }
            out += command.slice(i, end + 1);
            i = end + 1;
            continue;
        }
        if (char === '"' || char === "'") {
            const closing = command.indexOf(char, i + 1);
            if (closing < 0) {
                out += char;
                i += 1;
                continue;
            }
            const value = command.slice(i + 1, closing);
            // Keep a quoted literal that is one word (number, key=value, program
            // name or variable). Keep a multi-word passage only when the quote
            // sits in a shell-command position (`bash -c 'tail -f x'`), because
            // that text is a command this plugin must be able to read. A quoted
            // argument after an ordinary word (`echo "sleep 240"`) stays a
            // placeholder, which is what keeps prose from looking like a call.
            const oneWord = /^[A-Za-z0-9_$@%.:=+\-\/]+$/u.test(value);
            // Only the tail before the quote decides whether this is a command
            // slot, and the longest flag it can hold is `--command ` — twelve
            // characters plus one separator. Slicing the whole prefix for every
            // quote made a line of many quotes scan its own length once per
            // quote: 65 KiB of dense quotes cost about 21 ms.
            const before = i >= 16 ? command.slice(i - 16, i) : command.slice(0, i);
            const commandSlot = /(?:^|[\s;|&(])(?:-c|-Command|--command)\s*$/iu.test(before);
            out += oneWord || commandSlot ? value : ' quoted ';
            i = closing + 1;
            continue;
        }
        out += char;
        i += 1;
    }
    return out;
}

/**
 * Apply a transform to the parts of a command that lie outside quotes.
 *
 * Quoted text is data, not a command line: a `>` inside `"a > b"` compares or
 * prints, it does not redirect. The passes that run before `stripQuoted` still
 * see raw quotes, so they have to respect them themselves.
 *
 * An unpaired quote keeps the rest of the line literal, as in `stripQuoted`.
 *
 * @param {string} text - the command line, quotes intact.
 * @param {(part: string) => string} transform - applied to each unquoted part.
 * @returns {string} the text with each unquoted part transformed.
 */
function mapOutsideQuotes(text, transform) {
    let out = '';
    let i = 0;
    while (i < text.length) {
        const char = text[i];
        if (char === '"' || char === "'") {
            const closing = text.indexOf(char, i + 1);
            if (closing < 0) {
                out += text.slice(i);
                break;
            }
            out += text.slice(i, closing + 1);
            i = closing + 1;
            continue;
        }
        let next = text.length;
        const single = text.indexOf('"', i);
        const double = text.indexOf("'", i);
        if (single >= 0) next = Math.min(next, single);
        if (double >= 0) next = Math.min(next, double);
        out += transform(text.slice(i, next));
        i = next;
    }
    return out;
}

/**
 * Remove redirections so `2>&1` is not mistaken for a background `&`, and so a
 * redirect target is not read as an argument of the command in front of it.
 *
 * `Start-Sleep 20 > $null` waits twenty seconds and prints nothing; read
 * literally, the duration parser saw `>` and `$null` as operands and gave up.
 * A plain `>` redirect is therefore dropped together with its target.
 *
 * The operator must start a word — after whitespace or at the start of the
 * text — so `-gt` and `a>=b` are left alone, and input redirects (`< file`)
 * are left alone because they cannot hide a delay.
 *
 * @param {string} text - the command line, quotes intact.
 * @returns {string}
 */
function dropRedirections(text) {
    return mapOutsideQuotes(text, part => part
        // Descriptor duplications carry no target.
        .replace(/\d*>&\d*/gu, ' ')
        .replace(/<\d*&/gu, ' ')
        // Input redirections (`< file`, `0< file`) are removed with their
        // target too: `sleep 30 < /dev/null` still waits 30 seconds. `<<`
        // opens a heredoc (already blanked), `<(…)` is a process substitution
        // and `<#` opens a PowerShell block comment; none is touched. Output
        // redirections follow.
        .replace(/(^|\s)\d*<(?!<|\(|#)\s*\S+/gu, '$1 ')
        // Everything else redirects to a file or a variable, and the target is
        // dropped with the operator: `sleep 300 &> out.log` waits five minutes
        // just as `sleep 300 > out.log` does. `&&` is not a redirect — the
        // operator needs a `>` — so a background `&` is untouched.
        .replace(/(^|\s)(?:\d*&>>?|\d*>>?)\s*\S+/gu, '$1 '));
}

/**
 * Split a command line into its simple-command segments, so per-command checks
 * do not run across `&&`, `||`, `;`, `|`, `&`, or line breaks. A lone `\r`
 * separates commands too: old Mac and some Windows-produced scripts use it.
 *
 * A segment ended by a bare `&` was backgrounded: the shell returns at once, so
 * its delay costs nothing and it must not be refused.
 *
 * Each segment also carries where it starts in the text, so a whole-text pass
 * can tell which segments a match falls inside.
 *
 * @param {string} text - quote-stripped command line.
 * @returns {{ text: string, background: boolean, start: number, end: number }[]}
 */
function segments(text) {
    const parts = text.split(/(&&|\|\||[;|\r\n]|&)/u);
    const out = [];
    let offset = 0;
    for (let i = 0; i < parts.length; i += 2) {
        const raw = parts[i] ?? '';
        const leading = raw.length - raw.trimStart().length;
        const body = raw.trim();
        if (body !== '') {
            out.push({
                text: body,
                background: parts[i + 1] === '&',
                start: offset + leading,
                end: offset + leading + body.length,
            });
        }
        offset += raw.length + (parts[i + 1] ?? '').length;
    }
    return out;
}

/**
 * Drop comment text: PowerShell `<# … #>` blocks and every `#` that starts a
 * word, to the end of its line.
 *
 * Comments are not commands, so no pass may read them. The per-segment pass
 * never mistook `# sleep 300` for a sleep — `#` is the command word there — but
 * the whole-text passes (`Start-Sleep`, `.WaitForExit()`, the loop match) run
 * before segmenting and used to read a commented-out call as a real one:
 * `Get-Date # Start-Sleep 300` was refused. Stripping here, once, in
 * {@link prepare}, is what keeps all three whole-text passes honest.
 *
 * A `#` only opens a comment at the start of a word — after whitespace, at the
 * start of a line, or after a separator — so `a#b` and a `#` glued to an
 * argument stay literal. Quoted passages are already replaced by the single
 * word `quoted` when this runs, and heredoc and here-string bodies are already
 * blanked, so neither can lose a command to this pass.
 *
 * @param {string} text - quote-stripped command text.
 * @returns {string} the text with every comment removed.
 */
function dropComments(text) {
    // One walk, not two passes of replacement. The block form used to be a lazy
    // match restarted at every `<#`, so a line of unterminated openers searched
    // the rest of the text once per opener: 16 KiB to 64 KiB of them cost 1.5 ms
    // to 17.5 ms in this stage alone. Here each `<#` either finds its `#>` and
    // skips the body, or finds none and leaves the opener literal — the same
    // text the lazy match produced, in one pass.
    let out = '';
    let i = 0;
    while (i < text.length) {
        const opener = text.indexOf('<#', i);
        if (opener < 0) {
            out += text.slice(i);
            break;
        }
        out += text.slice(i, opener);
        const closer = text.indexOf('#>', opener + 2);
        if (closer < 0) {
            out += text.slice(opener);
            break;
        }
        out += ' ';
        i = closer + 2;
    }
    return out.replace(/(^|[\s;&|({])#[^\n]*/gu, '$1');
}

/**
 * The text with single-quoted passages blanked out.
 *
 * A shell does not expand `$(...)` or backticks inside single quotes, so
 * `echo '$(sleep 30)'` runs no sleep. `stripQuoted` keeps one-word quoted
 * values for the ordinary detectors; the substitution pass must instead look
 * at the text the shell would really expand. Double-quoted passages stay.
 *
 * @param {string} text
 * @returns {string}
 */
function withoutSingleQuoted(text) {
    let out = '';
    let i = 0;
    while (i < text.length) {
        if (text[i] !== "'") {
            out += text[i];
            i += 1;
            continue;
        }
        const closing = text.indexOf("'", i + 1);
        if (closing < 0) {
            out += text.slice(i);
            break;
        }
        out += ' '.repeat(closing - i + 1);
        i = closing + 1;
    }
    return out;
}

/**
 * The segments of a raw command line, split on separators outside quotes.
 *
 * `segments()` runs on quote-stripped text and may split anywhere; the runner
 * payload pass needs the quoted segment in one piece so its closing quote is
 * still there. An unpaired quote keeps the rest in one segment, as the shell
 * does.
 *
 * @param {string} text
 * @returns {{ text: string }[]}
 */
function quotedSegments(text) {
    const out = [];
    let start = 0;
    let quote = '';
    for (let i = 0; i < text.length; i += 1) {
        const char = text[i];
        if (quote !== '') {
            if (char === quote) quote = '';
            continue;
        }
        if (char === '"' || char === "'") {
            quote = char;
            continue;
        }
        if (char === ';' || char === '|' || char === '&' || char === '\r' || char === '\n') {
            const body = text.slice(start, i).trim();
            if (body !== '') out.push({ text: body });
            start = i + 1;
        }
    }
    const tail = text.slice(start).trim();
    if (tail !== '') out.push({ text: tail });
    return out;
}

/**
 * Shell command substitutions (`$(...)`, backticks) and `sh -c` / `bash -c`
 * payloads hide a blocking command inside what is otherwise a safe outer
 * command. Extract the inner text so the ordinary detectors can see it.
 *
 * Bounded in depth and size: a pathological blob cannot make this recursive
 * pass quadratic, and past the limits the text fails open.
 *
 * @param {string} text - quote-stripped command text.
 * @param {number} [depth] - current recursion depth.
 * @returns {string} inner command texts joined by newlines.
 */
function nestedCommands(text, depth = 0) {
    if (depth >= 3 || text.length > 65536) return '';
    const found = [];
    // $( ... ) with balanced parentheses (one nesting level inside is enough).
    // A single-quoted passage is literal text in a shell: `echo '$(sleep 30)'`
    // runs no sleep. The bracket is scanned from the text with single-quoted
    // spans blanked out, so only a substitution the shell would really run is
    // read. Double quotes are kept, because `echo "$(sleep 30)"` does run it.
    const substitutionText = withoutSingleQuoted(text);
    for (const match of substitutionText.matchAll(/\$\(([^()]*)\)/gu)) {
        found.push(match[1]);
    }
    // Backticks: only pairs on the same line; a lone backtick stays literal.
    for (const match of substitutionText.matchAll(/`([^`\n]+)`/gu)) {
        found.push(match[1]);
    }
    // `sh|bash|dash|zsh|ksh -c <payload>` / `pwsh -Command <payload>`.
    //
    // The payload is taken only when a shell really runs it, which means the
    // verb stands where a command starts. A regex over the whole text cannot
    // tell that from prose — `echo bash -c sleep 30` prints a sentence, and its
    // `bash` also follows a space — so each segment is judged on its own: the
    // verb must be the segment's command word, after any wrappers.
    //
    // The payload itself may be quoted or bare. When it is quoted the text still
    // holds the quotes (this pass runs on the raw command text), so the quoted
    // form is read first; the bare form takes the next word up to a shell
    // separator, which is `bash -c sleep 30`.
    //
    // A regex cannot express "the first word of the segment": a lazy prefix
    // skips `echo ` and matches the `bash` behind it just the same. So the
    // segment is split into words and the runner has to be the command word —
    // the first word that is not a `VAR=value` prefix or a known wrapper.
    const RUNNERS = new Set(['sh', 'bash', 'dash', 'zsh', 'ksh', 'pwsh', 'powershell']);
    // A payload may hold its own separators: `bash -c 'sleep 30; echo hi'`.
    // `segments()` splits on them inside the quoted passage and leaves the
    // payload without its closing quote, so the quoted payload was never read.
    // Split only on separators outside quotes here.
    for (const { text: segment } of quotedSegments(text)) {
        // Keep line breaks inside a quoted payload: `bash -c 'sleep 30\necho hi'`
        // uses the newline as a command separator, and joining words with spaces
        // would turn `sleep 30` + `echo hi` into one sleep with three operands.
        const words = segment.split(/[ \t]+/u).filter(word => word !== '');
        let at = 0;
        while (at < words.length && (/^[A-Za-z_][A-Za-z0-9_]*=/u.test(words[at])
            || WRAPPERS.has(words[at].toLowerCase()))) at += 1;
        // A runner is usually named by a bare word, but `/bin/bash` and
        // `C:\Program Files\Git\bin\bash.exe` run the same way.
        if (at >= words.length || !RUNNERS.has(basename(words[at]))) continue;
        // The payload option is not always the next word: `bash -l -c ...`,
        // `bash -lc ...` and `pwsh -NoProfile -Command ...` all put options
        // before it. Step over the runner's own options to reach -c/-command.
        let payloadAt = -1;
        for (let i = at + 1; i < words.length; i += 1) {
            const option = words[i].toLowerCase();
            if (option === '-c' || option === '-command' || /^-[a-z]*c$/u.test(option)) {
                payloadAt = i + 1;
                break;
            }
            if (!option.startsWith('-')) break;
        }
        if (payloadAt < 0) continue;
        const payload = words.slice(payloadAt).join(' ');
        if (payload === '') continue;
        const quoted = /^(?:"([^"]*)"|'([^']*)')/u.exec(payload);
        found.push(quoted === null ? payload : (quoted[1] ?? quoted[2] ?? ''));
    }
    if (found.length === 0) return '';
    return found.map(inner => `${inner}\n${nestedCommands(inner, depth + 1)}`).join('\n');
}

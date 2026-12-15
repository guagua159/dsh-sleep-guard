# dsh-sleep-guard

[![test](https://github.com/guagua159/dsh-sleep-guard/actions/workflows/test.yml/badge.svg)](https://github.com/guagua159/dsh-sleep-guard/actions/workflows/test.yml)

A DeepSeek Harness bundle that refuses shell commands and blocking waits that would hold the whole turn, and points the agent at background jobs instead.

The agent cannot act while a foreground command is running. `sleep 300`, `tail -f`, and `npm run dev` each hold the turn for minutes or forever, so the work they wait for cannot overlap with anything else. This plugin denies those calls with a `ctx.tools.guard()`: the decision is synchronous, it lands after the extensible pre-execute policy, and no later listener can turn the refusal back into permission — so registration order does not matter. The alternative is named in the message.

## What it refuses

| Command | Condition |
| --- | --- |
| `sleep` | 20 seconds or more, including `20s`, `2m`, `1h`, `1d` suffixes, absolute paths such as `/usr/bin/sleep`, a quoted literal (`sleep "300"`), and several operands summed the way GNU `sleep` adds them (`sleep 12 12` is 24 s) |
| `Start-Sleep` | 20 seconds or more, in the flag form (`-Seconds 60`, `-Milliseconds:30000`, abbreviable to `-s` / `-m`) and the positional form (`Start-Sleep 60`, `Sleep 60`); only in command position, so `echo Start-Sleep 30` is not a delay |
| `$( … )`, backticks, `sh|bash|dash|zsh|ksh -c`, `pwsh -Command` | when the inner text is itself a refused form (`echo $(sleep 300)`, `bash -c "sleep 300"`, `bash -lc 'sleep 30; echo hi'`, `pwsh -NoProfile -Command 'Start-Sleep 30'`, `/bin/bash -c '…'`); quoted payloads may contain separators and newlines; a single-quoted `'$(sleep 30)'` is literal text and stays allowed; nested to a bounded depth |
| `tail` | `-f`, `-F`, `--follow`, `--follow=name` |
| `ping`, `ping6` | runs until interrupted: on MSYS/Linux any call without `-c N`, on Windows only `-t`. A bare Windows `ping host` sends four echoes and returns in about 3 s, so it is allowed; `-h`, `--help`, `-V`, and `--version` print and return everywhere. The rule is chosen by the host OS, not by the binary that will run, and the two agree on every profile checked so far — on this Windows host both PowerShell and Git Bash resolve `ping` to `C:\WINDOWS\system32\PING.EXE`, whose usage lists `-n` and `-t` and no `-c`. A profile that puts a POSIX `ping` first on PATH would be judged by the wrong rule, in one direction or the other |
| `watch` | always, except `--version` / `--help` |
| `journalctl` | `-f`, `--follow` |
| `docker logs`, `docker compose logs`, `docker-compose logs`, `kubectl logs` | `-f`, `--follow`; compose global options (`-f box.yml`, `-p proj`) do not shift the verb out of view |
| `vite` | except `build` and `optimize`, which exit |
| `nodemon`, `webpack serve` | always, except `--version` / `--help` |
| `npm`/`pnpm`/`yarn`/`bun` `start`, `dev`, `serve`, `watch`, `run <one of those>` | always |
| `Start-Process -Wait`, `Wait-Process`, `Wait-Job`, `$p.WaitForExit()` | with no ceiling. `Wait-Process` and `Wait-Job` are bounded by `-Timeout 60`; `WaitForExit(30000)` is bounded and `WaitForExit()` / `WaitForExit(-1)` are not; an argument this pass cannot read (a variable, a `TimeSpan`) is left alone. `Start-Process -Wait` has no ceiling at all — the cmdlet has no `-Timeout` parameter, so adding one is an error, not a bound. `WaitForExit` counts only in command position, so `echo $p.WaitForExit()` is not a wait |
| `job_output` | `wait: true` with `timeout_ms` above the wait bound (5 minutes by default) |
| `wait_agent` | `timeout_ms` above the wait bound (5 minutes by default) |
| a `for`/`while`/`until` loop | whose body or condition reaches a `sleep`, when the loop as a whole holds the turn for 20 seconds or more; nested loops are paired by depth, so a sleep after an inner `done` still counts; `for i in {1..40}` counts 40 passes; a `while true`/`while :` whose body has no `break` is refused whatever the body does, and a backgrounded `sleep` joined by a `wait` counts as foreground — at the top level too, so `sleep 300 & wait` is refused while `sleep 300 &` is not. `until true` never runs its body, so it is allowed. The joining `wait` may carry `wait $!` (the most recent job) or `wait %N` (the Nth job of the job table, so `%1` is the first job the command started); `wait N` and `wait $N` are process ids this pass cannot resolve, so they join nothing here |

Commands are split on `&&`, `||`, `;`, `|`, `&`, and line breaks — including a lone carriage return — before each segment is checked. A segment backgrounded with `&` returns immediately, so it is allowed: `sleep 300 &` costs nothing, unless a later `wait` joins it back into the foreground — a bare `wait` joins every earlier job, `wait $!` the most recent one, and `wait %N` the Nth entry of the job table. Comments are dropped before every pass — a `#` that starts a word runs to the end of its line, and PowerShell `<# … #>` blocks go too — so `Get-Date # Start-Sleep 300` is not read as a sleep. Leading `VAR=value` assignments, wrappers such as `sudo`, `env`, `nohup`, `time`, `nice`, `stdbuf`, `command`, `exec`, and `busybox`, and command runners (`npx`, `bunx`, `pnpx`, `pnpm dlx`, `yarn exec`) are stepped over together with their own options, so `sudo -u root sleep 300` and `npx vite` are still seen. Heredoc bodies and PowerShell here-strings (`@'…'@`, `@"…"@`) are treated as file contents, not commands; `<<` inside arithmetic (`x=$((1<<n))`) is a bit shift and opens nothing. Quoted text is stripped first, so `echo "sleep 240"` is allowed — but an unpaired quote stays literal text, so `git commit -m don't care; sleep 300` no longer hides the sleep.

A PowerShell assignment prefix is stripped before the command word is read. `$out = sleep 300`, `$out=sleep 300`, `$null = …`, `$a.b = …`, `$env:X = …` and `$script:x = …` all still run the command on the right of the `=`, so the left side must not be taken for the command name — which is exactly what happened while only the `VAR=value` form was recognised, and it hid every blocking call written that way. Chained assignments (`$a = $b = sleep 300`) are stripped too. A `$`-prefixed word that is not followed by `=` is left alone, because `$x sleep 300` is not valid PowerShell and guessing there would be inventing a rule.

A loop is checked before the per-segment pass, because splitting on `;` cuts `do sleep 30; done` into pieces that no longer look like a loop. The hold is the whole loop, not one pass: `for i in $(seq 1 30); do sleep 10; done` is five minutes of a frozen turn even though no single sleep crosses the threshold. The iteration count is read from `$(seq 1 N)` or counted in a literal word list. The sleep may sit in the condition rather than the body — `while sleep 60; do …; done` checks, runs, checks again, and the check is the delay — and both halves count toward one pass. `while true` and `while :` have no exit path and are refused whatever their body does: a `while true; do echo x; done` never returns either, though `while true; do break; done` returns at once and is allowed. `until` runs its body only while the condition fails, so `until true; do …; done` never runs it and is allowed. Every `sleep` operand counts, the way GNU `sleep` adds them, and a sleep in front of `&&` runs in the foreground. A backgrounded sleep in the body returns at once and is not the delay, unless a `wait` joins it — `for i in $(seq 1 40); do sleep 30 & wait; done` blocks for the full 20 minutes, and `sleep 300 & wait` blocks for five. Comments are dropped before this pass, so a commented-out `# while true; …` is not read as a real loop. A loop whose body and condition have no `sleep` — `for f in *.txt; do wc -l "$f"; done` — is allowed, because it ends when the glob does. The loop pass is gated on a `done` being present and scans at most 64 loop heads, so a generated blob full of unbalanced heads costs a few milliseconds instead of a synchronous stall.

A blocking wait spends the turn exactly like a foreground delay, so the two wait tools are bounded the same way. `job_output({ wait: true })` and `wait_agent` return as soon as their condition is met, so their `timeout_ms` is a ceiling rather than a planned delay — the limit is therefore generous (5 minutes) and does not forbid waiting. Exceeding it is refused with an instruction to shorten the ceiling; for `job_output` the advice also names the non-blocking `job_output({ wait: false })` read, which does not exist for `wait_agent`. `job_output` without `wait: true` returns at once and is never refused. The judge sees only the call, so a wait on a job that has already settled is refused too; the retry with a shorter ceiling then returns the output immediately.

The two tools accept different ceilings, and each is read by its own rule. `job_output` takes any positive finite number, so a fractional ceiling above the limit is a wait the limit is meant to bound. `wait_agent` requires a safe integer from 10000 to 3600000 and rejects anything else itself, so a call outside that shape is left to the tool. A call that names no ceiling is judged against the host tools' shipped default of 30 seconds; that default and `job_output`'s own cap are configurable on the host side, and the guard reads neither, so a profile that changes them will wait longer or shorter than this rule assumes.

## Polling

Running the same check over and over is the substitute for waiting: `docker ps`, look, `docker ps`, look. Each round costs a full turn, and it is exactly what the advice "lift the check out of the loop" is trying to stop.

The same command more than **8 times inside 2 minutes** is refused, with the alternative named. The count is per agent, per tool, per working directory and per command text after whitespace normalisation, so `docker   ps` and `docker ps` in the same directory are one command, while two agents iterating on the same build — or one agent building in two directories — are counted separately. Backgrounded calls are not counted — that shape returns at once — and neither are calls refused for something else, since a refused command never ran. A refused repeat is not recorded either, so retrying the same refused call cannot keep extending its own lockout, and each key stops growing once it has tripped the limit. The window is timed on a monotonic clock.

The default is 8 rather than a tight 3 or 5 because a `dotnet build` re-run while iterating on compile errors is the same command several times inside two minutes, and refusing it costs the agent its build. A machine-generated loop is what a tight threshold was meant to catch, and it does not need a tight one. Set `pollRepeat: 5` for the tight setting.

This is the only state the guard keeps. It is bounded twice: expired entries are dropped on each pass, a command longer than 4 KiB is not a check and is never keyed at all (its length is read before whitespace normalisation, so a huge blob is not scanned), and the table is cleared once it reaches 256 commands — so a miss costs a missed refusal rather than a wrong one.

## What it refuses besides delays

A command that stops and waits for a **person** is a different failure: the delay has no end, and the prompt is usually invisible — the call simply never returns. `sudo` without `-n` asks for a password on a terminal nobody reads, `ssh` without `BatchMode` asks the same, and editors, pagers, `top`, REPLs and `docker run -it` wait for keystrokes.

These are refused **in the background as well**, unlike a delay. A background job has no stdin, so an interactive command there hangs silently: it never settles, so it never notifies, and the agent waits for a completion notice that cannot arrive.

| Refused | Allowed by the flag that removes the prompt |
| --- | --- |
| `sudo …`, `ssh host …`, `scp`, `sftp` | `sudo -n`, `ssh -o BatchMode=yes`. `ssh -T` is not one: it disables the pseudo-terminal, while the password and host-key questions are still asked on stdin |
| `less`, `more`, `man`, `vi`/`vim`/`nano`/`emacs`, `top`, `htop` | `less -F` (conditional: it quits only when the content fits one screen, so a longer file still leaves the pager open), `man -P cat` (the last `-P` wins), `emacs --batch`, `top -b -n N` (`-b` alone still runs forever) |
| bare `node`, `python`, `irb`, `psql`, `mysql` | `node script.mjs`, `node -e`, `python setup.py`, `python -c`, `psql -c`, `psql -f`, `mysql -e`. Batch flags are per tool: `mysql -p` is a password prompt, not `--print` |
| `rm -i`, `cp -i`, `mv -i` | `rm file`, `rm -rf build` |
| `docker run -it`, `docker exec -it`, `docker compose exec -it` | `docker run -d`, `docker exec box ls`; option values (`-p`, `--name`, `-v`, `-e`, `-H tcp://…`) are skipped so `-it` after them is still read |

`-o` on `ssh`/`scp`/`sftp` is not a blanket exemption: it only passes a setting through, so `ssh -o ConnectTimeout=5 host` still asks for a password and `-o StrictHostKeyChecking=no` still asks about the host key. Only `-o BatchMode=yes` (joined or separate) before the destination turns the prompt off; `-T` alone disables the pseudo-terminal. `-v` is verbose for `ssh`/`scp`/`sftp` and validate for `sudo`, so only the long `--version`/`--help` (and `-V` for ssh/scp/sftp) short-circuit.

A wrapper that only passes the terminal through does not hide the prompt behind it. `nohup`, `time`, `nice`, `stdbuf`, `command`, `exec` and `env` are stepped over — each with the options it consumes — so `nohup sudo apt update`, `nice -n 10 sudo apt update` and `env ssh host uptime` are refused. `sudo` stops the walk because it prompts itself, unless it carries `-n` or `--non-interactive`: then it has declared it will not prompt, and the command behind it is the one that waits, so `sudo -n vim notes.txt` is refused while `sudo -n apt-get update` is not.

`man` is refused unless it was told to send its page to a program that just prints: `man -P cat ls` and `man --pager=cat ls` return, `man --pager=less ls` and `man -P cat -P less ls` still wait. `ssh` options after the destination belong to the remote command: `ssh host -o BatchMode=yes uptime` still asks for a password.

An interpreter given a script argument runs a file and exits, so it is allowed; a database client given a name instead connects and waits, so `psql mydb` is refused while `psql -c "…" mydb` is not.

## The rule in the system prompt

Enforcement alone costs a round trip on every mistake, so the plugin also adds one short section to the system prompt with `ctx.systemPrompt.section()`, naming the same shapes and the alternative before the model acts. It is capped at 420 characters by a test, because a prompt section is paid on every request of every session and an unbounded one grows into a manual.

The seam is optional: a host without `systemPrompt` keeps full enforcement and loses only the hint, and a `section()` that throws is caught so the guard still mounts. The section comes down with the guard on unload. The section's `order` is anchored on the host's `TOOL_JOBS` placement (just after the last tool section), falling back to a fixed 1601 when the host does not answer — `section()` throws on a non-finite `order`, so omitting it is not a fallback, and an earlier version that anchored on a key the host does not have was silently never registered on any host. The test suite now stubs the host's real contract (`undefined` for unknown names, throw on non-finite) to pin this.

## What the refusal says

Each refusal names a *direction* to try next, chosen by the *kind* the rule decided on — a fixed delay, a polling loop, a follower, a server, a watch, a ping, a wait ceiling, or an interactive command. The kind is recorded where the rule fires, not re-read from the sentence afterwards: guidance used to be selected with `reason.includes('watch')` and five similar substring tests, so rewording a refusal silently dropped it into the generic advice while the tests, asserting the same sentence's final text, kept passing. A kind with no branch falls back to the generic line, and a test fails if any kind is added without one.

It deliberately does not name a replacement command. The guard sees one command and no context: a `sleep 300` may be waiting for a process, waiting for a service to come up, or may be padding that does not belong, and those three need different fixes. A concrete rewrite would be wrong in two of them, and a wrong instruction is worse than a general one because the agent follows it and then fails.

The third refusal for an agent adds one sentence stating the count. It states nothing the guard cannot know: it sees one call and no context, so it does not claim the refusals share a cause or tell the agent what its intent was. The count is per agent, not per mount, and only advances on refusals: allowed calls, `run_in_background` calls and the other bounded waits do not consume it.

The longer message costs more tokens per refusal than a bare one, and the counter sentence more again when it appears. Both are paid only when a refusal actually happens, where one extra round trip costs far more than the sentence — which is why the trade is taken.

## What it leaves alone

- `run_in_background: true` on a tool that really declares it — the command is meant to outlive the step. The flag alone is not enough: the host's parameter object is open, so a tool that takes only `command` (a persistent shell, same tool name) would otherwise be excused by a flag it never reads. A call whose resolved definition does not declare `run_in_background`, or has no visible definition, is judged as foreground.
- A non-empty `script_path` — the contents are not part of this call and are not read.
- Tools other than `bash`, `pwsh`, `pwsh_persistent`, `shell`, and `ops_bash`, apart from the two bounded wait tools. `bash` and `pwsh` also cover the persistent variants, which register under the same names and take no `run_in_background`. `ops_bash` comes from the separate [dsh-ops](https://www.npmjs.com/package/dsh-ops) package; `pwsh_persistent` and `shell` are not registered by any shipped package. All three names are kept for profiles that do install a matching tool and never match otherwise.
- Anything the detector throws on. Every path fails open: a guard bug must never block an unrelated command. The failure is logged through `ctx.logger.warn` so a broken detector does not look like a working guard. Refusal logging is bounded: at most 100 lines per mount and at most one line per second, with the count of suppressed lines reported on the next line that is written. A guard firing in a loop cannot flood the session log, and a run of suppressions still emits an occasional summary so a long refusal streak stays visible.

It is hygiene, not a security boundary. Destructive-command analysis stays with a dedicated tool such as cc-safety-net, which parses shell structure far more thoroughly than this package tries to.

## Install

```sh
dsh plugin --profile <name> add dsh-sleep-guard
```

`dsh plugin` forwards to pnpm, so pnpm has to be on `PATH`. Add `dsh-sleep-guard` to `dsh.profile.bundles` in the profile's `package.json` if the command does not do it for you, then restart DeepSeek Harness — an installed package only loads a fresh JavaScript module generation on restart.

To work on the source instead, clone it next to the profile and link it:

```sh
git clone https://github.com/guagua159/dsh-sleep-guard ~/.dsh/local-plugins/dsh-sleep-guard
```

```json
{ "dependencies": { "dsh-sleep-guard": "link:../../local-plugins/dsh-sleep-guard" } }
```

The path in `link:` is relative to the profile directory; adjust the number of `..` segments if you cloned elsewhere. Link rather than copy: a `link:` dependency points at the one checkout, so edits and `git pull` are picked up, while `file:` would install a second copy that nothing keeps in sync.

## Configure

Six values are adjustable from the patch layer; each keeps its shipped default when omitted, and a malformed value falls back to it rather than disabling the guard.

```yaml
- insert:
    - id: sleep-guard
      name: dsh-sleep-guard
      config:
        minSeconds: 60                                    # default 20
        maxWaitMs: 600000                                 # default 300000
        pollRepeat: 5                                     # default 8; 0 disables polling detection
        pollWindowMs: 60000                               # default 120000
        shellTools: ['bash', 'pwsh', 'shell']             # default: bash, pwsh, pwsh_persistent, shell, ops_bash
        scriptPathTools: ['script_runner']                # default: none
```

`minSeconds` is the shortest foreground delay worth refusing. `maxWaitMs` is the longest single blocking wait allowed, in milliseconds, for `job_output({ wait: true })` and `wait_agent`. `pollRepeat` and `pollWindowMs` bound polling; `pollRepeat: 0` turns that check off, and it is the only value that does — a fraction is not a count, so `pollRepeat: 0.5` falls back to the default of 8 instead of silently disabling the rule. `shellTools` replaces — not extends — the built-in list, so name every tool that carries a `command` argument in your profile; names are trimmed, and a list whose entries are all blank falls back to the built-in set rather than leaving the guard matching nothing. `scriptPathTools` names the tools whose `command` is a path to a script file rather than a command line; a call to one of those carrying a non-empty `script_path` is excused, because the text that runs is not in this call. It is empty by default: no shipped shell tool declares `script_path`, and since the host accepts undeclared arguments, trusting the property alone would let any caller switch the guard off for one call. The settings are read once when the row mounts, so a change takes effect after a restart.

## Limits

Detection is pattern-based, not a shell parser. These forms are **not** refused:

```sh
eval "sleep 300"
xargs sleep 300
find . -exec sleep 300 \;
(sleep 300)
if true; then sleep 300; fi
timeout 10 sleep 300
```

Command substitution (`$(sleep 300)`, `` `sleep 300` ``) and a shell payload
(`bash -c "sleep 300"`, `sh -c "tail -f x"`, `pwsh -Command …`) **are** covered:
the inner text is extracted and run through the same detectors, to a bounded
depth. Eval, `xargs`, `find -exec`, subshells and `if`/`then` blocks still hide
the command from a per-segment regex. Closing those needs an AST walker over a
real shell parser; this package stays dependency-free, so the gap is documented
instead of papered over.

A `for`/`while`/`until` loop **is** covered, because its delay is spelled out in the loop header and body even when the `;` separators split it. A loop is only measured by the `sleep` calls inside it: a loop whose body runs a slow external program (`for i in 1 2 3 4 5 6; do ./bench.exe; done`) is not refused, since nothing in the text says how long that program takes.

Two further bounds apply, both failing open. A command longer than 64 KiB is analyzed only up to that cut, since real calls average a few hundred characters and scanning a megabyte costs milliseconds per tool call. The whole-text `Start-Sleep` pass reads a call by its command position, so a wait inside a branch this pass does not evaluate — `if ($false) { Start-Sleep 20 }` — is read as a statement and refused even though that branch never runs; deciding which branch runs is not something this package attempts. A heredoc with no terminator swallows the lines after it in real shells too, so `echo hi << x` followed by `sleep 300` is allowed: bash treats the sleep as file content. The loop pass reads at most 64 loop heads and needs a `done` to be present at all, so a generated blob of unbalanced heads is left unanalysed rather than scanned to the last byte.

`tail -f --pid=N` is refused on purpose: it ends only when the watched process exits, which may be never or an hour from now.

## Test

```sh
node test/test.mjs
```

The suite covers detection, guard exemptions, interactive commands, polling bounds, prompt bounds, config handling, blocked-wait bounds, loop bounds, refusal guidance, logging bounds, per-agent state, detector cost bounds, the prompt-section contract, the kind-to-guidance contract, and a false-positive watch list; exit code 0 means all pass. The watch list runs through the guard the host calls, not through `findBlocking()` alone, because the interactive pass, the wait rule and the poll counter all live in the callback. `test/ab.mjs` measures the foreground-versus-background wall-clock difference — a demonstration of process overlap, not a property of the plugin — and the guard's own per-call cost by input shape.

## Verified hosts

`engines.dsh` declares `>=0.2.1-rc.2` with no upper bound. That range is the intended support range, not a record of what has been run: a version inside it is not thereby verified.

| Host | Status |
| --- | --- |
| DSH 0.3.0-rc.1 (Desktop, built-in Node 24.22.3) | Verified: the full suite passes, the guard denies through the real tool pipeline, and `exec.definition` carries the resolved tool definition this plugin reads |
| DSH 0.2.1-rc.2 up to 0.3.0-rc.1 | Not verified in this round |
| Later versions | Not verified |

## License

MIT

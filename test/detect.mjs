/**
 * Detector cases: the pure functions `findBlocking()` and `findInteractive()`
 * are asked directly, with no host and no guard callback.
 *
 * This layer proves what the rules decide. It cannot prove what the host
 * does with a decision: the guard callback cases still live in
 * `test/test.mjs`.
 */

import { findBlocking, findInteractive } from '../index.js';
import { bump, failures } from './harness.mjs';

export { INTERACTIVE, DETECT };
/** Interactive cases: category, command line, expected verdict. */
const INTERACTIVE = [
    // A prompt has no end and cannot be answered by the harness.
    ['sudo', 'sudo apt-get install -y foo', 'BLOCK'],
    ['sudo', 'sudo -n apt-get update', 'ALLOW'],
    ['sudo', 'sudo --version', 'ALLOW'],
    ['ssh', 'ssh host uptime', 'BLOCK'],
    ['ssh', 'ssh -o BatchMode=yes host uptime', 'ALLOW'],
    ['ssh', 'ssh -oBatchMode=yes host uptime', 'ALLOW'],
    // `-T` disables the pseudo-terminal, not the prompt: the password and
    // host-key questions are still asked on stdin, so it is not an exemption.
    ['ssh', 'ssh -T git@github.com', 'BLOCK'],
    ['ssh', 'ssh -T -o BatchMode=yes git@github.com', 'ALLOW'],
    // `-o` alone removes nothing: only `BatchMode=yes` turns the prompt off, so
    // any other setting still waits for a password or a host-key answer.
    ['ssh', 'ssh -o ConnectTimeout=5 host', 'BLOCK'],
    ['ssh', 'ssh -o StrictHostKeyChecking=no host', 'BLOCK'],
    ['ssh', 'ssh -oBatchMode=no host', 'BLOCK'],
    ['ssh', 'scp file host:/tmp', 'BLOCK'],
    ['ssh', 'scp -o BatchMode=yes a b', 'ALLOW'],
    ['ssh', 'sftp host', 'BLOCK'],
    ['ssh', 'sftp -o BatchMode=yes host', 'ALLOW'],
    // A wrapper that only passes the terminal through does not hide the prompt:
    // `nohup sudo …` still asks for a password.
    ['sudo', 'nohup sudo apt update', 'BLOCK'],
    ['sudo', 'time sudo apt update', 'BLOCK'],
    ['sudo', 'nice -n 10 sudo apt update', 'BLOCK'],
    ['sudo', 'command sudo apt update', 'BLOCK'],
    ['sudo', 'exec sudo apt update', 'BLOCK'],
    ['sudo', 'nohup sudo -n apt update', 'ALLOW'],
    // `env` only passes the terminal along, and `sudo -n` declared it will not
    // prompt — so the command behind them is the one that waits.
    ['ssh', 'env ssh host uptime', 'BLOCK'],
    ['ssh', 'env FOO=1 ssh host uptime', 'BLOCK'],
    ['ssh', 'env -i ssh host uptime', 'BLOCK'],
    ['ssh', 'env -u HOME ssh host uptime', 'BLOCK'],
    ['ssh', 'nohup env ssh host uptime', 'BLOCK'],
    ['ssh', 'time env ssh host uptime', 'BLOCK'],
    ['ssh', 'nice -n 10 env ssh host', 'BLOCK'],
    ['sudo', 'env sudo apt update', 'BLOCK'],
    ['sudo', 'env -i sudo apt update', 'BLOCK'],
    ['editor', 'env vim notes.txt', 'BLOCK'],
    ['repl', 'env psql mydb', 'BLOCK'],
    ['repl', 'env node', 'BLOCK'],
    ['ssh', 'sudo -n ssh host uptime', 'BLOCK'],
    ['editor', 'sudo -n vim notes.txt', 'BLOCK'],
    ['repl', 'sudo -n psql mydb', 'BLOCK'],
    ['container', 'sudo -n docker run -it ubuntu bash', 'BLOCK'],
    ['pager', 'sudo -n less x', 'BLOCK'],
    // `env` running ordinary work, and a `sudo -n` running ordinary work, are fine.
    ['other', 'env make', 'ALLOW'],
    ['other', 'env FOO=1 make', 'ALLOW'],
    ['other', 'sudo -n apt-get update', 'ALLOW'],
    ['other', 'sudo -n make', 'ALLOW'],
    // `env -S` splits its own argument into a command, so the text after it is
    // still read as a command word rather than skipped.
    ['other', 'env -S "ls"', 'ALLOW'],
    ['editor', 'nohup vim notes.txt', 'BLOCK'],
    ['ssh', 'time ssh host uptime', 'BLOCK'],
    // The wrappers themselves are not interactive when they run ordinary work.
    ['other', 'nohup make', 'ALLOW'],
    ['other', 'time ls', 'ALLOW'],
    ['other', 'nice -n 10 make', 'ALLOW'],
    ['other', 'stdbuf -oL node app.mjs', 'ALLOW'],
    ['other', 'command -v sleep', 'ALLOW'],
    // Both rule groups read one command chain now, so a lookup is a lookup for
    // the interactive pass too. `command -v vim` prints where `vim` is; it does
    // not open an editor. The two walkers used to disagree here.
    ['other', 'command -v vim', 'ALLOW'],
    ['other', 'command -V vim', 'ALLOW'],
    ['other', 'command -v tail', 'ALLOW'],
    // A `#` that starts a word opens a comment, so an apostrophe inside it does
    // not open a quote. Without this, `# @'` paired with an apostrophe on a later
    // line and blanked the commands between them. These are delay cases, so they
    // belong to the DETECT list; a comment names no interactive command.
    ['other', 'echo hi', 'ALLOW'],
    // The interactive class reads the nested payload too: a background job has no
    // stdin, so `bash -c "vim …"` hangs there and nobody can answer it.
    ['other', 'bash -c "vim notes.txt"', 'BLOCK'],
    ['other', 'bash -c "sudo apt update"', 'BLOCK'],
    ['other', 'bash -c "sleep 30"', 'ALLOW'],
    ['pager', 'less app.log', 'BLOCK'],
    ['pager', 'less -F app.log', 'ALLOW'],
    ['pager', 'man ls', 'BLOCK'],
    // `-P cat` sends the page to a program instead of a pager, so it returns.
    ['pager', 'man -P cat ls', 'ALLOW'],
    ['pager', 'man --pager=cat ls', 'ALLOW'],
    ['pager', 'man --pager=less ls', 'BLOCK'],
    ['editor', 'vim notes.txt', 'BLOCK'],
    ['editor', 'vi notes.txt', 'BLOCK'],
    ['editor', 'nano notes.txt', 'BLOCK'],
    ['editor', 'emacs --batch -l x.el', 'ALLOW'],
    ['monitor', 'top', 'BLOCK'],
    ['monitor', 'top -b -n 1', 'ALLOW'],
    ['monitor', 'top -b', 'BLOCK'],
    ['monitor', 'top -bn 5', 'ALLOW'],
    ['monitor', 'top -bn5', 'ALLOW'],
    // A REPL reads stdin forever; the one-shot forms do not.
    ['repl', 'python', 'BLOCK'],
    ['repl', 'python3', 'BLOCK'],
    ['repl', 'python -c "print(1)"', 'ALLOW'],
    ['repl', 'python -m json.tool x.json', 'ALLOW'],
    ['repl', 'node', 'BLOCK'],
    ['repl', 'node -e "console.log(1)"', 'ALLOW'],
    ['repl', 'psql mydb', 'BLOCK'],
    ['repl', 'psql -c "select 1" mydb', 'ALLOW'],
    // A batch flag anywhere among the arguments ends the question: `psql mydb -c …`
    // connects, runs the statement and exits. Only the first argument was read,
    // so that call was refused as an interactive session.
    ['repl', 'psql mydb -c "select 1"', 'ALLOW'],
    ['repl', 'psql mydb --command "select 1"', 'ALLOW'],
    ['repl', 'mysql mydb -e "select 1"', 'ALLOW'],
    ['repl', 'mysql mydb', 'BLOCK'],
    ['repl', 'redis-cli -c x', 'ALLOW'],
    // Confirmation flags.
    ['confirm', 'rm -i file.txt', 'BLOCK'],
    ['confirm', 'cp -i a b', 'BLOCK'],
    ['confirm', 'rm file.txt', 'ALLOW'],
    ['confirm', 'rm -rf build', 'ALLOW'],
    // A container given the terminal.
    ['container', 'docker run -it ubuntu bash', 'BLOCK'],
    ['container', 'docker exec -it box sh', 'BLOCK'],
    ['container', 'docker run -d nginx', 'ALLOW'],
    ['container', 'docker exec box ls', 'ALLOW'],
    // Only the container's own options count. `docker exec box grep -i key log`
    // passes `-i` to `grep`, which is the opposite of attaching a terminal;
    // scanning the whole argument list refused that call.
    ['container', 'docker exec box grep -i key log', 'ALLOW'],
    ['container', 'docker exec box ls -i', 'ALLOW'],
    ['container', 'docker run -i ubuntu sh', 'BLOCK'],
    ['container', 'docker exec --interactive box sh', 'BLOCK'],
    // Ordinary commands and quoted text are untouched.
    ['other', 'git status', 'ALLOW'],
    ['other', 'echo "sudo vim file"', 'ALLOW'],
    ['other', 'cd /tmp && vim notes.txt', 'BLOCK'],

    // --- regressions: sudo value-taking options and quoted safe flags ---
    ['sudo', 'sudo -n -u root vim x', 'BLOCK'],
    ['sudo', 'sudo -n -g staff ssh host', 'BLOCK'],
    ['sudo', 'sudo -n -u root ssh host', 'BLOCK'],
    ['ssh', 'ssh -o "BatchMode=yes" host uptime', 'ALLOW'],
    ['ssh', "ssh -o 'BatchMode=yes' host uptime", 'ALLOW'],
    ['ssh', 'scp -o "BatchMode=yes" a b', 'ALLOW'],
    ['pager', 'man -P "cat" ls', 'ALLOW'],
    ['pager', 'man --pager="cat" ls', 'ALLOW'],
    ['pager', 'man -P cat -P less ls', 'BLOCK'],
    ['ssh', 'ssh host -o BatchMode=yes uptime', 'BLOCK'],
    // --- round 1 regressions: interactive detection gaps ---
    ['other', `bash -c 'vim notes.txt; echo done'`, 'BLOCK'],
    ['ssh', 'ssh -v host', 'BLOCK'],
    ['ssh', 'ssh -V', 'ALLOW'],
    ['sudo', 'sudo -v', 'BLOCK'],
    ['container', 'docker run -p 8080:80 -it ubuntu bash', 'BLOCK'],
    ['container', 'docker run --name web -it ubuntu bash', 'BLOCK'],
    ['container', 'docker run -v /tmp:/app -it node:18 bash', 'BLOCK'],
    ['container', 'docker run -e FOO=1 -it ubuntu bash', 'BLOCK'],
    ['container', 'docker compose exec -it app sh', 'BLOCK'],
    ['container', 'docker -H tcp://x run -it ubuntu bash', 'BLOCK'],
    ['container', 'docker compose -f compose.yml exec -it web sh', 'BLOCK'],
    ['container', 'docker compose --project-name p exec -it web sh', 'BLOCK'],
    ['repl', 'psql -v ON_ERROR_STOP=1 mydb', 'BLOCK'],
    ['repl', 'mysql -h localhost -u root -p mydb', 'BLOCK'],
    ['repl', 'mysql -h localhost -u root -e "select 1" mydb', 'ALLOW'],
];

/** Detector cases: category, command line, expected verdict. */
const DETECT = [
    // --- sleep, POSIX threshold and units ---
    ['sleep', 'sleep 19', 'ALLOW'],
    ['sleep', 'sleep 20', 'BLOCK'],
    ['sleep', 'sleep 19.9', 'ALLOW'],
    ['sleep', 'sleep 0.5', 'ALLOW'],
    ['sleep', 'sleep 60', 'BLOCK'],
    ['sleep', 'sleep 300', 'BLOCK'],
    ['sleep', 'sleep 20s', 'BLOCK'],
    ['sleep', 'sleep 2m', 'BLOCK'],
    ['sleep', 'sleep 1h', 'BLOCK'],
    ['sleep', 'sleep 1d', 'BLOCK'],
    ['sleep', 'sleep 3600', 'BLOCK'],
    ['sleep', 'sleep 99999', 'BLOCK'],
    ['sleep', 'sleep 1.5e3', 'BLOCK'],
    ['sleep', 'sleep 1e1', 'ALLOW'],
    ['sleep', 'sleep abc', 'ALLOW'],
    ['sleep', 'sleep', 'ALLOW'],
    ['sleep', 'sleep.exe 300', 'BLOCK'],
    ['sleep', 'sleep 300 2>&1', 'BLOCK'],
    // A plain redirect and its target are not arguments of the command in front of
    // them: `Start-Sleep 20 > $null` waits twenty seconds and prints nothing.
    ['sleep', 'Start-Sleep 20 > $null', 'BLOCK'],
    ['sleep', 'Start-Sleep 20 >> log.txt', 'BLOCK'],
    ['sleep', 'sleep 300 > /dev/null', 'BLOCK'],
    ['sleep', 'sleep 300 &> out.log', 'BLOCK'],
    ['sleep', 'sleep 300 &>> out.log', 'BLOCK'],
    ['sleep', 'sleep 30&>/dev/null', 'BLOCK'],
    ['sleep', 'echo a; sleep 300 > log', 'BLOCK'],
    // --- round 1 regressions: quoted nested payloads, input redirects, Start-Sleep args ---
    ['sleep', `bash -c 'sleep 30; echo hi'`, 'BLOCK'],
    ['sleep', 'bash -c "sleep 30 && echo hi"', 'BLOCK'],
    ['sleep', `bash -c 'sleep 30\necho hi'`, 'BLOCK'],
    ['sleep', `/bin/bash -c 'sleep 30'`, 'BLOCK'],
    ['sleep', 'bash -cx "sleep 30"', 'BLOCK'],
    ['sleep', 'bash -o pipefail -c "sleep 30"', 'BLOCK'],
    ['sleep', 'sh -o pipefail -c "sleep 30"', 'BLOCK'],
    ['sleep', `bash -lc 'sleep 30'`, 'BLOCK'],
    ['sleep', `pwsh -NoProfile -Command 'sleep 30'`, 'BLOCK'],
    ['sleep', 'sleep 30 < /dev/null', 'BLOCK'],
    ['sleep', 'sleep 30 </dev/null', 'BLOCK'],
    ['sleep', 'Start-Sleep 30 < file', 'BLOCK'],
    ['sleep', `echo '$(sleep 30)'`, 'ALLOW'],
    ['sleep', `echo '\`sleep 30\`'`, 'ALLOW'],
    ['sleep', 'echo "$(sleep 30)"', 'BLOCK'],
    ['sleep', "echo \"I'm $(sleep 30), don't\"", 'BLOCK'],
    ['sleep', 'bash -c "printf \\"%s\\"; sleep 30"', 'BLOCK'],
    ['powershell', '(Start-Sleep -Seconds 30)', 'BLOCK'],
    ['powershell', '@(Start-Sleep -Seconds 30)', 'BLOCK'],
    ['powershell', 'Start-Sleep -Seconds 30 -ErrorAction SilentlyContinue', 'BLOCK'],
    ['powershell', 'Start-Sleep -Seconds 30 -ErrorAction Stop', 'BLOCK'],
    ['powershell', 'if ($true) { $env:X = Start-Sleep 20 }', 'BLOCK'],
    ['powershell', 'if ($true) { $a.b = Start-Sleep 20 }', 'BLOCK'],
    ['ping', 'ping -t -n 4 127.0.0.1', 'BLOCK', 'win32'],
    ['ping', 'ping -n 4 127.0.0.1', 'ALLOW', 'win32'],
    ['procwait', 'Start-Process pwsh -ArgumentList "-Wait"', 'ALLOW'],
    // A `>` inside quotes or a comparison is data, and `-gt` is not a redirect.
    ['sleep', 'echo "a > b"', 'ALLOW'],
    ['sleep', 'Write-Output a > b', 'ALLOW'],
    ['sleep', '[[ a > b ]]', 'ALLOW'],
    ['sleep', 'test 5 -gt 3', 'ALLOW'],
    ['sleep', 'a>=b', 'ALLOW'],
    ['sleep', 'cat < file', 'ALLOW'],

    // --- absolute and relative paths must resolve to the same command ---
    ['path', '/usr/bin/sleep 300', 'BLOCK'],
    ['path', '/bin/sleep 300', 'BLOCK'],
    ['path', './sleep 300', 'BLOCK'],
    ['path', '../bin/sleep 300', 'BLOCK'],
    ['path', 'C:/Windows/System32/PING.EXE example.com', 'BLOCK', 'linux'],
    ['path', '/usr/bin/tail -f app.log', 'BLOCK'],
    ['path', '/usr/bin/tail -n 20 app.log', 'ALLOW'],
    ['path', '/usr/bin/sleep 5', 'ALLOW'],

    // --- segmentation and wrappers ---
    ['structure', 'ls; sleep 60', 'BLOCK'],
    ['structure', 'ls && sleep 60', 'BLOCK'],
    ['structure', 'ls || sleep 60', 'BLOCK'],
    ['structure', 'sleep 60 | cat', 'BLOCK'],
    ['structure', 'sudo sleep 300', 'BLOCK'],
    ['structure', 'FOO=1 sleep 300', 'BLOCK'],
    ['structure', 'env A=b sleep 300', 'BLOCK'],
    ['structure', 'nohup sleep 300', 'BLOCK'],
    ['structure', 'time sleep 300', 'BLOCK'],
    ['structure', 'ls\ntail -f x.log', 'BLOCK'],
    // every line-break form separates commands, including a lone carriage return
    ['structure', 'ls\r\ntail -f x.log', 'BLOCK'],
    ['structure', 'ls\rtail -f x.log', 'BLOCK'],
    ['structure', 'ls\r', 'ALLOW'],
    // wrappers carry options of their own
    ['wrapper', 'sudo -u root sleep 300', 'BLOCK'],
    ['wrapper', 'sudo -E sleep 300', 'BLOCK'],
    ['wrapper', 'sudo -- sleep 300', 'BLOCK'],
    ['wrapper', 'sudo -u root -E sleep 300', 'BLOCK'],
    ['wrapper', 'time -p sleep 300', 'BLOCK'],
    ['wrapper', 'nice -n 10 sleep 300', 'BLOCK'],
    ['wrapper', 'stdbuf -oL sleep 300', 'BLOCK'],
    ['wrapper', 'env -i sleep 300', 'BLOCK'],
    ['wrapper', 'env -u HOME sleep 300', 'BLOCK'],
    ['wrapper', 'busybox sleep 300', 'BLOCK'],
    // `command -v sleep` only prints a path
    ['wrapper', 'command -v sleep', 'ALLOW'],
    ['wrapper', 'command -v tail', 'ALLOW'],
    // runners
    ['wrapper', 'npx vite', 'BLOCK'],
    ['wrapper', 'npx --yes vite', 'BLOCK'],
    ['wrapper', 'npx webpack serve', 'BLOCK'],
    ['wrapper', 'bunx nodemon app.js', 'BLOCK'],
    ['wrapper', 'pnpm dlx vite', 'BLOCK'],
    ['wrapper', 'yarn exec vite', 'BLOCK'],
    ['wrapper', 'npx tsc --noEmit', 'ALLOW'],
    ['wrapper', 'pnpm dlx serve dist', 'ALLOW'],
    // backgrounded work returns at once
    ['background', 'sleep 300 &', 'ALLOW'],
    ['background', 'sleep 300&', 'ALLOW'],
    ['background', 'npm start &', 'ALLOW'],
    ['background', 'nohup npm start > out.log 2>&1 &', 'ALLOW'],
    ['background', 'tail -f x & echo ok', 'ALLOW'],
    ['background', 'sleep 300 & sleep 300', 'BLOCK'],
    ['background', 'sleep 300 2>&1', 'BLOCK'],

    // --- tail ---
    ['tail', 'tail -f app.log', 'BLOCK'],
    ['tail', 'tail -F app.log', 'BLOCK'],
    ['tail', 'tail --follow app.log', 'BLOCK'],
    ['tail', 'tail --follow=name app.log', 'BLOCK'],
    ['tail', 'tail -n 20 app.log', 'ALLOW'],
    ['tail', 'tail -100 app.log', 'ALLOW'],
    ['tail', 'tail app.log', 'ALLOW'],

    // --- watch ---
    ['watch', 'watch -n 1 date', 'BLOCK'],
    ['watch', 'watch date', 'BLOCK'],
    ['watch', 'watch --version', 'ALLOW'],
    ['watch', 'watch -h', 'ALLOW'],

    // --- process waits ---
    // `Start-Process -Wait` holds the turn as long as the process runs, which
    // for a hung process is forever. The family was invisible before: the
    // reported shape was a build followed by a `-Wait` run, all on one line.
    ['procwait', 'Start-Process x -Wait', 'BLOCK'],
    ['procwait', 'Start-Process ".\\MemStress.exe" -ArgumentList @(\'--test\') -NoNewWindow -Wait -PassThru', 'BLOCK'],
    ['procwait', 'Wait-Process -Id 1', 'BLOCK'],
    ['procwait', 'Wait-Job $job', 'BLOCK'],
    ['procwait', '$p.WaitForExit()', 'BLOCK'],
    ['procwait', 'cd src; dotnet build x.csproj; $p = Start-Process app -Wait; Get-Content log', 'BLOCK'],
    // Bounded forms end on their own.
    ['procwait', 'Wait-Process -Id $p.Id -Timeout 60', 'ALLOW'],
    ['procwait', 'Wait-Process -Timeout:30', 'ALLOW'],
    ['procwait', 'Wait-Job $job -Timeout 30', 'ALLOW'],
    ['procwait', '$proc.WaitForExit(30000)', 'ALLOW'],
    ['procwait', '$proc.WaitForExit(0)', 'ALLOW'],
    ['procwait', 'Start-Process x -NoNewWindow -PassThru', 'ALLOW'],
    // `Start-Process` has no `-Timeout` parameter, so one is a typo, not a bound.
    ['procwait', 'Start-Process -Wait -Timeout 5 x', 'BLOCK'],
    // .NET reads the argument as milliseconds and treats `-1` as "wait forever".
    ['procwait', '$p.WaitForExit(-1)', 'BLOCK'],
    ['procwait', 'ls; $proc.WaitForExit(-1)', 'BLOCK'],
    ['procwait', '$p.WaitForExit( $ms )', 'ALLOW'],
    ['procwait', '$p.WaitForExit([TimeSpan]::FromSeconds(30))', 'ALLOW'],
    ['procwait', 'echo $p.WaitForExit(-1)', 'ALLOW'],
    // Comments, quoted text and word prefixes are not the cmdlet.
    ['procwait', '# Wait-Process waits forever', 'ALLOW'],
    ['procwait', 'echo "Start-Process -Wait"', 'ALLOW'],
    ['procwait', 'git wait-fix', 'ALLOW'],
    ['procwait', 'Get-Process | Select-Object -First 5', 'ALLOW'],

    // --- ping ---
    // A bare `ping` is bounded on Windows (four echoes, ~3 s) but not on
    // MSYS/Linux, so the platform is passed explicitly to keep CI deterministic
    // on both runners.
    ['ping', 'ping example.com', 'BLOCK', 'linux'],
    ['ping', 'ping 127.0.0.1', 'BLOCK', 'linux'],
    ['ping', 'ping -t example.com', 'BLOCK', 'linux'],
    ['ping', 'ping -c 4 example.com', 'ALLOW', 'linux'],
    ['ping', 'ping -c4 example.com', 'ALLOW', 'linux'],
    ['ping', 'ping -n 4 example.com', 'ALLOW', 'linux'],
    ['ping', 'ping -n4 example.com', 'ALLOW', 'linux'],
    ['ping', 'ping --count 4 example.com', 'ALLOW', 'linux'],
    // -w is a per-reply timeout, never a count: the ping still never ends.
    ['ping', 'ping -w 1000 example.com', 'BLOCK', 'linux'],
    ['ping', 'ping -l 64 example.com', 'BLOCK', 'linux'],
    ['ping', 'ping -a example.com', 'BLOCK', 'linux'],
    ['ping', 'ping -n 4 -w 1000 example.com', 'ALLOW', 'linux'],
    // A bare -n with no number is Linux "numeric output", not a count.
    ['ping', 'ping -n example.com', 'BLOCK', 'linux'],
    ['ping', 'ping6 example.com', 'BLOCK', 'linux'],
    ['ping', 'ping6 -c 4 example.com', 'ALLOW', 'linux'],
    // Windows: only -t runs until interrupted; the rest returns on its own.
    ['ping', 'ping example.com', 'ALLOW', 'win32'],
    ['ping', 'ping 127.0.0.1', 'ALLOW', 'win32'],
    ['ping', 'ping -l 64 127.0.0.1', 'ALLOW', 'win32'],
    ['ping', 'ping -w 1000 127.0.0.1', 'ALLOW', 'win32'],
    ['ping', 'ping -n 4 127.0.0.1', 'ALLOW', 'win32'],
    ['ping', 'ping -t 127.0.0.1', 'BLOCK', 'win32'],
    // Help and version print and return on both: the one real false refusal
    // found in the historical command corpus.
    ['ping', 'ping -h', 'ALLOW', 'linux'],
    ['ping', 'ping -h', 'ALLOW', 'win32'],
    ['ping', 'ping --help', 'ALLOW', 'win32'],
    ['ping', 'ping -V', 'ALLOW', 'win32'],
    ['ping', 'ping --version', 'ALLOW', 'linux'],

    // --- follow-mode log readers ---
    ['logs', 'journalctl -f', 'BLOCK'],
    ['logs', 'journalctl --follow', 'BLOCK'],
    ['logs', 'journalctl -n 100', 'ALLOW'],
    ['logs', 'docker logs -f web', 'BLOCK'],
    ['logs', 'docker logs --follow web', 'BLOCK'],
    ['logs', 'docker logs web', 'ALLOW'],
    ['logs', 'docker compose logs -f', 'BLOCK'],
    ['logs', 'docker compose logs --follow web', 'BLOCK'],
    ['logs', 'docker compose logs', 'ALLOW'],
    // compose global options shift the verb, but `logs` is still there
    ['logs', 'docker compose -f docker-compose.yml logs -f api', 'BLOCK'],
    ['logs', 'docker compose --file docker-compose.yml logs -f', 'BLOCK'],
    ['logs', 'docker compose -p myproj logs -f', 'BLOCK'],
    ['logs', 'docker compose -f docker-compose.yml logs', 'ALLOW'],
    ['logs', 'docker-compose logs -f', 'BLOCK'],
    ['logs', 'kubectl logs -f pod/web', 'BLOCK'],
    ['logs', 'kubectl logs --follow pod/web', 'BLOCK'],
    ['logs', 'kubectl logs pod/web', 'ALLOW'],
    ['logs', 'kubectl -n prod logs -f pod/web', 'BLOCK'],

    // --- dev servers ---
    ['server', 'npm start', 'BLOCK'],
    ['server', 'npm run dev', 'BLOCK'],
    ['server', 'npm run serve', 'BLOCK'],
    ['server', 'npm run watch', 'BLOCK'],
    ['server', 'pnpm run dev', 'BLOCK'],
    ['server', 'pnpm dev', 'BLOCK'],
    ['server', 'yarn start', 'BLOCK'],
    ['server', 'yarn dev', 'BLOCK'],
    ['server', 'bun dev', 'BLOCK'],
    ['server', 'npm test', 'ALLOW'],
    ['server', 'npm run build', 'ALLOW'],
    ['server', 'npm install', 'ALLOW'],
    ['server', 'npm ci', 'ALLOW'],
    ['server', 'yarn --version', 'ALLOW'],
    ['server', 'vite', 'BLOCK'],
    ['server', 'vite preview', 'BLOCK'],
    ['server', 'vite --host', 'BLOCK'],
    ['server', 'vite build', 'ALLOW'],
    ['server', 'vite build --mode production', 'ALLOW'],
    ['server', 'vite optimize', 'ALLOW'],
    ['server', 'vite --version', 'ALLOW'],
    ['server', 'nodemon app.js', 'BLOCK'],
    ['server', 'nodemon --version', 'ALLOW'],
    ['server', 'nodemon --help', 'ALLOW'],
    ['server', 'webpack serve', 'BLOCK'],
    ['server', 'webpack --mode production', 'ALLOW'],
    // Help and version print and return whichever subcommand they follow, so a
    // `--help` after `serve` never starts a server.
    ['server', 'webpack serve --help', 'ALLOW'],
    ['server', 'webpack serve --version', 'ALLOW'],
    ['server', 'pnpm -C app dev', 'BLOCK'],
    ['server', 'npm --prefix web run dev', 'BLOCK'],
    ['server', 'yarn --cwd web dev', 'BLOCK'],
    ['server', 'vite --config vite.config.ts build', 'ALLOW'],
    ['server', 'webpack serve -h', 'ALLOW'],
    ['server', 'vite preview --help', 'ALLOW'],
    ['server', 'nodemon app.js --help', 'ALLOW'],
    ['server', 'npm run dev --help', 'ALLOW'],

    // --- PowerShell ---
    ['powershell', 'Start-Sleep -Seconds 60', 'BLOCK'],
    ['powershell', 'Start-Sleep -Seconds 19', 'ALLOW'],
    ['powershell', 'Start-Sleep -Milliseconds 30000', 'BLOCK'],
    ['powershell', 'Start-Sleep -Milliseconds 5000', 'ALLOW'],
    ['powershell', 'Start-Sleep 30', 'BLOCK'],
    ['powershell', 'Start-Sleep 5', 'ALLOW'],
    ['powershell', 'Start-Sleep -s 30', 'BLOCK'],
    ['powershell', 'Start-Sleep -S 30', 'BLOCK'],
    ['powershell', 'Start-Sleep -sec 30', 'BLOCK'],
    ['powershell', 'Start-Sleep -m 30000', 'BLOCK'],
    ['powershell', 'Start-Sleep -m 5000', 'ALLOW'],
    ['powershell', 'Start-Sleep -Seconds:30', 'BLOCK'],
    ['powershell', 'Start-Sleep -Seconds $t', 'ALLOW'],
    ['powershell', 'Sleep 30', 'BLOCK'],
    ['powershell', 'ls; Start-Sleep -Seconds 30', 'BLOCK'],
    ['powershell', 'Write-Host hi; Start-Sleep -Seconds 30; Write-Host done', 'BLOCK'],
    ['powershell', 'Get-Process | Start-Sleep 30', 'BLOCK'],
    ['powershell', 'Start-Sleep -Seconds 30 -Verbose', 'BLOCK'],

    // --- PowerShell assignment prefixes ---
    // `$out = sleep 300` still runs sleep; splitting on whitespace left `$out` as the
    // command word, so the assignment hid the delay entirely.
    ['powershell', '$out = sleep 300', 'BLOCK'],
    ['powershell', '$out = sleep 300 2>&1 | Out-String', 'BLOCK'],
    ['powershell', '$out=sleep 300', 'BLOCK'],
    ['powershell', '$null = sleep 300', 'BLOCK'],
    ['powershell', '$a.b = sleep 300', 'BLOCK'],
    ['powershell', '$env:X = sleep 300', 'BLOCK'],
    ['powershell', '$script:x = sleep 300', 'BLOCK'],
    ['powershell', '$out=Start-Sleep -Seconds 30', 'BLOCK'],
    ['powershell', '$x = sleep 300; Write-Host hi', 'BLOCK'],
    ['powershell', '$a = $b = sleep 300', 'BLOCK'],
    ['powershell', '$log = tail -f app.log', 'BLOCK'],
    // Assigning a value, or reading a variable, runs nothing that blocks.
    ['powershell', '$out = 5', 'ALLOW'],
    ['powershell', '$x = "hello world"', 'ALLOW'],
    ['powershell', 'Write-Host $out', 'ALLOW'],
    ['powershell', '$out = git status', 'ALLOW'],
    ['powershell', '$out = 5 -eq 5', 'ALLOW'],
    ['powershell', '$out = $(Get-Date)', 'ALLOW'],
    ['powershell', '$t = 30; Start-Sleep -Seconds $t', 'ALLOW'],

    // --- quoting must not create false positives ---
    ['quoting', 'echo "sleep 240"', 'ALLOW'],
    ['quoting', "echo 'tail -f x'", 'ALLOW'],
    ['quoting', 'git commit -m "sleep 300 fix"', 'ALLOW'],
    ['quoting', 'grep "npm start" package.json', 'ALLOW'],

    // --- an unpaired apostrophe must not swallow the rest of the line ---
    ['quoting', "echo it's && sleep 300", 'BLOCK'],
    ['quoting', "git commit -m don't care; sleep 300", 'BLOCK'],
    ['quoting', "echo don't; sleep 300", 'BLOCK'],
    ['quoting', "echo it's fine", 'ALLOW'],
    ['quoting', 'echo "unterminated; sleep 300', 'BLOCK'],

    // --- regressions: quoted sleep durations, summed operands, nesting, wait args ---
    ['sleep', 'sleep "30"', 'BLOCK'],
    ['sleep', "sleep '30'", 'BLOCK'],
    ['sleep', 'sleep 12 12', 'BLOCK'],
    ['sleep', 'echo $(sleep 30)', 'BLOCK'],
    ['sleep', 'x=$(sleep 30)', 'BLOCK'],
    ['sleep', "bash -c 'sleep 30'", 'BLOCK'],
    // A payload inside quotes is data to every other pass but a command here,
    // so it is read from the text that kept its quotes. The quoted forms used
    // to be lost before the nested pass ever saw them.
    ['sleep', 'bash -c "sleep 30"', 'BLOCK'],
    ['sleep', 'echo "$(sleep 20)"', 'BLOCK'],
    ['sleep', 'sh -c "tail -f x"', 'BLOCK'],
    // The runner must stand where a command starts. `echo bash -c sleep 30`
    // prints a sentence; reading the verb anywhere refused that call.
    ['sleep', 'echo bash -c sleep 30', 'ALLOW'],
    ['sleep', 'echo "bash -c sleep 30"', 'ALLOW'],
    ['sleep', 'sh -c "sleep 30"', 'BLOCK'],
    ['loop', 'sleep 30 & wait $!', 'BLOCK'],
    ['loop', 'sleep 30 & wait %1', 'BLOCK'],
    // `%N` counts job-table entries, so `%1` is the first job this command
    // started and it reaches that job. A bare number is a process id: measured
    // in bash, `sleep 2 & wait 1` exits 127 in about 12 ms with "pid 1 is not a
    // child of this shell", so it joins nothing the text can show.
    ['loop', 'sleep 30 & wait 1', 'ALLOW'],
    ['loop', 'sleep 30 & wait $1', 'ALLOW'],
    // The whole-text `Start-Sleep` pass runs before segmenting, so it must leave
    // a backgrounded segment to the per-segment pass, which knows it returns at
    // once. A match inside a foreground block stays, since nothing else reads it.
    ['powershell', 'Start-Sleep 20 &', 'ALLOW'],
    ['powershell', 'Start-Sleep 20 & echo ok', 'ALLOW'],
    ['powershell', 'Start-Sleep 20 & wait', 'BLOCK'],
    ['powershell', 'Start-Sleep 20', 'BLOCK'],
    ['powershell', 'ls; Start-Sleep 20', 'BLOCK'],
    ['powershell', '$out = Start-Sleep 20', 'BLOCK'],
    ['powershell', 'if ($true) { Start-Sleep 20 }', 'BLOCK'],
    ['loop', 'sleep 30 & wait %2', 'ALLOW'],
    ['loop', 'sleep 1 & sleep 30 & wait %2', 'BLOCK'],
    ['loop', 'sleep 1 & sleep 30 & wait %1', 'ALLOW'],
    // `$!` joins the most recent job only: measured, `sleep 2 & sleep 0.2 & wait
    // $!` waits about 0.2 s, not 2 s.
    ['loop', 'sleep 1 & sleep 30 & wait $!', 'BLOCK'],
    ['loop', 'sleep 30 & wait 1; sleep 20 &', 'ALLOW'],
    // false positives from whole-text regexes must stay allowed
    ['other', 'echo Start-Sleep 30', 'ALLOW'],
    ['other', 'grep Start-Sleep src/', 'ALLOW'],
    ['other', 'echo $p.WaitForExit()', 'ALLOW'],
    ['other', 'echo $(date)', 'ALLOW'],
    ['other', "bash -c 'echo hi'", 'ALLOW'],

    // --- heredoc bodies are file contents, not commands ---
    ['heredoc', "cat > run.sh <<'EOF'\nsleep 300\nEOF", 'ALLOW'],
    ['heredoc', 'cat > run.sh <<EOF\nnpm start\nEOF', 'ALLOW'],
    ['heredoc', "cat > run.sh <<'EOF'\nsleep 300\nEOF\nsleep 300", 'BLOCK'],
    ['heredoc', "cat > a.txt <<'A'\nx\nA\ncat > b.txt <<'B'\ny\nB", 'ALLOW'],
    // `<<` inside quotes is not an opener: the next line is still a command
    ['heredoc', 'echo "a << b"\nsleep 300', 'BLOCK'],
    // an unterminated heredoc swallows what follows, so nothing after it runs
    ['heredoc', 'echo hi << x\nsleep 300', 'ALLOW'],
    // a bit shift is not a heredoc opener: the next line still runs
    ['heredoc', 'x=$((1<<n))\nsleep 300', 'BLOCK'],
    ['heredoc', '(( x = 1<<3 ))\nsleep 300', 'BLOCK'],
    ['heredoc', 'echo $((1<<n)); sleep 300', 'BLOCK'],
    ['heredoc', 'y=$((2<<3))\ntail -f log', 'BLOCK'],
    ['heredoc', 'x=$((1<<3))', 'ALLOW'],
    // An opener inside a comment opens nothing. Each pair below names a real
    // command after a commented-out opener: reading the opener blanked the lines
    // that followed and hid the command.
    ['heredoc', "Write-Output 'ordinary' # << EOF\nStart-Sleep 20", 'BLOCK'],
    ['heredoc', "Write-Output x # @'\nStart-Sleep 20\n'@", 'BLOCK'],
    ['heredoc', 'echo hi # << x\nsleep 300', 'BLOCK'],
    // The quote pass needs the same state: an apostrophe inside a comment does
    // not open a quote, so it cannot pair with one on a later line.
    ['heredoc', "Write-Output x # it's\nStart-Sleep 20", 'BLOCK'],
    ['heredoc', "Write-Output a#b's\nStart-Sleep 20", 'BLOCK'],
    // The same openers outside a comment still blank their bodies.
    ['heredoc', "cat > run.sh <<EOF\nsleep 300\nEOF", 'ALLOW'],
    ['heredoc', "$s = @'\nStart-Sleep 20\n'@", 'ALLOW'],
    ['heredoc', "$s = @'\nStart-Sleep 20\n'@\nStart-Sleep 20", 'BLOCK'],

    // --- foreground polling loops ---
    // A loop hides its delay from the per-segment check: `segments()` splits at the
    // `;` inside `do … done`, so the loop is matched on the whole text first.
    ['loop', 'for i in $(seq 1 40); do sleep 30; done', 'BLOCK'],
    ['loop', 'for i in $(seq 1 20); do sleep 30; if ! tasklist //FI x; then break; fi; done', 'BLOCK'],
    ['loop', 'for i in $(seq 1 30); do D=$(ls -td logs/*gui* | head -1); sleep 10; done', 'BLOCK'],
    ['loop', 'while true; do sleep 30; done', 'BLOCK'],
    ['loop', 'until grep -q DONE log; do sleep 60; done', 'BLOCK'],
    // Iterations come from the word list, so quoted arguments must still count as words.
    ['loop', 'for m in "" "-M:8G" "-M:20G"; do echo $m; sleep 9; done', 'BLOCK'],
    // Total hold decides: 30 passes of 10 s is five minutes even though no single
    // sleep crosses the 20 s threshold; 2 passes of 5 s stays under it.
    ['loop', 'for i in $(seq 1 2); do sleep 5; done', 'ALLOW'],
    ['loop', 'for i in $(seq 1 4); do sleep 10; done', 'BLOCK'],
    // A loop with no sleep in its body ends when the glob or the stream does.
    ['loop', 'for f in *.txt; do wc -l "$f"; done', 'ALLOW'],
    ['loop', 'for i in $(seq 1 100); do echo $i; done', 'ALLOW'],
    ['loop', 'while read -r line; do echo "$line"; done < file.txt', 'ALLOW'],
    ['loop', 'for m in "" "-M:8G" "-M:20G"; do echo $m; done', 'ALLOW'],
    // Below the threshold in total, and a body the guard cannot measure.
    ['loop', 'for i in $(seq 1 40); do sleep 0.2; done', 'ALLOW'],
    ['loop', 'for i in {1..40}; do sleep 1; done', 'BLOCK'],
    ['loop', 'for i in {1..10}; do sleep 1; done', 'ALLOW'],
    ['loop', 'for i in 1 2 3 4 5 6; do ./bench.exe --selftest; done', 'ALLOW'],
    // The sleep may be the condition: the check itself is the delay, and the
    // loop never ends because nothing changes between passes.
    ['loop', 'while sleep 60; do echo tick; done', 'BLOCK'],
    ['loop', 'until sleep 30; do x; done', 'BLOCK'],
    // `while true` has no exit path, so it is refused whatever the body holds —
    // a 5 s sleep per pass was allowed by a header regex anchored at the wrong
    // end and matched nothing.
    ['loop', 'while true; do sleep 5; done', 'BLOCK'],
    ['loop', 'while :; do sleep 5; done', 'BLOCK'],
    ['loop', 'while true; do echo x; done', 'BLOCK'],
    ['loop', 'while :; do echo x; done', 'BLOCK'],
    // A backgrounded sleep in the body returns at once, and is not the delay —
    // unless a `wait` joins it, in which case the pass blocks for the full sleep.
    // `while true` is refused whatever the body does, so the background case
    // is a `for` loop.
    ['loop', 'for i in $(seq 1 40); do sleep 30 & echo $i; done', 'ALLOW'],
    ['loop', 'for i in $(seq 1 40); do sleep 30 & wait; done', 'BLOCK'],
    ['loop', 'for i in $(seq 1 40); do sleep 5 & wait; done', 'BLOCK'],
    // Two loops in one command: the second `wait` is seen too (a global regex
    // reused through `test()` kept its lastIndex and missed it).
    ['loop', 'for i in $(seq 1 40); do sleep 5 & echo $i; done; for j in $(seq 1 40); do sleep 5 & wait; done', 'BLOCK'],
    ['loop', 'while true; do sleep 30 & done; wait', 'BLOCK'],
    // A nested loop's `done` does not end the outer body: pairing is by depth,
    // and the outer multiplier still applies to a sleep after the inner `done`.
    ['loop', 'for i in $(seq 1 40); do for f in a b; do echo $f; done; sleep 30; done', 'BLOCK'],
    // nested loop pairing: the inner `done` must not end the outer body
    ['loop', 'for i in $(seq 1 2); do for f in a b; do echo $f; done; sleep 15; done', 'BLOCK'],
    ['loop', 'for i in $(seq 1 2); do for j in 1 2; do echo $j; done; sleep 10; done', 'BLOCK'],
    ['loop', 'for i in 1 2; do for j in 1 2; do echo $j; done; sleep 5; done', 'ALLOW'],
    ['loop', 'for i in 1 2; do for j in 1 2; do sleep 5; done; done', 'BLOCK'],
    ['loop', 'for i in 1 2; do for j in 1 2; do for k in 1 2; do sleep 2; done; done; done', 'ALLOW'],
    ['loop', 'for i in {1..10}; do sleep 1; 2; done', 'ALLOW'],
    ['loop', 'for i in $(seq 1 40); do if [ -f x ]; then break; fi; sleep 30; done', 'BLOCK'],
    // A commented-out loop is not a loop. The whole-text match runs before
    // segmentation, so without the comment pass a `# while true; …` line was
    // refused as a real one.
    ['loop', '# while true; do sleep 30; done\nls', 'ALLOW'],
    ['loop', '# for i in $(seq 1 40); do sleep 30; done\nls', 'ALLOW'],
    ['loop', '# polling loop below\nwhile true; do sleep 30; done', 'BLOCK'],
    // A trailing comment is not a command either, and the whole-text passes
    // (`Start-Sleep`, `.WaitForExit()`, the loop match) used to read it as one.
    ['loop', 'echo hi # while true; do sleep 1; done', 'ALLOW'],
    ['loop', 'echo hi # for i in 1 2; do sleep 30; done', 'ALLOW'],
    ['loop', 'Get-Date # Start-Sleep 300', 'ALLOW'],
    ['loop', 'git status # Start-Sleep -Seconds 300', 'ALLOW'],
    ['loop', 'Get-Process; # Start-Sleep 300', 'ALLOW'],
    ['loop', 'echo hi # $p.WaitForExit()', 'ALLOW'],
    ['loop', 'Write-Output hi\n# $p.WaitForExit()', 'ALLOW'],
    ['loop', '<# Start-Sleep 300 #>', 'ALLOW'],
    ['loop', 'Write-Output hi <# Start-Sleep 300 #> ; ls', 'ALLOW'],
    // A `#` glued to a word is not a comment opener.
    ['loop', 'echo a#b; sleep 300', 'BLOCK'],
    // A `#` opens a comment to the end of its line, so a call written after one
    // on the same line is commented out too.
    ['loop', 'echo hi # note; sleep 300', 'ALLOW'],
    ['loop', 'echo hi\nsleep 300', 'BLOCK'],

    // --- a backgrounded command a later `wait` joins back into the foreground ---
    ['loop', 'sleep 300 & wait', 'BLOCK'],
    ['loop', 'npm start & wait', 'BLOCK'],
    ['loop', 'tail -f x.log & wait', 'BLOCK'],
    ['loop', 'sleep 300 & sleep 1 & wait', 'BLOCK'],
    // Without the join, `&` really does return at once.
    ['loop', 'sleep 300 &', 'ALLOW'],
    ['loop', 'sleep 300 & echo ok', 'ALLOW'],
    ['loop', 'sleep 300 & waitfor', 'ALLOW'],
    // Only a `wait` after the `&` can join it.
    ['loop', 'wait; sleep 300 &', 'ALLOW'],
    ['loop', 'echo wait; sleep 300 &', 'ALLOW'],
    ['loop', 'sleep 300 & echo wait', 'ALLOW'],

    // --- loop windows: a long header or body used to hide the sleep entirely ---
    ['loop', 'for i in ' + 'a'.repeat(400) + '; do sleep 60; done', 'BLOCK'],
    ['loop', 'for i in 1 2; do echo ' + 'x'.repeat(3000) + '; sleep 60; done', 'BLOCK'],
    ['loop', 'for i in 1 2; do sleep 60; echo $i', 'ALLOW'],
    // `until` runs its body only while the condition fails, so `until true` never
    // runs it and `while true; do break; done` runs it once and returns.
    ['loop', 'until true; do echo ok; done', 'ALLOW'],
    ['loop', 'until true; do sleep 300; done', 'ALLOW'],
    ['loop', 'while true; do break; done', 'ALLOW'],
    ['loop', 'until false; do sleep 300; done', 'BLOCK'],
    // The `;` that ends the header is not an item of the list: two items are two
    // passes, and 2 x 7s is under the threshold.
    ['loop', 'for i in a b ; do sleep 7; done', 'ALLOW'],
    ['loop', 'for i in a b c ; do sleep 7; done', 'BLOCK'],
    // `&&` is a conjunction and the command in front of it runs in the foreground.
    ['loop', 'for i in 1 2; do sleep 10 && echo ok; done', 'BLOCK'],
    ['loop', 'for i in 1 2; do sleep 5 && echo ok; done', 'ALLOW'],
    // GNU sleep adds its operands, so `sleep 6 6` waits twelve seconds.
    ['loop', 'for i in 1 2; do sleep 6 6; done', 'BLOCK'],
    ['loop', 'for i in 1 2; do sleep 3 3; done', 'ALLOW'],
    // The condition runs once per pass as well, so both halves count. A `while`
    // header states no iteration count, so one pass is assumed: 60 + 60 is over
    // the threshold and 5 + 5 is under it.
    ['loop', 'while sleep 60; do sleep 60; done', 'BLOCK'],
    ['loop', 'while sleep 5; do sleep 5; done', 'ALLOW'],
    ['loop', 'while sleep 5; do echo x; done', 'ALLOW'],

    // --- here-strings are source text, not commands ---
    ['heredoc', "$s = @'\nfor i in $(seq 1 40); do sleep 30; done\n'@\nWrite-Host $s", 'ALLOW'],
    ['heredoc', "$s = @'\nimport x from 'y';\nfor (const a of b) { c(a); }\n'@\nSet-Content f.mjs $s", 'ALLOW'],
    // A real loop after a closed here-string is still a command.
    ['heredoc', "$s = @'\nsleep 300\n'@\nfor i in $(seq 1 40); do sleep 30; done", 'BLOCK'],

    // --- unrelated commands ---
    ['other', 'echo hi', 'ALLOW'],
    ['other', 'ls -la', 'ALLOW'],
    ['other', 'git status', 'ALLOW'],
    ['other', 'curl -s https://example.com', 'ALLOW'],
    ['other', 'cat app.log', 'ALLOW'],
    ['other', 'docker build -f Dockerfile .', 'ALLOW'],
    ['other', 'docker ps', 'ALLOW'],
    ['other', 'docker compose up -d', 'ALLOW'],
    ['other', 'kubectl get pods', 'ALLOW'],
    ['other', '', 'ALLOW'],
    ['other', null, 'ALLOW'],
];

/** Run every detector case. */
export function runDetectLayer() {
    for (const [category, command, expected, platform] of DETECT) {
        let actual;
        let detail = '';
        try {
            const reason = platform === undefined ? findBlocking(command) : findBlocking(command, 20, platform);
            actual = reason === null ? 'ALLOW' : 'BLOCK';
            detail = reason ?? '';
        } catch (error) {
            actual = 'THREW';
            detail = String(error?.message ?? error);
        }
        const passed = actual === expected;
        bump(category, passed);
        if (!passed) failures.push({ category, command, expected, actual, detail });
    }

    for (const [category, command, expected] of INTERACTIVE) {
        let actual;
        let detail = '';
        try {
            const reason = findInteractive(command);
            actual = reason === null ? 'ALLOW' : 'BLOCK';
            detail = reason ?? '';
        } catch (error) {
            actual = 'THREW';
            detail = String(error?.message ?? error);
        }
        const passed = actual === expected;
        bump(`interactive-${category}`, passed);
        if (!passed) failures.push({ category: 'interactive', command, expected, actual, detail });
    }
}

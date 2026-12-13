/**
 * Guard cases: the callback the host actually calls, mounted through
 * `apply()` with a stub context.
 *
 * This layer proves what the host does with a decision — exemptions, config
 * fallbacks, the prompt-section contract and per-agent state. What the rules
 * decide on their own is the layer in `test/detect.mjs`.
 */

import { apply, PROMPT_MAX_CHARS } from '../index.js';
import { mountGuard, bump, failures } from './harness.mjs';

export { HANDLER, FALSE_POSITIVE, CONFIG };
const HANDLER = [
    ['deny', { name: 'pwsh', arguments: { command: 'sleep 240' } }, 'DENY'],
    ['deny', { name: 'pwsh', arguments: { command: 'tail -f x' } }, 'DENY'],
    ['deny', { name: 'bash', arguments: { command: 'npm run dev' } }, 'DENY'],
    ['deny', { name: 'pwsh', arguments: { command: 'Start-Sleep -Seconds 30' } }, 'DENY'],
    ['deny', { name: 'shell', arguments: { command: 'watch date' } }, 'DENY'],
    ['deny', { name: 'pwsh', arguments: { command: '/usr/bin/sleep 300' } }, 'DENY'],
    ['deny', { name: 'pwsh_persistent', arguments: { command: 'sleep 240' } }, 'DENY'],
    // `ops_bash` ships with the separate dsh-ops package; the name stays in
    // SHELL_TOOLS so profiles that install it keep working. It never matches
    // when that package is absent, which is why no live tool uses it here.
    ['deny', { name: 'ops_bash', arguments: { command: 'sleep 240' } }, 'DENY'],
    ['exempt', { name: 'pwsh', arguments: { command: 'sleep 240', run_in_background: true } }, 'ALLOW'],
    ['exempt', { name: 'pwsh', arguments: { command: 'tail -f x', run_in_background: true } }, 'ALLOW'],
    // `script_path` excuses a call only for a tool configured as carrying one.
    // The host accepts undeclared arguments, so trusting the property alone let
    // any caller switch the guard off for a single call by adding it.
    ['exempt', { name: 'pwsh', arguments: { command: 'sleep 240', script_path: 'a.sh' } }, 'DENY'],
    ['exempt', { name: 'pwsh', arguments: { command: 'sleep 240', script_path: '' } }, 'DENY'],
    ['exempt', { name: 'pwsh', arguments: { command: 'sleep 240', script_path: ' ' } }, 'DENY'],
    ['exempt', { name: 'read', arguments: { path: 'x' } }, 'ALLOW'],
    ['exempt', { name: 'pwsh', arguments: {} }, 'ALLOW'],
    ['exempt', { name: 'pwsh', arguments: null }, 'ALLOW'],
    ['exempt', { name: 'pwsh' }, 'ALLOW'],
    ['exempt', {}, 'ALLOW'],
    ['exempt', { name: 'pwsh', arguments: { command: 'sleep 5' } }, 'ALLOW'],
    ['exempt', { name: 'pwsh', arguments: { command: 'ls -la' } }, 'ALLOW'],
    // Blocking waits are judged by their requested ceiling, not by a command.
    ['wait', { name: 'wait_agent', arguments: { timeout_ms: 3600000 } }, 'DENY'],
    ['wait', { name: 'wait_agent', arguments: { timeout_ms: 360000 } }, 'DENY'],
    ['wait', { name: 'wait_agent', arguments: { timeout_ms: 300000 } }, 'ALLOW'],
    ['wait', { name: 'wait_agent', arguments: { timeout_ms: 10000 } }, 'ALLOW'],
    ['wait', { name: 'wait_agent', arguments: {} }, 'ALLOW'],
    ['wait', { name: 'wait_agent', arguments: null }, 'ALLOW'],
    ['wait', { name: 'job_output', arguments: { job_id: 'x', wait: true, timeout_ms: 600000 } }, 'DENY'],
    ['wait', { name: 'job_output', arguments: { job_id: 'x', wait: true, timeout_ms: 240000 } }, 'ALLOW'],
    ['wait', { name: 'job_output', arguments: { job_id: 'x', wait: true } }, 'ALLOW'],
    // A plain read returns what is already there, so its timeout is irrelevant.
    ['wait', { name: 'job_output', arguments: { job_id: 'x', timeout_ms: 600000 } }, 'ALLOW'],
    ['wait', { name: 'job_output', arguments: { job_id: 'x', wait: false, timeout_ms: 600000 } }, 'ALLOW'],
    // `job_output` waits for any positive finite number, so a fractional ceiling
    // over the limit is still a wait the limit is meant to bound.
    ['wait', { name: 'job_output', arguments: { job_id: 'x', wait: true, timeout_ms: 300001.5 } }, 'DENY'],
    ['wait', { name: 'job_output', arguments: { job_id: 'x', wait: true, timeout_ms: 299999.5 } }, 'ALLOW'],
    ['wait', { name: 'job_output', arguments: { job_id: 'x', wait: true, timeout_ms: 300000.5 } }, 'DENY'],
    ['wait', { name: 'job_output', arguments: { job_id: 'x', wait: true, timeout_ms: 300001 } }, 'DENY'],
    ['wait', { name: 'job_output', arguments: { job_id: 'x', wait: true, timeout_ms: 300000 } }, 'ALLOW'],
    // `wait_agent` rejects anything outside a safe integer in 10000–3600000; such
    // a call never waits, so the tool's own error is the right answer.
    ['wait', { name: 'wait_agent', arguments: { timeout_ms: 300000.5 } }, 'ALLOW'],
    // The denial explains why backgrounding does not help here.
    ['wait', { name: 'wait_agent', arguments: { timeout_ms: 3600000.5 } }, 'ALLOW'],
    ['wait', { name: 'wait_agent', arguments: { timeout_ms: 5000 } }, 'ALLOW'],
    ['wait', { name: 'job_list', arguments: {} }, 'ALLOW'],
    // A shell tool that happens to carry a timeout named for a wait is not one.
    ['exempt', { name: 'pwsh', arguments: { command: 'git status', timeout_ms: 600000 } }, 'ALLOW'],
];

/** Legal commands that must never be refused (false-positive watch list). */
const FALSE_POSITIVE = [
    'ls -la',
    'git status',
    'git commit -m "fix: sleep timeout handling"',
    'git commit -m don\'t care',
    'tail -n 50 app.log',
    // `tail -f --pid=N` terminates only when that process dies, which may be never
    // or an hour from now; refusing it is deliberate, so it is not listed here.
    'ping -c 3 localhost',
    'ping -n 4 localhost',
    'npm ci',
    'npm run build',
    'npm test',
    'docker build -f Dockerfile .',
    'docker compose up -d',
    'docker compose logs',
    'kubectl logs pod/web',
    'kubectl get pods',
    'curl -s https://api.example.com/health',
    'cat /var/log/app.log',
    'grep -r "watch" src/',
    'echo "Start-Sleep -Seconds 60"',
    'webpack --mode production',
    'journalctl -n 200',
    'docker logs web',
    'sleep 5',
    'sleep 19',
    'vite build',
    'nodemon --version',
    'watch --version',
    'command -v sleep',
    'sleep 300 &',
    "cat > run.sh <<'EOF'\nsleep 300\nEOF",
];

/** Config cases: [category, config, exec, expected]. Each mounts its own guard. */
const CONFIG = [
    ['config', undefined, { name: 'pwsh', arguments: { command: 'sleep 30' } }, 'DENY'],
    ['config', null, { name: 'pwsh', arguments: { command: 'sleep 30' } }, 'DENY'],
    ['config', 'nonsense', { name: 'pwsh', arguments: { command: 'sleep 30' } }, 'DENY'],
    ['config', { minSeconds: 60 }, { name: 'pwsh', arguments: { command: 'sleep 30' } }, 'ALLOW'],
    ['config', { minSeconds: 60 }, { name: 'pwsh', arguments: { command: 'sleep 60' } }, 'DENY'],
    ['config', { minSeconds: 60 }, { name: 'pwsh', arguments: { command: 'Start-Sleep 30' } }, 'ALLOW'],
    ['config', { minSeconds: 5 }, { name: 'pwsh', arguments: { command: 'sleep 5' } }, 'DENY'],
    ['config', { minSeconds: 'abc' }, { name: 'pwsh', arguments: { command: 'sleep 30' } }, 'DENY'],
    ['config', { minSeconds: -5 }, { name: 'pwsh', arguments: { command: 'sleep 30' } }, 'DENY'],
    ['config', { minSeconds: 0 }, { name: 'pwsh', arguments: { command: 'sleep 30' } }, 'DENY'],
    ['config', { shellTools: ['bash'] }, { name: 'bash', arguments: { command: 'sleep 240' } }, 'DENY'],
    ['config', { shellTools: ['bash'] }, { name: 'pwsh', arguments: { command: 'sleep 240' } }, 'ALLOW'],
    ['config', { shellTools: [] }, { name: 'pwsh', arguments: { command: 'sleep 240' } }, 'DENY'],
    // A malformed list falls back to the shipped set rather than silencing the
    // guard: the filter drops every entry, which leaves an empty set behind.
    ['config', { shellTools: ['', null, 7, {}] }, { name: 'pwsh', arguments: { command: 'sleep 240' } }, 'DENY'],
    ['config', { shellTools: 'bash' }, { name: 'pwsh', arguments: { command: 'sleep 240' } }, 'DENY'],
    ['config', { shellTools: [null] }, { name: 'pwsh', arguments: { command: 'sleep 240' } }, 'DENY'],
    ['config', { shellTools: ['bash', 'custom_shell'] }, { name: 'custom_shell', arguments: { command: 'tail -f x' } }, 'DENY'],
    // `maxWaitMs` bounds a blocking wait; omit it and the shipped 5 minutes apply.
    ['config', { maxWaitMs: 600000 }, { name: 'job_output', arguments: { job_id: 'x', wait: true, timeout_ms: 540000 } }, 'ALLOW'],
    ['config', { maxWaitMs: 60000 }, { name: 'job_output', arguments: { job_id: 'x', wait: true, timeout_ms: 540000 } }, 'DENY'],
    ['config', { maxWaitMs: 60000 }, { name: 'wait_agent', arguments: { timeout_ms: 30000 } }, 'ALLOW'],
    ['config', { maxWaitMs: 'abc' }, { name: 'wait_agent', arguments: { timeout_ms: 360000 } }, 'DENY'],
    ['config', { maxWaitMs: -1 }, { name: 'wait_agent', arguments: { timeout_ms: 360000 } }, 'DENY'],
    // A fraction is not a count: flooring 0.5 to 0 used to switch polling off,
    // which is the opposite of what the setting says. Only 0 disables it.
    ['config', { pollRepeat: 0 }, { name: 'pwsh', arguments: { command: 'sleep 30' } }, 'DENY'],
    ['config', { pollRepeat: 0.5 }, { name: 'pwsh', arguments: { command: 'sleep 30' } }, 'DENY'],
    ['config', { pollRepeat: 2.5 }, { name: 'pwsh', arguments: { command: 'sleep 30' } }, 'DENY'],
    ['config', { pollRepeat: -0.5 }, { name: 'pwsh', arguments: { command: 'sleep 30' } }, 'DENY'],
    ['config', { pollRepeat: Number.NaN }, { name: 'pwsh', arguments: { command: 'sleep 30' } }, 'DENY'],
    // A tool name is trimmed, so a stray space cannot leave the guard naming
    // nothing and matching nothing.
    ['config', { shellTools: [' pwsh '] }, { name: 'pwsh', arguments: { command: 'sleep 240' } }, 'DENY'],
    ['config', { shellTools: ['bash', ' custom_shell '] }, { name: 'custom_shell', arguments: { command: 'tail -f x' } }, 'DENY'],
    ['config', { shellTools: ['   '] }, { name: 'pwsh', arguments: { command: 'sleep 240' } }, 'DENY'],
    ['config', { scriptPathTools: [' script_runner '] }, { name: 'script_runner', arguments: { command: 'sleep 240', script_path: 'a.sh' } }, 'ALLOW'],
    ['config', { scriptPathTools: ['   '] }, { name: 'pwsh', arguments: { command: 'sleep 240', script_path: 'a.sh' } }, 'DENY'],
];

/** Run every guard case driven by the arrays above, and the prompt contract. */
export function runGuardLayer() {
    // The prompt rule is paid on every request, so its size is capped and checked.
    {
        const mounted = [];
        let captured = null;
        let disposed = false;
        const returnedDisposer = apply({
            tools: { guard: (fn) => { mounted.push(fn); return () => {}; } },
            logger: { warn: () => {} },
            systemPrompt: {
                section: (s) => { captured = s; return () => { disposed = true; }; },
                getSectionOrder: () => 7,
            },
        });
        const sizeOk = captured !== null && captured.text().length <= PROMPT_MAX_CHARS;
        bump('prompt', sizeOk);
        if (!sizeOk) failures.push({ category: 'prompt', command: 'section within PROMPT_MAX_CHARS', expected: `<= ${PROMPT_MAX_CHARS}`, actual: String(captured?.text?.().length ?? 'no section'), detail: '' });

        const namesRule = captured !== null && /run_in_background/.test(captured.text());
        bump('prompt', namesRule);
        if (!namesRule) failures.push({ category: 'prompt', command: 'section names the alternative', expected: 'mentions run_in_background', actual: captured?.text?.() ?? '', detail: '' });

        const disposedOk = disposed === false;
        bump('prompt', disposedOk);
        if (!disposedOk) failures.push({ category: 'prompt', command: 'section must not be disposed at mount', expected: 'still registered', actual: 'disposed', detail: '' });

        // Cordis collects the value `apply` returns, so unloading calls it; the section
        // must come down with the guard rather than outliving it.
        const release = returnedDisposer;
        let disposedOnUnload = false;
        if (typeof release === 'function') {
            release();
            disposedOnUnload = disposed === true;
        }
        bump('prompt', disposedOnUnload);
        if (!disposedOnUnload) failures.push({ category: 'prompt', command: 'unload disposes the section', expected: 'disposed', actual: 'still registered', detail: '' });

        // The contract the real host keeps (`dsh-system-prompt`): `getSectionOrder`
        // returns undefined for a name outside its table, and `section()` throws on
        // a non-finite order. The stub above returns a number for every name, which
        // hid a version that anchored on a key the host does not have: the section
        // was never registered and the throw was swallowed. Each case below must
        // register exactly one section with a finite order.
        {
            const cases = [
                ['known key TOOL_JOBS', { TOOL_BASH: 1000, TOOL_PWSH: 1010, TOOL_JOBS: 1600, MCP_SERVERS: 3100 }, 1601],
                ['unknown key falls back', { TOOL_BASH: 1000 }, 1601],
                ['no getSectionOrder falls back', undefined, 1601],
            ];
            for (const [label, table, expectedOrder] of cases) {
                const registered = [];
                let guardHere = null;
                try {
                    apply({
                        tools: { guard: (fn) => { guardHere = fn; return () => {}; } },
                        logger: { warn: () => {} },
                        systemPrompt: {
                            ...(table === undefined ? {} : { getSectionOrder: (name) => table[name] }),
                            section: (s) => {
                                if (!Number.isFinite(s.order)) throw new TypeError(`prompt section "${s.name}" order must be a finite number`);
                                registered.push(s);
                                return () => {};
                            },
                        },
                    });
                    const ok = registered.length === 1 && registered[0].order === expectedOrder && typeof guardHere === 'function';
                    bump('prompt', ok);
                    if (!ok) failures.push({ category: 'prompt', command: `section order: ${label}`, expected: `1 section @${expectedOrder}`, actual: `${registered.length} section(s) @${registered.map((s) => s.order).join(',')}`, detail: '' });
                } catch (error) {
                    bump('prompt', false);
                    failures.push({ category: 'prompt', command: `section order: ${label}`, expected: 'no throw', actual: String(error?.message ?? error), detail: '' });
                }
            }
        }

        // A host without the seam still gets enforcement.
        let guardWithout = null;
        try {
            apply({ tools: { guard: (fn) => { guardWithout = fn; return () => {}; } }, logger: { warn: () => {} } });
            const denies = typeof guardWithout?.({ name: 'pwsh', arguments: { command: 'sleep 300' } }) === 'string';
            bump('prompt', denies);
            if (!denies) failures.push({ category: 'prompt', command: 'no systemPrompt still enforces', expected: 'DENY', actual: 'ALLOW', detail: '' });
        } catch (error) {
            bump('prompt', false);
            failures.push({ category: 'prompt', command: 'no systemPrompt must not throw', expected: 'no throw', actual: String(error?.message ?? error), detail: '' });
        }

        // A seam that throws must not take the guard down with it.
        let guardWhenBroken = null;
        try {
            apply({
                tools: { guard: (fn) => { guardWhenBroken = fn; return () => {}; } },
                logger: { warn: () => {} },
                systemPrompt: { section: () => { throw new Error('seam broke'); }, getSectionOrder: () => 1 },
            });
            const denies = typeof guardWhenBroken?.({ name: 'pwsh', arguments: { command: 'sleep 300' } }) === 'string';
            bump('prompt', denies);
            if (!denies) failures.push({ category: 'prompt', command: 'throwing seam still enforces', expected: 'DENY', actual: 'ALLOW', detail: '' });
        } catch (error) {
            bump('prompt', false);
            failures.push({ category: 'prompt', command: 'throwing seam must not throw', expected: 'no throw', actual: String(error?.message ?? error), detail: '' });
        }
    }

    const guard = mountGuard();
    for (const [category, exec, expected] of HANDLER) {
        let actual;
        let detail = '';
        try {
            const denial = guard(exec);
            actual = typeof denial === 'string' ? 'DENY' : 'ALLOW';
            detail = typeof denial === 'string' ? denial : '';
        } catch (error) {
            actual = 'THREW';
            detail = String(error?.message ?? error);
        }
        const passed = actual === expected;
        bump(category, passed);
        if (!passed) failures.push({ category, command: JSON.stringify(exec), expected, actual, detail });
    }

    for (const [category, config, exec, expected] of CONFIG) {
        let actual;
        let detail = '';
        try {
            const mounted = mountGuard(config);
            const denial = mounted(exec);
            actual = typeof denial === 'string' ? 'DENY' : 'ALLOW';
            detail = typeof denial === 'string' ? denial : '';
        } catch (error) {
            actual = 'THREW';
            detail = String(error?.message ?? error);
        }
        const passed = actual === expected;
        bump(category, passed);
        if (!passed) {
            failures.push({ category, command: `config=${JSON.stringify(config)} exec=${JSON.stringify(exec)}`, expected, actual, detail });
        }
    }
}

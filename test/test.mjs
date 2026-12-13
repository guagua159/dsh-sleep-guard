/**
 * Test suite for dsh-sleep-guard.
 *
 * Runs entirely in-process: no real delay is ever executed, because the guard
 * would refuse its own test command. Detector cases call findBlocking(); guard
 * cases call apply() with a stub context whose `tools.guard` records the guard.
 *
 * Exit code: 0 = all pass, 1 = at least one failure.
 */

import { performance } from 'node:perf_hooks';
import { findBlocking, findInteractive, apply, name, PROMPT_MAX_CHARS, guidanceFor } from '../index.js';
import { KINDS } from '../src/rules/shared.js';
import { SHELL_DEFINITION, FOREGROUND_ONLY_DEFINITION, DEFAULT_DEFINITION, mountGuard, bump, failures, stats, warnings, report } from './harness.mjs';
import { runDetectLayer } from './detect.mjs';
import { runBenchLayer } from './bench.mjs';



/** Guard cases: the full apply() pipeline, including exemptions. */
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

// A throwing detector must fail open and say so, rather than passing silently.
{
    const exploding = mountGuard({ shellTools: ['bash'], minSeconds: 20 });
    let actual;
    let detail = '';
    try {
        const denial = exploding({ name: 'bash', arguments: Object.defineProperty({}, 'command', {
            get() { throw new TypeError('detector blew up'); },
        }) });
        actual = denial === undefined ? 'ALLOW' : 'DENY';
        detail = warnings.length > 0 ? `warned:${warnings.length}` : 'no-warning';
    } catch (error) {
        actual = 'THREW';
        detail = String(error?.message ?? error);
    }
    const passed = actual === 'ALLOW' && warnings.length > 0;
    bump('config', passed);
    if (!passed) failures.push({ category: 'config', command: 'throwing detector fails open + logs', expected: 'ALLOW', actual, detail });
}

// The refusal names a direction to try next, and the direction matches the shape
// of what was refused. A direction, not a replacement command: the guard cannot
// see why the call was written, so it must not claim to know the fix.
{
    const GUIDANCE = [
        ['sleep', 'sleep 300', /Say what the delay is waiting for/],
        ['sleep', 'Start-Sleep -Seconds 30', /Say what the delay is waiting for/],
        ['loop', 'for i in $(seq 1 40); do sleep 30; done', /Decide what the loop is really waiting for/],
        ['loop', 'until grep -q x log; do sleep 60; done', /Decide what the loop is really waiting for/],
        ['watch', 'watch date', /a command that re-runs itself/],
        ['follow', 'tail -f app.log', /Read the end of the log once/],
        ['follow', 'docker compose logs -f', /Read the end of the log once/],
        ['server', 'vite', /a server is meant to outlive/],
        ['server', 'npm run dev', /a server is meant to outlive/],
    ];
    for (const [category, command, pattern] of GUIDANCE) {
        const mounted = mountGuard();
        const denial = mounted({ name: 'pwsh', arguments: { command } });
        const passed = typeof denial === 'string' && pattern.test(denial);
        bump('guidance', passed);
        if (!passed) {
            failures.push({ category: 'guidance', command, expected: String(pattern), actual: typeof denial === 'string' ? denial : 'ALLOW', detail: '' });
        }
    }

    // The wait tools keep their own advice: the fix is a shorter ceiling, not a
    // background job, and the two are not interchangeable.
    const forWait = mountGuard();
    const waitDenial = forWait({ name: 'job_output', arguments: { job_id: 'x', wait: true, timeout_ms: 600000 } });
    const waitOk = typeof waitDenial === 'string' && /timeout_ms of 300000 or less/.test(waitDenial);
    bump('guidance', waitOk);
    if (!waitOk) failures.push({ category: 'guidance', command: 'wait tool keeps its own advice', expected: 'ceiling advice', actual: String(waitDenial), detail: '' });

    // `wait_agent` waits for inbox input, not for a job, so its advice names only
    // the ceiling it can shorten; the `job_output({ wait: false })` read does not
    // exist for it.
    const agentDenial = forWait({ name: 'wait_agent', arguments: { timeout_ms: 600000 } });
    const agentOk = typeof agentDenial === 'string'
        && /timeout_ms of 300000 or less/.test(agentDenial)
        && !/job_output/.test(agentDenial);
    bump('guidance', agentOk);
    if (!agentOk) failures.push({ category: 'guidance', command: 'wait_agent advice names no job_output read', expected: 'ceiling advice only', actual: String(agentDenial), detail: '' });

    // The process advice must not promise a timeout `Start-Process` cannot take.
    const processAdvice = guidanceFor({ kind: 'process', reason: 'x' });
    const processAdviceOk = /Start-Process -Wait has no timeout to add/.test(processAdvice)
        && /-Timeout for Wait-Process and Wait-Job/.test(processAdvice);
    bump('guidance', processAdviceOk);
    if (!processAdviceOk) failures.push({ category: 'guidance', command: 'process advice names only real timeouts', expected: 'no Start-Process -Timeout', actual: processAdvice, detail: '' });

    // Guidance is keyed on the verdict's kind, not on words in the sentence it
    // produced. Every kind must reach a branch of its own — a kind falling
    // through to the generic line is a missing entry, not a rewording.
    // The detector is asked for its verdict directly, so this pins the mapping
    // even if a sentence is later rewritten.
    const KIND_GUIDANCE = [
        ['sleep', 'a 300s foreground sleep', /Say what the delay is waiting for/],
        ['loop', 'a loop holding 1200s in the foreground (40 x 30s)', /Decide what the loop is really waiting for/],
        ['watch', 'a `watch` loop that never returns', /a command that re-runs itself/],
        ['follow', 'a following `tail` that never returns', /Read the end of the log once/],
        ['follow', 'a follow-mode log reader that never returns', /Read the end of the log once/],
        ['server', 'a dev server that never returns', /a server is meant to outlive/],
        ['ping', 'a `ping` without a count that never returns', /Bound the run with a packet count/],
        ['process', 'a `Start-Process -Wait`/`Wait-Process` with no timeout that lasts as long as the process does', /give the wait a ceiling it really has/],
        ['wait', 'a 600s blocking wait', /Pass a shorter timeout_ms/],
        ['interactive', 'interactive: `sudo` waits for a password', /Make it non-interactive/],
    ];
    for (const [kind, reason, pattern] of KIND_GUIDANCE) {
        const denial = guidanceFor({ kind, reason });
        const passed = typeof denial === 'string' && pattern.test(denial);
        bump('guidance', passed);
        if (!passed) {
            failures.push({ category: 'guidance', command: `kind ${kind} keeps its own advice`, expected: String(pattern), actual: String(denial), detail: '' });
        }
    }

    // The generic line is the only fallback, and it must name the background job:
    // a refusal that explains nothing is worse than one that names a direction.
    const generic = guidanceFor({ kind: 'a-kind-no-rule-produces', reason: 'something new' });
    const genericOk = /run_in_background|background job/.test(generic);
    bump('guidance', genericOk);
    if (!genericOk) failures.push({ category: 'guidance', command: 'unknown kind falls back to generic advice', expected: 'names a background job', actual: generic, detail: '' });

    // Every kind the rules define has an entry: the switch's default must be
    // unreachable for them. This is the guard against a future rule that adds a
    // kind and forgets the advice.
    const unmapped = Object.values(KINDS).filter((kind) => guidanceFor({ kind, reason: 'x' }).includes('Start it in a background job and collect it with job_output, or add a bound'));
    const exhaustive = unmapped.length === 0;
    bump('guidance', exhaustive);
    if (!exhaustive) failures.push({ category: 'guidance', command: 'every KINDS value has its own advice', expected: 'no kind on the generic line', actual: `unmapped: ${unmapped.join(', ')}`, detail: '' });
}

// Repeated refusals escalate once, at the third, and then stay put: an agent that
// is refused again is usually rephrasing the same intent, not changing approach.
{
    const mounted = mountGuard();
    const lines = [];
    for (let i = 1; i <= 5; i += 1) {
        lines.push(mounted({ name: 'pwsh', arguments: { command: `sleep ${100 + i}` } }));
    }
    const escalatesAtThird = !/refusal #/.test(lines[0])
        && !/refusal #/.test(lines[1])
        && /refusal #3 for this agent in this session/.test(lines[2]);
    bump('guidance', escalatesAtThird);
    if (!escalatesAtThird) failures.push({ category: 'guidance', command: 'escalation starts at the third refusal', expected: 'no,no,yes', actual: lines.map((l) => (/refusal #/.test(l) ? 'yes' : 'no')).join(','), detail: '' });

    // The tail states the count and nothing it cannot know: it does not claim the
    // refusals share a cause, and it does not tell the agent what its intent was.
    const statesOnlyFacts = /if these refusals share a cause, fix that cause/.test(lines[2])
        && !/rephrasing the same intent/.test(lines[2])
        && !/change the approach rather than the wording/.test(lines[2]);
    bump('guidance', statesOnlyFacts);
    if (!statesOnlyFacts) failures.push({ category: 'guidance', command: 'the refusal tail states only what the guard can know', expected: 'a count and no claim about intent', actual: String(lines[2]), detail: '' });

    // It does not keep escalating: the wording is added once and only the number
    // moves after that. A second sentence per refusal would be noise.
    const sentences = (line) => (line.match(/[.!?](?:\s|$)/g) ?? []).length;
    const stable = sentences(lines[2]) === sentences(lines[4]);
    bump('guidance', stable);
    if (!stable) failures.push({ category: 'guidance', command: 'escalated text stops growing', expected: 'same sentence count', actual: `${sentences(lines[2])} vs ${sentences(lines[4])}`, detail: '' });

    // Allowed calls and background jobs are not refusals, so they do not advance it.
    const fresh = mountGuard();
    fresh({ name: 'pwsh', arguments: { command: 'git status' } });
    fresh({ name: 'pwsh', arguments: { command: 'sleep 300', run_in_background: true } });
    fresh({ name: 'read', arguments: { path: 'x' } });
    const firstCounted = fresh({ name: 'pwsh', arguments: { command: 'sleep 300' } });
    const notCounted = !/refusal #/.test(firstCounted);
    bump('guidance', notCounted);
    if (!notCounted) failures.push({ category: 'guidance', command: 'only refusals advance the counter', expected: 'plain', actual: firstCounted, detail: '' });
}

// The detector layer: every DETECT and INTERACTIVE case, run against the pure
// functions. Its cases and loops live in `test/detect.mjs`.
runDetectLayer();

// The cost bounds. Their cases live in `test/bench.mjs`.
runBenchLayer();

// The watch list runs through the guard the host actually calls, not through
// `findBlocking()` alone. A legal command can pass the detector and still be
// refused by the callback — the interactive pass, the wait rule and the poll
// counter all live there — so testing the detector proved less than it looked.
const falsePositives = [];
{
    // Polling is off for the watch list: every command here is run once, and a
    // repeat count would refuse a legal command for being legal twice.
    const mounted = mountGuard({ pollRepeat: 0 });
    for (const command of FALSE_POSITIVE) {
        let reason = null;
        try {
            reason = mounted({ name: 'pwsh', arguments: { command } });
        } catch (error) {
            reason = `THREW: ${String(error?.message ?? error)}`;
        }
        if (reason !== undefined && reason !== null) falsePositives.push({ command, reason });
    }
}

// Refusal logging is capped and rate-limited: a guard firing in a loop must not
// turn the session log into a wall of one-line warnings.
{
    const refusals = [];
    let burst = null;
    apply({
        tools: { guard: (fn) => { burst = fn; return () => {}; } },
        logger: { warn: (...args) => { refusals.push(args.join(' ')); } },
    });
    for (let i = 0; i < 500; i += 1) burst({ name: 'pwsh', arguments: { command: 'sleep 300' } });
    // 500 refusals in one burst collapse to a single line, because of the gap.
    const burstOk = refusals.length === 1;
    bump('logging', burstOk);
    if (!burstOk) failures.push({ category: 'logging', command: '500 refusals in one burst', expected: '1 line', actual: `${refusals.length} lines`, detail: refusals.slice(0, 3).join(' | ') });

    // Nothing is logged for a command that is allowed through.
    const before = refusals.length;
    burst({ name: 'pwsh', arguments: { command: 'git status' } });
    const quietOk = refusals.length === before;
    bump('logging', quietOk);
    if (!quietOk) failures.push({ category: 'logging', command: 'allowed command stays quiet', expected: 'no line', actual: `${refusals.length - before} line(s)`, detail: '' });

    // A logger that throws must not break the guard: checkGuards() has no
    // try/catch of its own, so an exception here would escape into the pipeline.
    let fragile = null;
    apply({
        tools: { guard: (fn) => { fragile = fn; return () => {}; } },
        logger: { warn: () => { throw new Error('logger exploded'); } },
    });
    let survived;
    try {
        survived = typeof fragile({ name: 'pwsh', arguments: { command: 'sleep 300' } }) === 'string';
    } catch {
        survived = false;
    }
    bump('logging', survived);
    if (!survived) failures.push({ category: 'logging', command: 'throwing logger still yields a denial', expected: 'denial string', actual: 'threw or allowed', detail: '' });
}

// A summary of suppressed lines is a log line like any other: it shares the
// total cap and the gap, so a long run of refusals cannot write past LOG_LIMIT
// or wake the logger inside the gap it is meant to respect.
{
    const lines = [];
    let counted = null;
    apply({
        tools: { guard: (fn) => { counted = fn; return () => {}; } },
        logger: { warn: (...args) => { lines.push(args.join(' ')); } },
    });
    const clock = { now: 0 };
    const realNow = performance.now;
    performance.now = () => clock.now;
    try {
        // Each refusal is one second apart, so the gap never suppresses a line;
        // the run is long enough to reach the cap and then some.
        for (let i = 0; i < 400; i += 1) {
            clock.now += 1000;
            counted({ name: 'pwsh', arguments: { command: 'sleep 300' } });
        }
        // Now a burst inside one gap: these are suppressed, and every eighth
        // refusal, five seconds later, may emit a summary — until the cap.
        for (let i = 0; i < 400; i += 1) {
            clock.now += 50;
            counted({ name: 'pwsh', arguments: { command: 'sleep 300' } });
        }
    } finally {
        performance.now = realNow;
    }
    const capped = lines.length <= 100;
    bump('logging', capped);
    if (!capped) failures.push({ category: 'logging', command: 'summaries do not write past the total cap', expected: '<= 100 lines', actual: `${lines.length} lines`, detail: lines.slice(-2).join(' | ') });

    const summaries = lines.filter(line => /not logged; last:/.test(line)).length;
    const summaryHonoursCap = lines.length === 100 || summaries === 0;
    bump('logging', summaryHonoursCap);
    if (!summaryHonoursCap) failures.push({ category: 'logging', command: 'a summary only appears while lines remain', expected: 'no summary at the cap', actual: `${summaries} summaries in ${lines.length} lines`, detail: '' });
}



// A background flag is believed only when the resolved definition declares it.
// The host's parameter object is open, so a persistent shell — same tool name,
// only `command` — would otherwise be excused from every delay rule by a flag
// it never reads. A call with no visible definition is judged as foreground.
{
    const mounted = mountGuard();
    const sleep = { name: 'pwsh', arguments: { command: 'sleep 240', run_in_background: true } };
    const CASES = [
        ['regular shell declaring the flag', { ...sleep, definition: SHELL_DEFINITION }, false],
        ['persistent shell without the flag', { ...sleep, definition: FOREGROUND_ONLY_DEFINITION }, true],
        ['definition without parameters', { ...sleep, definition: { name: 'pwsh' } }, true],
        ['no visible definition', { ...sleep, definition: undefined }, true],
        ['null definition', { ...sleep, definition: null }, true],
        ['flag false on a declaring tool', { name: 'pwsh', arguments: { command: 'sleep 240', run_in_background: false }, definition: SHELL_DEFINITION }, true],
    ];
    for (const [label, exec, expectDeny] of CASES) {
        const denial = mounted(exec);
        const passed = (typeof denial === 'string') === expectDeny;
        bump('background', passed);
        if (!passed) {
            failures.push({ category: 'background', command: label, expected: expectDeny ? 'DENY' : 'ALLOW', actual: typeof denial === 'string' ? 'DENY' : 'ALLOW', detail: String(denial ?? '') });
        }
    }

    // A tool that does not declare the flag is not counted as a poll either,
    // since its calls are foreground calls that really ran.
    const poller = mountGuard({ pollRepeat: 2, pollWindowMs: 60000 });
    const persistent = { name: 'pwsh', arguments: { command: 'docker ps', run_in_background: true }, definition: FOREGROUND_ONLY_DEFINITION };
    const refusals = [];
    for (let i = 0; i < 3; i += 1) refusals.push(typeof poller(persistent) === 'string');
    const counted = refusals.join(',') === 'false,false,true';
    bump('background', counted);
    if (!counted) failures.push({ category: 'background', command: 'a persistent shell call is counted as a poll', expected: 'F,F,T', actual: refusals.map(r => (r ? 'T' : 'F')).join(','), detail: '' });
}

// The refusal count and the repeat table are per agent: one mounted row serves
// every agent in the process, and a shared counter charged one agent's refusals
// to another.
{
    const mounted = mountGuard();
    const agentA = { id: 'a' };
    const agentB = { id: 'b' };
    const refusalFor = (agent, command) => mounted({ name: 'pwsh', agent, arguments: { command } });
    refusalFor(agentA, 'sleep 300');
    refusalFor(agentA, 'sleep 301');
    refusalFor(agentB, 'sleep 300');
    const notEscalated = !/refusal #/.test(String(refusalFor(agentB, 'sleep 301')));
    bump('guidance', notEscalated);
    if (!notEscalated) failures.push({ category: 'guidance', command: 'a refusal count is per agent', expected: 'no escalation for B', actual: 'escalated', detail: '' });

    const escalated = /refusal #3/.test(String(refusalFor(agentA, 'sleep 302')));
    bump('guidance', escalated);
    if (!escalated) failures.push({ category: 'guidance', command: "A's own third refusal does escalate", expected: 'escalated', actual: 'not escalated', detail: '' });

    const poller = mountGuard({ pollRepeat: 3, pollWindowMs: 60000 });
    const run = (agent) => poller({ name: 'pwsh', agent, arguments: { command: 'npm run build' } });
    run(agentA); run(agentA); run(agentA);
    const bClear = run(agentB) === undefined && run(agentB) === undefined && run(agentB) === undefined;
    bump('polling', bClear);
    if (!bClear) failures.push({ category: 'polling', command: 'B is not charged A\'s repeats', expected: 'allowed at 3', actual: 'refused', detail: '' });

    const aRefused = run(agentA) !== undefined;
    bump('polling', aRefused);
    if (!aRefused) failures.push({ category: 'polling', command: 'A is refused on its own fifth run', expected: 'refused', actual: 'allowed', detail: '' });
}

// The key carries the tool and the working directory, and only allowed runs are
// recorded. Two directories and two tools are four commands, not one that trips
// the limit early; a refused repeat does not extend the lockout.
{
    const poller = mountGuard({ pollRepeat: 2, pollWindowMs: 60000 });
    const agent = { id: 'scoped' };
    const call = (extra = {}) => poller({ name: 'pwsh', agent, arguments: { command: 'dotnet build', ...extra } });

    const byDirectory = [
        call({ workdir: 'A' }), call({ workdir: 'B' }),
        call({ workdir: 'A' }), call({ workdir: 'B' }),
    ].map(verdict => verdict !== undefined);
    const directoriesOk = byDirectory.join(',') === 'false,false,false,false'
        && call({ workdir: 'A' }) !== undefined
        && call({ workdir: 'B' }) !== undefined;
    bump('polling', directoriesOk);
    if (!directoriesOk) failures.push({ category: 'polling', command: 'the same command in two directories is two commands', expected: 'F,F,F,F then T,T', actual: byDirectory.map(v => (v ? 'T' : 'F')).join(','), detail: '' });

    const tools = mountGuard({ pollRepeat: 2, pollWindowMs: 60000 });
    const viaTool = name => tools({ name, agent, arguments: { command: 'dotnet build' } }) !== undefined;
    const toolsOk = [viaTool('pwsh'), viaTool('bash'), viaTool('pwsh'), viaTool('bash')].every(v => v === false)
        && viaTool('pwsh') && viaTool('bash');
    bump('polling', toolsOk);
    if (!toolsOk) failures.push({ category: 'polling', command: 'the same text through two tools is two commands', expected: 'F,F,F,F then T,T', actual: 'mismatch', detail: '' });

    const retrier = mountGuard({ pollRepeat: 2, pollWindowMs: 60000 });
    const retryAgent = { id: 'retry' };
    const realNow = performance.now;
    const clock = { now: 1000 };
    performance.now = () => clock.now;
    let duringLockout;
    let afterWindow;
    try {
        for (let i = 0; i < 3; i += 1) retrier({ name: 'pwsh', agent: retryAgent, arguments: { command: 'docker ps' } });
        duringLockout = [4, 5, 6, 7].map(i => retrier({ name: 'pwsh', agent: retryAgent, arguments: { command: 'docker ps' } }) !== undefined);
        clock.now += 60001;
        afterWindow = retrier({ name: 'pwsh', agent: retryAgent, arguments: { command: 'docker ps' } });
    } finally {
        performance.now = realNow;
    }
    const retryOk = duringLockout.every(v => v === true) && afterWindow === undefined;
    bump('polling', retryOk);
    if (!retryOk) failures.push({ category: 'polling', command: 'a refused repeat does not extend the lockout', expected: 'T,T,T,T then allowed', actual: `${duringLockout.map(v => (v ? 'T' : 'F')).join(',')} then ${afterWindow === undefined ? 'allowed' : 'refused'}`, detail: '' });

    const unbounded = mountGuard({ pollRepeat: 2, pollWindowMs: 600000 });
    const growAgent = { id: 'grow' };
    for (let i = 0; i < 50; i += 1) {
        unbounded({ name: 'pwsh', agent: growAgent, arguments: { command: 'docker ps' } });
    }
    const capped = unbounded({ name: 'pwsh', agent: growAgent, arguments: { command: 'docker ps' } });
    const lastLength = typeof capped === 'string' ? Number(/run the same command (\d+) times/.exec(capped)?.[1] ?? 0) : 0;
    const cappedOk = lastLength === 3;
    bump('polling', cappedOk);
    if (!cappedOk) failures.push({ category: 'polling', command: 'a key stops growing at limit + 1', expected: '3', actual: String(lastLength), detail: String(capped ?? '') });
}

// An oversized command is analyzed only up to the scan bound; past it the guard
// fails open rather than guessing.
{
    const filler = 'git status\n'.repeat(7000);
    const headOk = findBlocking('sleep 300\n' + filler) !== null;
    bump('logging', headOk);
    if (!headOk) failures.push({ category: 'logging', command: 'blocking command at the head of an oversized line', expected: 'BLOCK', actual: 'ALLOW', detail: '' });

    const tailOk = findBlocking(filler + 'sleep 300') === null;
    bump('logging', tailOk);
    if (!tailOk) failures.push({ category: 'logging', command: 'blocking command past the scan bound', expected: 'ALLOW (fails open)', actual: 'BLOCK', detail: '' });
}


// A delay is written in whole units when it is one, so `sleep 3600` reads as `1h`
// rather than `3600s`, and a millisecond-derived figure is not printed to three
// decimals.
{
    const CASES = [
        ['sleep 3600', '1h'],
        ['sleep 60', '1m'],
        ['sleep 90', '90s'],
        ['sleep 86400', '1d'],
        ['sleep 20', '20s'],
        ['Start-Sleep -Milliseconds 20001', '20s'],
        ['Start-Sleep -Milliseconds 30500', '30.5s'],
    ];
    for (const [command, expected] of CASES) {
        const reason = findBlocking(command);
        const passed = typeof reason === 'string' && reason.includes(expected);
        bump('sleep', passed);
        if (!passed) failures.push({ category: 'sleep', command: `${command} reads as ${expected}`, expected, actual: String(reason ?? 'ALLOW'), detail: '' });
    }
}

// The refusal count and the repeat table are per agent: one mounted row serves
// every agent in the process, and a shared counter charged one agent's refusals
// to another.
{
    const mounted = mountGuard();
    const agentA = { id: 'a' };
    const agentB = { id: 'b' };
    const refusalFor = (agent, command) => mounted({ name: 'pwsh', agent, arguments: { command } });
    // Two refusals for A and two for B: neither has reached the third yet.
    refusalFor(agentA, 'sleep 300');
    refusalFor(agentA, 'sleep 301');
    refusalFor(agentB, 'sleep 300');
    const notEscalated = !/refusal #/.test(String(refusalFor(agentB, 'sleep 301')));
    bump('guidance', notEscalated);
    if (!notEscalated) failures.push({ category: 'guidance', command: 'a refusal count is per agent', expected: 'no escalation for B', actual: 'escalated', detail: '' });

    // A's third refusal does escalate, so the counter is not simply dead.
    const escalated = /refusal #3/.test(String(refusalFor(agentA, 'sleep 302')));
    bump('guidance', escalated);
    if (!escalated) failures.push({ category: 'guidance', command: "A's own third refusal escalates", expected: 'refusal #3', actual: 'no escalation', detail: '' });

    // Repeats are per agent too: A may exceed the limit while B, which has only
    // run the same command as often as the limit allows, stays clear.
    const poller = mountGuard({ pollRepeat: 3, pollWindowMs: 60000 });
    const run = (agent) => poller({ name: 'pwsh', agent, arguments: { command: 'npm run build' } });
    run(agentA); run(agentA); run(agentA);
    const bClear = run(agentB) === undefined && run(agentB) === undefined && run(agentB) === undefined;
    bump('polling', bClear);
    if (!bClear) failures.push({ category: 'polling', command: 'B is not charged A\'s repeats', expected: 'allowed at 3', actual: 'refused', detail: '' });

    const aRefused = run(agentA) !== undefined;
    bump('polling', aRefused);
    if (!aRefused) failures.push({ category: 'polling', command: 'A is refused on its own fifth run', expected: 'refused', actual: 'allowed', detail: '' });
}

// A command too long to be a check is not counted as a repeat at all, so the
// repeat table stays bounded by bytes as well as by entries.
{
    const poller = mountGuard({ pollRepeat: 1, pollWindowMs: 60000 });
    const huge = 'echo ' + 'x'.repeat(5000);
    let allowed = true;
    for (let i = 0; i < 5; i += 1) {
        if (poller({ name: 'pwsh', arguments: { command: huge } }) !== undefined) allowed = false;
    }
    bump('polling', allowed);
    if (!allowed) failures.push({ category: 'polling', command: 'an over-long command is not a poll', expected: 'all allowed', actual: 'refused', detail: '' });
}

// `-Wait:$false` does not wait, and `-Wait:$true` does.
{
    const notWaiting = findBlocking('Start-Process -Wait:$false x') === null;
    bump('procwait', notWaiting);
    if (!notWaiting) failures.push({ category: 'procwait', command: 'Start-Process -Wait:$false x', expected: 'ALLOW', actual: 'BLOCK', detail: '' });

    const waiting = findBlocking('Start-Process -Wait:$true x') !== null;
    bump('procwait', waiting);
    if (!waiting) failures.push({ category: 'procwait', command: 'Start-Process -Wait:$true x', expected: 'BLOCK', actual: 'ALLOW', detail: '' });

    // `Start-Process` has no `-Timeout` parameter, so one is a typo PowerShell
    // rejects rather than a bound — the command is still refused.
    const bounded = findBlocking('Start-Process -Wait -Timeout 5 x') !== null;
    bump('procwait', bounded);
    if (!bounded) failures.push({ category: 'procwait', command: 'Start-Process -Wait -Timeout 5 x', expected: 'BLOCK', actual: 'ALLOW', detail: '' });
}


// Polling: the same command repeated instead of waiting properly. The counter is
// per mount, which is why each case mounts its own guard.
{
    const poll = (config, command, times, extra = {}) => {
        const mounted = mountGuard(config);
        const verdicts = [];
        for (let i = 0; i < times; i += 1) {
            const d = mounted({ name: 'pwsh', arguments: { command, ...extra } });
            verdicts.push(typeof d === 'string');
        }
        return verdicts;
    };

    // Default limit is 8: eight allowed, the ninth refused.
    const first = poll(undefined, 'docker ps', 9);
    const defaultOk = first.slice(0, 8).every((d) => d === false) && first[8] === true;
    bump('polling', defaultOk);
    if (!defaultOk) failures.push({ category: 'polling', command: 'default allows 8 then refuses', expected: 'F,F,F,F,F,F,F,F,T', actual: first.map((d) => (d ? 'T' : 'F')).join(','), detail: '' });

    // Each distinct command has its own count.
    const mounted = mountGuard();
    for (let i = 0; i < 8; i += 1) mounted({ name: 'pwsh', arguments: { command: 'docker ps' } });
    const otherAllowed = mounted({ name: 'pwsh', arguments: { command: 'docker images' } }) === undefined;
    const firstRefused = typeof mounted({ name: 'pwsh', arguments: { command: 'docker ps' } }) === 'string';
    const separateOk = otherAllowed && firstRefused;
    bump('polling', separateOk);
    if (!separateOk) failures.push({ category: 'polling', command: 'counts are per command', expected: 'other allowed, original refused', actual: `${otherAllowed},${firstRefused}`, detail: '' });

    // Spacing does not evade it: the key is normalised.
    const spaced = poll(undefined, 'docker   ps', 9);
    const spacingOk = spaced[8] === true;
    bump('polling', spacingOk);
    if (!spacingOk) failures.push({ category: 'polling', command: 'normalised key counts spacing variants', expected: 'refused at 9', actual: spaced.map((d) => (d ? 'T' : 'F')).join(','), detail: '' });

    // A backgrounded call is not the shape this rule targets.
    const bgRuns = poll(undefined, 'docker ps', 12, { run_in_background: true });
    const bgOk = bgRuns.every((d) => d === false);
    bump('polling', bgOk);
    if (!bgOk) failures.push({ category: 'polling', command: 'backgrounded calls are not counted', expected: 'all allowed', actual: bgRuns.map((d) => (d ? 'T' : 'F')).join(','), detail: '' });

    // A refused delay never ran, so it must not advance a poll count.
    const mixed = mountGuard();
    for (let i = 0; i < 12; i += 1) mixed({ name: 'pwsh', arguments: { command: 'sleep 300' } });
    const afterDelays = [];
    for (let i = 0; i < 9; i += 1) {
        afterDelays.push(typeof mixed({ name: 'pwsh', arguments: { command: 'docker ps' } }) === 'string');
    }
    const notPolluted = afterDelays.slice(0, 8).every((d) => d === false) && afterDelays[8] === true;
    bump('polling', notPolluted);
    if (!notPolluted) failures.push({ category: 'polling', command: 'refused delays do not count as repeats', expected: 'F..F,T', actual: afterDelays.map((d) => (d ? 'T' : 'F')).join(','), detail: '' });

    // Configuration: 0 disables, other numbers move the boundary, malformed falls back.
    const disabled = poll({ pollRepeat: 0 }, 'docker ps', 15);
    const disabledOk = disabled.every((d) => d === false);
    bump('polling', disabledOk);
    if (!disabledOk) failures.push({ category: 'polling', command: 'pollRepeat: 0 disables', expected: 'all allowed', actual: 'refused', detail: '' });

    const tight = poll({ pollRepeat: 2 }, 'docker ps', 4);
    const tightOk = tight[1] === false && tight[2] === true;
    bump('polling', tightOk);
    if (!tightOk) failures.push({ category: 'polling', command: 'pollRepeat: 2 allows two', expected: 'F,F,T,T', actual: tight.map((d) => (d ? 'T' : 'F')).join(','), detail: '' });

    const fallback = poll({ pollRepeat: 'abc' }, 'docker ps', 9);
    const fallbackOk = fallback[8] === true;
    bump('polling', fallbackOk);
    if (!fallbackOk) failures.push({ category: 'polling', command: 'malformed pollRepeat falls back to 8', expected: 'refused at 9', actual: fallback.map((d) => (d ? 'T' : 'F')).join(','), detail: '' });

    // The refusal says what it is and names the alternative.
    const explaining = mountGuard();
    for (let i = 0; i < 8; i += 1) explaining({ name: 'pwsh', arguments: { command: 'docker ps' } });
    const denial = explaining({ name: 'pwsh', arguments: { command: 'docker ps' } });
    const explainsOk = typeof denial === 'string' && /polling/.test(denial) && /run_in_background/.test(denial);
    bump('polling', explainsOk);
    if (!explainsOk) failures.push({ category: 'polling', command: 'refusal names polling and the alternative', expected: 'both words', actual: String(denial ?? ''), detail: '' });

    // The table is bounded: many distinct commands clear it rather than grow forever.
    const bounded = mountGuard();
    for (let i = 0; i < 400; i += 1) bounded({ name: 'pwsh', arguments: { command: `echo ${i}` } });
    const stillWorks = (() => {
        for (let i = 0; i < 8; i += 1) bounded({ name: 'pwsh', arguments: { command: 'docker ps' } });
        return typeof bounded({ name: 'pwsh', arguments: { command: 'docker ps' } }) === 'string';
    })();
    bump('polling', stillWorks);
    if (!stillWorks) failures.push({ category: 'polling', command: 'still refuses after the table was cleared', expected: 'refused', actual: 'allowed', detail: '' });
}





// A command that waits for a person is refused in the background too: a background
// job has no stdin, so the prompt hangs and the completion notice never arrives.
{
    const mounted = mountGuard();
    const CASES = [
        ['foreground vim', { name: 'pwsh', arguments: { command: 'vim x.txt' } }, true],
        ['background vim', { name: 'pwsh', arguments: { command: 'vim x.txt', run_in_background: true } }, true],
        ['foreground sudo', { name: 'pwsh', arguments: { command: 'sudo apt install x' } }, true],
        ['background sudo', { name: 'pwsh', arguments: { command: 'sudo apt install x', run_in_background: true } }, true],
        ['background sleep', { name: 'pwsh', arguments: { command: 'sleep 300', run_in_background: true } }, false],
        ['foreground sleep', { name: 'pwsh', arguments: { command: 'sleep 300' } }, true],
    ];
    for (const [label, exec, expectDeny] of CASES) {
        const denial = mounted(exec);
        const passed = (typeof denial === 'string') === expectDeny;
        bump('interactive-exempt', passed);
        if (!passed) {
            failures.push({ category: 'interactive-exempt', command: label, expected: expectDeny ? 'DENY' : 'ALLOW', actual: typeof denial === 'string' ? 'DENY' : 'ALLOW', detail: String(denial ?? '') });
        }
    }

    // The denial explains why backgrounding does not help here: a background job
    // has no stdin, so the prompt is never answered and the job never settles.
    const blocked = mounted({ name: 'pwsh', arguments: { command: 'sudo apt install x', run_in_background: true } });
    const explains = typeof blocked === 'string' && /no stdin/.test(blocked);
    bump('interactive-exempt', explains);
    if (!explains) failures.push({ category: 'interactive-exempt', command: 'background denial names the stdin reason', expected: 'mentions no stdin', actual: String(blocked ?? ''), detail: '' });

    // The consequence depends on where the call would run. A foreground call has
    // a terminal nobody is reading, which is a different reason from a background
    // job having no stdin at all; saying "a background job has no stdin" about a
    // foreground call named a run mode the call did not use.
    const foreground = mounted({ name: 'pwsh', arguments: { command: 'sudo apt install x' } });
    const foregroundOk = typeof foreground === 'string'
        && /terminal nobody is reading/.test(foreground)
        && !/no stdin/.test(foreground);
    bump('interactive-exempt', foregroundOk);
    if (!foregroundOk) failures.push({ category: 'interactive-exempt', command: 'a foreground denial names the terminal, not stdin', expected: 'terminal reason and no stdin claim', actual: String(foreground ?? ''), detail: '' });

    // A tool that does not declare the flag cannot be backgrounded, so an
    // interactive call to one is a foreground call and says so.
    const persistent = mounted({ name: 'pwsh', arguments: { command: 'sudo apt install x', run_in_background: true }, definition: FOREGROUND_ONLY_DEFINITION });
    const persistentOk = typeof persistent === 'string' && /terminal nobody is reading/.test(persistent);
    bump('interactive-exempt', persistentOk);
    if (!persistentOk) failures.push({ category: 'interactive-exempt', command: 'a persistent shell denial names the terminal', expected: 'terminal reason', actual: String(persistent ?? ''), detail: '' });
}


report({ pluginName: name, falsePositives, legalCommands: FALSE_POSITIVE.length });

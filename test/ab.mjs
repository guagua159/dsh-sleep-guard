/**
 * Real A/B measurement: serial foreground wait vs. concurrent background jobs.
 *
 * The guard refuses foreground sleeps >=20s, so every delay here is 2s. That
 * keeps the measurement runnable and does not change the ratio being measured:
 * the question is whether N waits overlap or queue up.
 *
 * Also measures the detector's own per-call cost, and its worst case.
 */

import { spawn } from 'node:child_process';
import { existsSync } from 'node:fs';
import { performance } from 'node:perf_hooks';
import { apply, findBlocking } from '../index.js';

const SLEEP_MS = 2000;
const PARALLEL = 3;
const ROUNDS = 3;

/**
 * A shell that can run `sleep`. Windows has no `sleep` in cmd.exe, so prefer the
 * Git Bash that ships with Git for Windows; POSIX just uses /bin/sh.
 * DSH_SLEEP_GUARD_SHELL overrides the probe when neither is right.
 */
function findShell() {
    const override = process.env.DSH_SLEEP_GUARD_SHELL;
    if (override) return override;
    if (process.platform !== 'win32') return '/bin/sh';
    const candidates = [
        'C:/Program Files/Git/bin/bash.exe',
        'C:/Program Files (x86)/Git/bin/bash.exe',
        process.env.LOCALAPPDATA && `${process.env.LOCALAPPDATA}/Programs/Git/bin/bash.exe`,
    ].filter(Boolean);
    return candidates.find(path => existsSync(path)) ?? 'bash';
}

const bash = findShell();

// --- the registered guard, which is what the host actually calls ---
const guards = [];
apply({ tools: { guard: (fn) => { guards.push(fn); return () => {}; } } }, { pollRepeat: 0 });
const guard = guards[0];
const agent = { id: 'ab' };

/** Run one `sleep 2` and resolve when it exits with status 0. */
function sleepOnce() {
    return new Promise((resolve, reject) => {
        const child = spawn(bash, ['-c', `sleep ${SLEEP_MS / 1000}`], { stdio: 'ignore' });
        child.on('error', reject);
        // Any exit status but 0 means the shell never ran the sleep, so the
        // wall-clock figure would measure a failure rather than a wait.
        child.on('exit', (code, signal) => {
            if (code === 0) resolve();
            else reject(new Error(`${bash} -c sleep exited with ${signal === null ? `code ${code}` : `signal ${signal}`}`));
        });
    });
}

/** A: three waits, one after another. */
async function runSerial() {
    const start = performance.now();
    for (let i = 0; i < PARALLEL; i += 1) await sleepOnce();
    return performance.now() - start;
}

/** B: three waits, started together. */
async function runParallel() {
    const start = performance.now();
    await Promise.all(Array.from({ length: PARALLEL }, () => sleepOnce()));
    return performance.now() - start;
}

const median = values => {
    const sorted = [...values].sort((a, b) => a - b);
    const mid = Math.floor(sorted.length / 2);
    return sorted.length % 2 === 0 ? (sorted[mid - 1] + sorted[mid]) / 2 : sorted[mid];
};

const serial = [];
const parallel = [];
for (let round = 1; round <= ROUNDS; round += 1) {
    const a = await runSerial();
    const b = await runParallel();
    serial.push(a);
    parallel.push(b);
    console.log(`round ${round}: serial ${a.toFixed(0)}ms  parallel ${b.toFixed(0)}ms  ratio ${(a / b).toFixed(2)}x`);
}

const serialMedian = median(serial);
const parallelMedian = median(parallel);
const ratio = serialMedian / parallelMedian;

console.log('');
console.log(`serial   median ${serialMedian.toFixed(0)}ms`);
console.log(`parallel median ${parallelMedian.toFixed(0)}ms`);
console.log(`speedup  ${ratio.toFixed(2)}x  (${PARALLEL} waits of ${SLEEP_MS}ms)`);
console.log('');
console.log('This ratio is a demonstration of process overlap, not a property of the');
console.log('plugin: it compares N waits started one after another with the same N');
console.log('started together. The guard does not make any of it faster — it only');
console.log('refuses the foreground form. Nothing below uses these numbers.');

// --- detector's own cost ---
const SAMPLE = 20000;
const commands = [
    'ls -la',
    'git status',
    'sleep 5',
    'npm run build',
    'tail -n 20 app.log',
    'docker ps',
    'echo hi',
    'curl -s https://example.com',
];
const started = performance.now();
let hits = 0;
for (let i = 0; i < SAMPLE; i += 1) {
    if (findBlocking(commands[i % commands.length]) !== null) hits += 1;
}
const elapsed = performance.now() - started;
console.log('');
console.log(`detector cost: ${SAMPLE} calls in ${elapsed.toFixed(1)}ms = ${((elapsed / SAMPLE) * 1000).toFixed(2)}us per call (${hits} blocked)`);

// --- the guard's own cost, by input shape ---
//
// Measured through the callback the host calls, not through findBlocking(): the
// callback adds the interactive pass, the wait rule and the poll counter on top
// of the detector, so the detector alone understated the cost. Polling is off,
// so what is measured is detection and nothing else.
//
// A blob with no `done` is not the worst shape — the loop pass returns before it
// looks at anything. The stall the guard used to have needed many loop heads,
// many `do` candidates whose body windows held no `done`, and one far `done`.
const SHAPES = [
    ['normal', 10000, () => 'Write-Output alpha; Get-Date'],
    ['complex', 500, () => ('Get-ChildItem; Write-Output "alpha beta"; ').repeat(60) + 'Get-Date'],
    ['extreme', 20, () => ('Write-Output alpha; ').repeat(3276)],
    ['extreme quoted', 5, () => ' "ok"'.repeat(13107)],
    ['loop heads, far done', 5, () => 'for '.repeat(64) + 'do '.repeat(1100) + ' '.repeat(18000) + 'done'],
];

console.log('');
console.log('guard cost by input shape (one call, warm):');
for (const [label, iterations, make] of SHAPES) {
    const command = make();
    // One cold run pays for the JIT, as the first real call would.
    guard({ name: 'pwsh', agent, arguments: { command } });
    const samples = [];
    let verdict;
    for (let i = 0; i < iterations; i += 1) {
        const start = performance.now();
        verdict = guard({ name: 'pwsh', agent, arguments: { command } });
        samples.push(performance.now() - start);
    }
    samples.sort((a, b) => a - b);
    const p50 = samples[Math.floor(iterations * 0.5)];
    const p95 = samples[Math.floor(iterations * 0.95)];
    console.log(`  ${label.padEnd(22)} ${String(command.length).padStart(6)} chars  p50 ${p50.toFixed(3)}ms  p95 ${p95.toFixed(3)}ms  ${verdict === undefined ? 'allowed' : 'refused'}`);
}
console.log('');
console.log('These are per-call costs of one synchronous guard, on one thread.');

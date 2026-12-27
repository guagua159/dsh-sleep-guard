/**
 * Cost bounds: the detector and the guard must not turn a pathological input
 * into a synchronous stall, and the preprocessing passes must not rescan the
 * text once per occurrence.
 *
 * Every bound here is a ceiling on one call. They are deliberately loose: the
 * point is to catch a return to quadratic behaviour, not to measure speed.
 */

import { performance } from 'node:perf_hooks';
import { findBlocking } from '../index.js';
import { mountGuard, bump, failures } from './harness.mjs';
/** Run every cost bound. */
export function runBenchLayer() {
    // The loop match used to stall the guard: many heads, each followed by more `do`
    // candidates than its body window can hold a `done` for, and one trailing `done`
    // far past them. A lazy body match rescanned the window once per candidate.
    {
        const stall = 'for '.repeat(64) + 'do '.repeat(1100) + ' '.repeat(18000) + 'done';
        const stallGuard = mountGuard();
        // One cold run pays for the JIT, as the first real call would.
        stallGuard({ name: 'pwsh', arguments: { command: stall } });
        const stallStarted = performance.now();
        const stallVerdict = stallGuard({ name: 'pwsh', arguments: { command: stall } });
        const stallElapsed = performance.now() - stallStarted;
        const stallBounded = stallElapsed < 50 && stallVerdict === undefined;
        bump('performance', stallBounded);
        if (!stallBounded) {
            failures.push({
                category: 'performance',
                command: 'many loop heads with far `done` candidates',
                expected: '< 50ms and allowed',
                actual: `${stallElapsed.toFixed(0)}ms, ${typeof stallVerdict === 'string' ? 'DENY' : 'ALLOW'}`,
                detail: '',
            });
        }

        // The preprocessing passes must not cost a scan of the text per occurrence.
        const SHAPES = [
            // Each ceiling separates this pass's linear cost from the quadratic
            // cost it had before the tail reads were bounded, and leaves room
            // for a runner several times slower than the machine it was tuned
            // on. A single shared ceiling cannot do both: dense quotes cost
            // about 20 ms here against 104 ms before the fix, so 25 ms failed
            // on every CI runner slower than this one while a quadratic
            // regression would still have passed at 60 ms.
            ['unterminated block comments', 'literal text <# '.repeat(4096), 25],
            ['dense quotes', ' "ok"'.repeat(13107), 100],
            ['many Start-Sleep mentions', 'echo Start-Sleep 30; '.repeat(3121), 50],
            // Command-position Start-Sleep matches: the whole-text pass must
            // not rescan every segment for every match (measured ~62 ms at 60 KB).
            ['many Start-Sleep commands', 'Start-Sleep 1; '.repeat(4000), 15],
            ['many unmatched wait %N', 'a & wait %999999; '.repeat(2500), 50],
        ];
        for (const [label, command, ceiling] of SHAPES) {
            findBlocking(command);
            const startedShape = performance.now();
            findBlocking(command);
            const shapeElapsed = performance.now() - startedShape;
            const linear = shapeElapsed < ceiling;
            bump('performance', linear);
            if (!linear) failures.push({ category: 'performance', command: `64 KiB of ${label}`, expected: `< ${ceiling}ms`, actual: `${shapeElapsed.toFixed(0)}ms`, detail: '' });
        }

        // The tail reads must still see what a whole-prefix read saw.
        const tailCases = [
            ['$out = Start-Sleep 20', true],
            ['$script:result = Start-Sleep 20', true],
            ['$env:PATH = Start-Sleep 20', true],
            ['echo Start-Sleep 30', false],
            ['grep Start-Sleep src/', false],
        ];
        for (const [command, expectBlock] of tailCases) {
            const blocked = findBlocking(command) !== null;
            const passed = blocked === expectBlock;
            bump('performance', passed);
            if (!passed) failures.push({ category: 'performance', command: `command position after a tail read: ${command}`, expected: expectBlock ? 'BLOCK' : 'ALLOW', actual: blocked ? 'BLOCK' : 'ALLOW', detail: '' });
        }
    }

    // The loop match rescans a body per loop head, so a text full of heads and one
    // trailing `done` used to take about 870 ms at 64 KiB — a synchronous stall in
    // `checkGuards()`. The pass is gated and bounded now; this pins the bound.
    {
        const blob = 'for do '.repeat(9400).slice(0, 65536);
        const started = performance.now();
        findBlocking(blob);
        const elapsed = performance.now() - started;
        const bounded = elapsed < 200;
        bump('performance', bounded);
        if (!bounded) failures.push({ category: 'performance', command: "64 KiB of 'for do ' heads", expected: '< 200ms', actual: `${elapsed.toFixed(0)}ms`, detail: '' });

        const realistic = 'for f in *.txt; do wc -l "$f"; done; '.repeat(50);
        const startedReal = performance.now();
        findBlocking(realistic);
        const realElapsed = performance.now() - startedReal;
        const cheap = realElapsed < 50;
        bump('performance', cheap);
        if (!cheap) failures.push({ category: 'performance', command: 'a realistic 2 KB loop script', expected: '< 50ms', actual: `${realElapsed.toFixed(0)}ms`, detail: '' });
    }
}

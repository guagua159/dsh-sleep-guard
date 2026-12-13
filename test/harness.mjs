/**
 * Shared support for the test layers: mounting the guard the host calls,
 * collecting results, and printing the summary.
 *
 * This file holds no test cases. `test/test.mjs` is the single entry point and
 * holds every case; the layers it imports read their shared state from here, so
 * there is exactly one `failures` list, one `stats` map and one `warnings` list
 * no matter how many files the cases are split across.
 */

import { apply } from '../index.js';

export {
    SHELL_DEFINITION,
    FOREGROUND_ONLY_DEFINITION,
    DEFAULT_DEFINITION,
    mountGuard,
    bump,
    failures,
    stats,
};

/** Warnings the mounted guard wrote since the last mount. */
export let warnings = [];

/**
 * A tool definition shaped like the one the host resolves for a regular shell
 * tool: the compiled parameter object, with `run_in_background` declared.
 */
const SHELL_DEFINITION = {
    name: 'pwsh',
    parameters: {
        type: 'object',
        properties: {
            command: { type: 'string' },
            description: { type: 'string' },
            run_in_background: { type: 'boolean' },
        },
    },
};

/** A definition for a tool that takes only `command`, like a persistent shell. */
const FOREGROUND_ONLY_DEFINITION = {
    name: 'pwsh',
    parameters: {
        type: 'object',
        properties: { command: { type: 'string' } },
    },
};

/** The definition every case runs under unless it states its own. */
const DEFAULT_DEFINITION = SHELL_DEFINITION;

function mountGuard(config) {
    const guards = [];
    // Cleared in place, never reassigned: an importing module holds the array
    // itself, and replacing it here would leave that module reading the old one.
    warnings.length = 0;
    apply({
        tools: { guard: (fn) => { guards.push(fn); return () => {}; } },
        logger: { warn: (...args) => { warnings.push(args); } },
    }, config);
    if (guards.length !== 1) throw new Error(`expected 1 guard, got ${guards.length}`);
    // The host hands the guard the definition it resolved, so a mounted guard
    // called without one is treated the way a call with no visible definition
    // is: judged as foreground.
    // A case that states its own `definition` — including `null` — keeps it;
    // every other case runs under the default declaring definition.
    return exec => {
        const own = exec === null || typeof exec !== 'object' || Object.hasOwn(exec, 'definition');
        return own ? guards[0](exec) : guards[0]({ definition: DEFAULT_DEFINITION, ...exec });
    };
}

const failures = [];
const stats = new Map();

function bump(category, passed) {
    const row = stats.get(category) ?? { total: 0, passed: 0 };
    row.total += 1;
    if (passed) row.passed += 1;
    stats.set(category, row);
}

/**
 * Print the summary and exit with the right status.
 *
 * @param {object} options
 * @param {string} options.pluginName - the package name, printed first.
 * @param {{ command: string, reason: string }[]} options.falsePositives - legal
 *   commands the guard refused.
 * @param {number} options.legalCommands - how many legal commands were tried.
 */
export function report({ pluginName, falsePositives, legalCommands }) {
    const rows = [...stats.entries()].sort((a, b) => a[0].localeCompare(b[0]));
    let total = 0;
    let passed = 0;
    for (const [, row] of rows) {
        total += row.total;
        passed += row.passed;
    }

    console.log(`plugin: ${pluginName}`);
    console.log('');
    console.log('category      total  passed  failed');
    for (const [category, row] of rows) {
        console.log(`${category.padEnd(13)} ${String(row.total).padStart(5)}  ${String(row.passed).padStart(6)}  ${String(row.total - row.passed).padStart(6)}`);
    }
    console.log(`${'TOTAL'.padEnd(13)} ${String(total).padStart(5)}  ${String(passed).padStart(6)}  ${String(total - passed).padStart(6)}`);
    console.log('');
    console.log(`false-positive watch list: ${legalCommands} legal commands, ${falsePositives.length} wrongly refused`);

    if (failures.length > 0) {
        console.log('');
        console.log('FAILURES:');
        for (const f of failures) {
            console.log(`  [${f.category}] ${f.command}`);
            console.log(`    expected=${f.expected} actual=${f.actual} ${f.detail}`);
        }
    }
    if (falsePositives.length > 0) {
        console.log('');
        console.log('FALSE POSITIVES:');
        for (const f of falsePositives) console.log(`  ${f.command}  ->  ${f.reason}`);
    }

    const ok = failures.length === 0 && falsePositives.length === 0;
    console.log('');
    console.log(ok ? 'RESULT: PASS' : 'RESULT: FAIL');
    process.exit(ok ? 0 : 1);
}
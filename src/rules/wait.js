/**
 * Blocking waits: `job_output({ wait: true })` and `wait_agent`, judged by
 * the ceiling they request.
 */

import { KINDS, verdict } from './shared.js';

export {
    waitReason,
};

/**
 * Tools that block the turn with a `timeout_ms` wait instead of a command.
 *
 * `wait_agent` always blocks; `job_output` blocks only when `wait: true`. Both
 * return the moment their condition is met, so a large timeout is a ceiling, not
 * a planned delay — which is why the caller passes a generous limit and why the
 * refusal targets the requested ceiling rather than the time actually spent.
 */
const WAIT_TOOLS = new Set(['wait_agent', 'job_output']);

/**
 * The ceiling each tool applies when a blocking wait names none.
 *
 * These are the shipped defaults of the host tools, not a fixed fact:
 * `job_output` reads `waitTimeoutMs` and `maxWaitTimeoutMs` from its own config,
 * so a profile that changes them waits longer or shorter than this judge
 * assumes. The guard sees one call and no host configuration, so it judges the
 * request against these defaults and a call that names no ceiling fails open.
 */
const DEFAULT_WAIT_MS = Object.freeze({ job_output: 30000, wait_agent: 30000 });

/**
 * The ceiling a blocking wait asks for, or the default when it names none.
 *
 * The two tools accept different values, and reading them with one rule was a
 * real miss: `job_output` takes any positive finite number and waits for it,
 * so a fractional ceiling above the limit was read as "no ceiling named" and
 * allowed through to a wait the limit is meant to bound.
 *
 * @param {string} toolName
 * @param {Record<string, unknown>} args
 * @returns {number} the requested ceiling in milliseconds.
 */
function requestedCeiling(toolName, args) {
    const timeout = args.timeout_ms;
    if (typeof timeout !== 'number' || !Number.isFinite(timeout) || timeout <= 0) {
        return DEFAULT_WAIT_MS[toolName] ?? 30000;
    }
    // `wait_agent` rejects anything that is not a safe integer in 10000–3600000,
    // so a call outside that shape never waits and is left to the tool.
    if (toolName === 'wait_agent') {
        if (!Number.isSafeInteger(timeout) || timeout < 10000 || timeout > 3600000) return 0;
        return timeout;
    }
    // `job_output` takes any positive finite number; the host also clamps it to
    // its configured cap, which this judge cannot read.
    return timeout;
}

/**
 * The reason a blocking wait is too long, if any.
 *
 * Both tools accept a `timeout_ms` ceiling and return the moment their condition
 * is met, so the requested ceiling is a budget, not a planned delay. Capping it
 * does not forbid waiting: it forces the wait back into a step boundary, where
 * the agent can look at the job and decide again instead of sitting frozen for
 * the whole ceiling. A malformed or absent `timeout_ms` takes the host default,
 * which fails open.
 *
 * This judge sees only the call, so it cannot know that the waited-on job has
 * already settled and the call would return at once; such a call is refused too.
 * That costs one extra tool call and no lost work, because the retry carries a
 * shorter ceiling and returns the output immediately.
 *
 * @param {string} toolName
 * @param {Record<string, unknown>} args
 * @param {number} maxWaitMs - longest blocking wait worth allowing.
 * @returns {{ kind: string, reason: string } | null} a verdict, or null when the
 *   wait is bounded.
 */
function waitReason(toolName, args, maxWaitMs) {
    if (!WAIT_TOOLS.has(toolName)) return null;
    // `job_output` without `wait: true` reads what is already there and returns.
    if (toolName === 'job_output' && args.wait !== true) return null;
    const requested = requestedCeiling(toolName, args);
    if (requested <= maxWaitMs) return null;
    return verdict(KINDS.WAIT, `a ${Math.round(requested / 1000)}s blocking wait`);
}

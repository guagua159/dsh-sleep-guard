/**
 * Refusal guidance: the direction to try next, keyed by the verdict kind.
 *
 * Split from index.js so wording changes do not touch the guard lifecycle.
 */

import { KINDS } from './rules/shared.js';

/**
 * The direction to try next, keyed by the kind of what was refused.
 *
 * These are directions, not replacement commands. The guard sees one command and
 * no context: a `sleep 300` may be waiting for a process, for a service to come
 * up, or may be padding that does not belong at all, and the three need different
 * fixes. Naming one concrete rewrite would be wrong in the other two cases, and a
 * wrong instruction is worse than a general one because the agent follows it and
 * then fails. What is safe to say is which *kind* of change to consider — that
 * holds whatever the surrounding context turns out to be.
 *
 * The key is the {@link KINDS} value the rule decided on, not a word from the
 * sentence it produced: guidance used to read `reason.includes('watch')`, so
 * rewording a refusal silently dropped it into the generic advice while the
 * tests, asserting the final text, still passed. A new kind with no entry falls
 * back to the generic line, which is the one place that is still a soft failure
 * — and the record below is exhaustive, so a forgotten one is visible.
 *
 * @param {{ kind: string, reason: string }} found - the verdict that refused.
 * @returns {string} one sentence naming the next step.
 */
export function guidanceFor(found) {
    switch (found.kind) {
        // An interactive command needs the flag that removes the prompt; sending
        // it to the background would hang it instead of fixing it, so this kind
        // is answered first.
        case KINDS.INTERACTIVE:
            return 'Make it non-interactive — pass the flag that removes the prompt '
                + '(`sudo -n`, `ssh -o BatchMode=yes`, `python -c`, `psql -c`, `docker run -d`) — '
                + 'or drop it if it only prints and is not needed.';
        // `watch` runs arbitrary commands, including ones that would themselves be
        // a loop or a server; its own kind answers before any of those.
        case KINDS.WATCH:
            return 'Start it in a background job and collect it with job_output; a command that '
                + 're-runs itself is meant to outlive the step that starts it.';
        case KINDS.SERVER:
            return 'Start it in a background job and collect it with job_output; a server is meant '
                + 'to outlive the step that starts it.';
        case KINDS.LOOP:
            return 'Decide what the loop is really waiting for. If it polls a condition, lift the '
                + 'check out of the loop and call it once per step instead; if the loop is genuine '
                + 'work, run the whole loop in a background job and collect it later.';
        case KINDS.SLEEP:
            return 'Say what the delay is waiting for. If it is an external condition, replace the '
                + 'fixed wait with one bounded check; if it only pads time, drop it; if the pause is '
                + 'genuinely part of the work, run it in a background job.';
        case KINDS.FOLLOW:
            return 'Read the end of the log once instead of following it, or run the follower in a '
                + 'background job and collect what it has written so far.';
        case KINDS.PING:
            return 'Bound the run with a packet count, or start it in a background job.';
        case KINDS.PROCESS:
            // Only the cmdlets that really take a timeout are named: `Start-Process`
            // has no `-Timeout`, so telling the model to add one produces a call
            // PowerShell rejects instead of a bounded wait.
            return 'Start it in a background job and collect it with job_output, or give the wait a '
                + 'ceiling it really has: -Timeout for Wait-Process and Wait-Job, '
                + 'WaitForExit(30000) for the method. Start-Process -Wait has no timeout to '
                + 'add, so it belongs in a background job.';
        case KINDS.WAIT:
            return 'Pass a shorter timeout_ms, or read the job with job_output({ wait: false }) '
                + 'between steps and decide again.';
        default:
            return 'Start it in a background job and collect it with job_output, or add a bound so it '
                + 'returns on its own.';
    }
}


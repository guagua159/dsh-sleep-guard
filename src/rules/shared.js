/**
 * Patterns two rule groups share: the flags that make a command print and
 * return, and the follow-mode flags of the log readers.
 */

export {
    SHORT_CIRCUIT,
    FOLLOW,
};

/** Flags that make an otherwise long-running command print something and return. */
const SHORT_CIRCUIT = [/^--version$/u, /^--help$/u, /^-v$/u, /^-h$/u];

/** Follow-mode flags shared by the log readers (`-F` is tail's `--follow --retry`). */
const FOLLOW = [/^-f$/u, /^-F$/u, /^--follow(=.*)?$/u];

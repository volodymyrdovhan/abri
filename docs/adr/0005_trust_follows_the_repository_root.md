# ADR: Trust Follows The Repository Root

## Date

2026-10-27

## Status

Accepted

## Context

Claude Code applies a project's shared allow rules only after the folder is trusted, and records the
decision in a state file keyed by path. The key is the git repository root, or the project folder
outside a repository. Abri must decide the same key without opening anything outside its roots and
without running git, and a wrong "not trusted" or "trusted" changes a security result.

## Decision

- The repository root is the nearest ancestor whose `.git` is a directory, found by `lstat` on at
  most 64 levels up to the platform root. A `.git` that is a file (a worktree or a submodule), a
  link, another kind, an entry that cannot be checked, or a search that hits the limit is unknown
  (`repository-root-unknown`). Abri does not read the `.git` file to tell the cases apart.
- Only the exact key counts: trust recorded for a parent or a child folder does not apply. A key
  that is the home directory or an ancestor is held for one session only (`trust-not-persisted`).
- The key is looked up as the canonical path and as the path was named. A state-file key equal to
  one only when case is ignored, or a path with a non-ASCII character, is ambiguous
  (`trust-key-ambiguous`), because APFS compares names without case and with Unicode
  normalisation, which Abri does not reproduce.
- A state file that is missing, unreadable, malformed or over a limit gives an unknown trust.
  "Not trusted" needs a state file that was read and holds no `true` at the key.
- The state file is read by a token reader that keeps only the project path keys and each
  `hasTrustDialogAccepted` flag, with limits of 16 MiB, 100,000 key occurrences and 32 levels of
  nesting. Project paths in it are untrusted text: they are compared as strings and never touched.

## Consequences

- A result never rests on a guessed repository or an assumed state-file location; the cost is
  more unknowns for worktrees and submodules.
- The state file's location under `CLAUDE_CONFIG_DIR` is observed, not documented; a missing file
  there is unknown, not untrusted.
- Listing the projects the state file names, minus those the user named, needs no filesystem
  access to them.

## Alternatives Considered

- Reading `.git` files to resolve worktrees: not chosen, because it opens a file under an ancestor
  that is outside every root.
- Treating a missing state file as untrusted: not chosen, because the location is not documented
  and the answer would look safe.

## References

- Related ADRs: [0001](0001_failures_are_unknown_never_empty.md),
  [0002](0002_reduce_secret_values_at_the_parse_boundary.md)
- Related feature docs: [Claude Code scan](../feature/claude-code-scan/README.md)

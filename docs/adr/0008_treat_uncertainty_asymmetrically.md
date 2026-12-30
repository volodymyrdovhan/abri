# ADR: Treat Uncertainty Asymmetrically

## Date

2026-10-28

## Status

Accepted

## Context

Whether Claude Code can read a credential location depends on path patterns: `Read` deny and
allow rules, sandbox `denyRead`, `allowRead` and `credentials.files` entries, and additional
folders. Abri compares them with the fixed locations lexically and does not reproduce every corner
of Claude Code's matching (gitignore-style depth rules, negation, escapes, links). A pattern Abri
cannot decide could either narrow or widen what is reachable. Treating every undecided pattern
alike would either hide exposure or flood the report with unknowns.

## Decision

- An entry covers a location clearly only when its anchored prefix is the location or an
  ancestor and it ends in `/**`, names a directory or names the location exactly. Anything else
  is uncertain.
- An uncertain **restriction** (a `Read` deny rule, a `denyRead` or `credentials.files` entry, the
  read block of `blockReadsOutsideWorkingDirectories`) is listed and never counted: it cannot
  clear a route.
- An uncertain **widening** (a `Read` allow rule, an `allowRead` entry that might re-open a
  denied path, an additional folder that cannot be resolved) makes the route unknown, unless
  another route is certainly open.
- The same holds for inputs that cannot be read: an unknown list that could block a read leaves
  the result undecided, never "not reachable".
- Letter case follows the same rule. APFS compares names without case, so a widening written in
  other letter case still reaches the location; a restriction is compared exactly, so a deny
  written in other letter case is not counted.

## Consequences

- A gap in the matcher can make a result more exposed or unknown, never safer.
- Some results are reported as exposed although Claude Code would block them, for example a deny
  pattern with a `!` or a mid-path wildcard. The report states that such patterns are ignored.
- Domains follow the same rule: a denied host removes an allowed one only when it covers all of
  it; any other overlap leaves both listed.

## Alternatives Considered

- Reproducing Claude Code's matcher in full: not chosen, because it is undocumented in places and
  a mismatch would silently make a result safer.
- Making every uncertain pattern unknown: not chosen, because a deny that might not apply would
  turn a known exposure into "could not decide".

## References

- Related ADRs: [0001](0001_failures_are_unknown_never_empty.md),
  [0007](0007_check_credential_locations_by_lstat_only.md)
- Related feature docs: [Claude Code scan](../feature/claude-code-scan/README.md#credential-locations)

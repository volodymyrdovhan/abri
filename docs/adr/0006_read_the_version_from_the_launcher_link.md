# ADR: Read The Version From The Launcher Link

## Date

2026-10-27

## Status

Accepted. Amended by [0022](0022_read_npm_and_homebrew_launcher_layouts.md).

## Context

Permission behaviour depends on the Claude Code version, so every result needs one. Running
`claude --version` would start a program, which the passive rule forbids. Scanning install
directories can select a stale version that no launcher points to.

## Decision

- The version is the one a shell would run. Abri takes the absolute entries of `PATH` (or the
  location table's default directories when it is not supplied), checks `<dir>/claude` with
  `lstat`, and reads the link once with `readlink`. Relative and empty entries are ignored.
- A link into `.local/share/claude/versions/<version>` is the native layout and names the version,
  with evidence `inferred`. The target must exist. A launcher that is not a link, a link in any other
  layout (including the npm and Homebrew layouts, whose targets are not confirmed), a dangling link
  and a link target over 4,096 bytes give an unknown version with a cause (`launcher-unmapped`,
  `no-launcher-found`, `unparseable`). A version must be dotted-numeric.
- Every launcher found is listed in `PATH` order and the first supplies the version. The update
  mode is decided per launcher and per home from documented signals only; the state-file keys
  `autoUpdates` and `installMethod` are not read.
- The fixture harness lays a launcher into each fixture's temporary tree, so detection runs in
  every test and production code has no injection path that only tests use.

## Consequences

- No program is started and no install directory is listed.
- A Mac with an npm or Homebrew install shows an unknown version until those layouts are
  confirmed and mapped.
- The version is read from the file system, not from the running program; the report says so.

## Alternatives Considered

- Running `claude --version`: not chosen, because it starts a program.
- Choosing the highest version under the install directory: not chosen, because a stale directory
  could be selected.

## References

- Related ADRs: [0001](0001_failures_are_unknown_never_empty.md),
  [0003](0003_enforce_passive_and_offline_in_lint_and_tests.md)
- Related feature docs: [Claude Code scan](../feature/claude-code-scan/README.md)

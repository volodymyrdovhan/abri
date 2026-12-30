# ADR: Open Managed Policy Through A Verified Root

## Date

2026-10-27

## Status

Accepted

## Context

Managed settings live in a directory that other tools and users can influence: a managed file or
the directory itself may be a link, and a name in it can hold control characters. Reading them
through a path that is checked and then opened leaves a window in which the directory can be swapped
for a link to somewhere else. The managed documents also grow without a natural bound.

## Decision

- The managed directory, and the repository root's `.claude` directory that holds a project's
  local file, are opened by `safefs.OpenVerifiedRoot`. It walks the path from the platform root with
  `lstat`, refuses a link or a non-directory, opens the directory, and compares the opened directory
  with the last `lstat` result (`os.SameFile`). Every later listing and read goes through that one
  held `os.Root`. The canonical-path helper is never applied to these directories.
- Links inside the held root are resolved by the root's own `lstat` and `readlink`, at most 8
  hops; an absolute target inside the root is rebased, and any other escape is `outside-scope`.
- The managed directory is listed once, up to 10,000 entries, and names are used only relative to
  the handle. Documents are read within a total budget of 64 MiB, each at most 16 MiB and 32 levels
  deep; nothing is opened once the budget is spent.
- Managed documents are decoded and reduced before they are merged, so no raw `env` value or
  rule text exists in merge state. Each document is kept as its own layer, so every rule and value
  stays attributed to the file that holds it.

## Consequences

- A link swapped in after the check, or a link in the path, cannot lead a read outside the
  directory; tests swap the directory between the check and the open.
- A managed link that leaves the directory makes the tier unknown instead of being followed,
  although Claude Code would apply its target. The result says so.
- `os.Root` cannot be created from a descriptor, so the identity check replaces opening with
  `O_NOFOLLOW`.

## Alternatives Considered

- Canonicalising the path and reading by name: not chosen, because the directory can change
  between the check and the open.
- A single-file root for each managed file: not chosen, because it cannot vouch for the directory
  above the file.

## References

- Related ADRs: [0002](0002_reduce_secret_values_at_the_parse_boundary.md),
  [0003](0003_enforce_passive_and_offline_in_lint_and_tests.md)
- Related feature docs: [Claude Code scan](../feature/claude-code-scan/README.md)

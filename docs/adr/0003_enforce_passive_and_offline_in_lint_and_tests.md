# ADR: Enforce Passive And Offline In Lint And Tests

## Date

2026-10-26

## Status

Accepted, amended by [ADR 0021](0021_contact_public_registries_only_on_request.md): the networking
packages are allowed in `internal/registry` alone, for `scan --check-latest`.

## Context

Abri promises zero network calls and never starting a program found in a configuration. A
promise held only by review is easy to break by one import, in a package or in a dependency.
Dependencies such as the CEL engine pull in many modules.

## Decision

- `depguard` denies `net` and `os/exec` in the whole repository, and enforces the layer
  direction: domain packages import no I/O package, adapters do not import each other, agent
  code does not import operating-system code and the reverse.
- `forbidigo` denies the process and socket system calls (`syscall.ForkExec`, `Exec`,
  `StartProcess`).
- `make lint-guards` plants a violation of each guard and requires the linter to report it, so a
  silent guard is detected.
- `TestBinaryDependencies` lists the packages linked into the binary for each supported target
  and fails if a network or process package appears, so a transitive dependency is caught.
- CI runs these checks, and checks natively on macOS that the binary links only system
  libraries.

## Consequences

- A new import of `net` or `os/exec` fails lint before review.
- Adding a dependency is a deliberate act: the dependency test shows what it links.
- The runtime check (no network, no child process, observed from outside) is a later addition;
  the lint and dependency layers prove the first two.

## Alternatives Considered

- A code-review convention only: not chosen, because a transitive import would pass review.
- Sandboxing the process at run time: deferred; it does not replace static proof.

## References

- Related docs: [architecture.md](../architecture.md), [developer-guide.md](../developer-guide.md)

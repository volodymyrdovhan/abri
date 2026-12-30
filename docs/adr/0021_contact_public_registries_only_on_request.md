# ADR: Contact Public Registries Only On Request

## Date

2026-12-29

## Status

Accepted. Amends [ADR 0003](0003_enforce_passive_and_offline_in_lint_and_tests.md). The owner chose a
flag inside `abri` and accepted the limits below (decisions D1 to D8 of the v0.1-12 spec) on
2026-12-29.

## Context

A scan can say which version of a package a server or hook is pinned to, not whether a newer one
exists. That needs a request to a registry. Until now Abri promised no network connection, and the
promise was provable from the build: no networking package is linked into the binary. A separate
updater program would have kept that proof; the owner chose one program with an opt-in flag, and
accepted the loss.

## Decision

- `abri scan --check-latest` is the only way Abri connects. Off by default; nothing turns it on but
  the flag.
- It asks the public npm registry and PyPI, at fixed addresses, for package names only, after
  showing the names and reading a yes.
- Names that this computer's settings mark as private or from another source are not sent. A file
  that could mark them and cannot be read holds the names back.
- A failure is `unknown`, never a match. Results make no finding and enter no snapshot.
- One package of the module may import networking code and only the command wiring may import it,
  enforced by lint and a dependency test. The runtime sandbox check stays for every command without
  the flag, and must kill the flag's traffic as its control.

## Consequences

- "Abri cannot connect" becomes "Abri does not connect unless asked", proven by code structure and
  observation, not by absence of code. A reviewer must trust more.
- The registries learn the names sent, the IP address and the time. A private package with a
  public-looking name and no configuration marking it can be disclosed, if the user says yes.
- Package manager configuration, which may hold tokens, is opened for key names when the flag is
  given. For the user, project and
  global `.npmrc` paths listed in the v0.1-12 plan this is an exception to
  [ADR 0007](0007_check_credential_locations_by_lstat_only.md), limited to that reader.
- Output with the flag is not deterministic in the version section.
- TLS and HTTP code, and on macOS more system libraries, are now part of the binary and of its
  vulnerability surface.

## Alternatives Considered

- A separate updater binary: keeps the build proof; not chosen by the owner.
- An allowlist of known public packages shipped with releases: no private name can leak, but it
  covers few servers and is stale at once.
- Latest versions shipped with the rule pack: offline, but stale and only for listed packages.
- A build tag producing two binaries: two artefacts to release and explain.

## References

- Related docs: [privacy.md](../privacy.md), [architecture.md](../architecture.md)
- Spec: v0.1-12

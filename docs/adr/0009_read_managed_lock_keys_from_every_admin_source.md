# ADR: Read Managed Lock Keys From Every Admin Source

## Date

2026-10-28

## Status

Accepted

## Context

Managed policy has several sources (the server-managed cache, the macOS configuration profile,
the managed files), and for most keys the highest source that carries a policy supplies it alone.
Claude Code documents four sandbox keys that it reads from every admin source instead:
`allowManagedDomainsOnly`, `allowManagedReadPathsOnly`, `filesystem.disabled` and
`strictAllowlist`. Reading them only from the supplier would miss a lock that a lower managed
file turns on, and would report a sandbox as more open than it is, or as more closed when the
lock is `filesystem.disabled`.

## Decision

- The four keys are read from the cache and from every managed file document, whichever source
  supplies the policy. Every other key stays with the supplier.
- A `true` in any source turns the lock on. While the domain lock or the read-path lock is on, the
  list it locks (the allowed domains with the `WebFetch(domain:...)` allow hosts, or `allowRead`)
  is the union across the admin sources.
- A value of the wrong type in any source, an unreadable source, or a present configuration
  profile (whose content is not read) makes a lock that no source turns on unknown, and with it
  every result the lock could change.
- The managed sources that set a lock are cited by the findings that depend on it.

## Consequences

- A Mac with a configuration profile shows the sandbox results as unknown even when the
  server-managed cache supplies the policy, because the profile could set a lock.
- The managed limitation about lower sources names these four keys as read.
- Locks only narrow, except `filesystem.disabled`, which stops the sandbox's read blocks; an
  unknown lock is never treated as off.

## Alternatives Considered

- Reading the four keys from the supplier only: not chosen, because it contradicts the documented
  behaviour and can miss a lock.
- Treating a present profile as setting no lock: not chosen, because its content is not read.

## References

- Related ADRs: [0001](0001_failures_are_unknown_never_empty.md),
  [0004](0004_open_managed_policy_through_a_verified_root.md)
- Related feature docs: [Claude Code scan](../feature/claude-code-scan/README.md#managed-settings)

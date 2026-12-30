# ADR: Withhold Hash-Shaped Plugin Values

## Date

2026-10-30

## Status

Accepted

## Context

Plugin records carry commit SHAs, digests and cache directory names built from them. A hash is an
identity: if it reaches a report, a source key or an identifier, it can be matched across scans
and machines, and `facts.ShortID` would hash it again into a public id. Whether a value is a
version or an identity cannot always be told from its text.

## Decision

- In plugin versions, paths, source descriptors, names, keys and labels, every run of at least
  seven hexadecimal characters, bounded by non-hexadecimal characters or the ends of the string,
  is replaced by the constant `<identity>` before the value enters a fact, key, subject or
  identifier. A recorded `gitCommitSha` is never kept, whatever its format.
- The placeholder keeps neither the length nor the equality of what it replaced. It can also
  withhold a long numeric version; that is accepted.
- A version that is withheld, or a commit that would stand in for a missing version, is reported
  as `withheld (identity)`; a git or archive source with no version is `not computed until
  protected snapshots`. No raw or secret-derived hash is a fallback.
- Records whose protected labels are equal stay separate through their position in their file. A
  label that was replaced is never used to join records or to match policy; the join or match is
  unknown.

## Consequences

- No plugin output contains a hash, and repeated scans stay stable without leaking hash order.
- Two different plugins can share a protected label, so some comparisons become unknown instead
  of being decided.
- Content identities and plugin aggregates wait for the protected snapshots; until then they are
  not computed.

## Alternatives Considered

- Keep a short prefix or a keyed hash of the value: not chosen, because both preserve equality
  across values and scans.
- Replace only values in version fields: not chosen, because the same hash appears in paths and
  source descriptors and in the labels derived from them.

## References

- [Privacy](../privacy.md#what-abri-keeps-from-a-value)
- [Claude Code scan](../feature/claude-code-scan/README.md#plugins-and-marketplaces)

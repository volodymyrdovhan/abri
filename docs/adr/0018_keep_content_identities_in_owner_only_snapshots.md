# ADR: Keep Content Identities In Owner-Only Snapshots

## Date

2026-11-04

## Status

Accepted

## Context

A change report that only compares settings cannot see an instruction file whose text changed, a
skill whose body was swapped, or a plugin that moved to new content under the same version. Those
are the changes that matter most for what an agent may be told to do. Seeing them needs a digest of
the content, and a digest is an identity: it can be matched across scans, machines and reports, and
for a short or common file it can be guessed by whoever holds it. Reports are shared and pasted;
snapshots are kept by the user. The two must not carry the same things.

## Decision

- The collector computes a content identity while it holds the bytes it already reads, under a
  versioned scheme (currently 1). A file's identity is the SHA-256 of a canonical encoding of its
  whole front matter followed by its unchanged body. A plugin's identity is the SHA-256 of the
  sorted list of relative path and file identity of the files the plugin research names. An install
  record's `gitCommitSha` is kept as a second part of the plugin's identity. The hash and the
  commit are compared separately, so a new install commit under an unchanged hash is still seen.
- The encoding visits every node of the front matter and of the plugin's JSON: types, keys, order
  and the fixed fields that the existing readers already reduce stay as they are; a credential-named
  key or a credential-bearing position becomes its form token (reference, literal, empty), as in
  ADR 0002; every other scalar becomes one opaque token. A front matter that cannot be reduced
  safely (alias, duplicate key, custom tag, depth or size over the limit, malformed) has no
  identity: its state is `unknown` with a reason, never a raw-hash fallback. Changing only a
  credential value therefore changes no identity.
- Identities travel on a separate channel. The collector keeps them in a table beside its result,
  the interpreter joins them to fact identifiers, and the application receives them beside the scan
  (`Outcome.Identities`), never inside it. `facts.Identity` is an in-memory value with unexported
  digests whose text, JSON and log forms are a constant, so `%v`, `slog` or `encoding/json` cannot
  print a digest. Only `internal/snapshot` converts an identity to its own stored record, and a
  reflection test proves that no type the renderers receive can hold one.
- Reports show a state only: `contentIdentity` is `observed`, `none` or `unknown` (with
  `contentIdentityReason`). The change report says that a component's content changed, or that it
  could not be compared (`identity-scheme-changed`, `credential-names-changed`,
  `identity-unavailable`), and never shows a digest or a commit. The `changes` object of the scan
  schema is closed, so a digest field cannot be added without the schema test failing.
- A snapshot holds the identities, the scheme number and the SHA-256 of the sorted credential-name
  patterns they were computed with. A different scheme or list makes only the content comparison
  of that component not comparable; its settings and version are still compared.
- Snapshots are owner-only (ADR 0017). They are disclosed as sensitive: a hash of a short or common
  file can be guessed by someone who holds the snapshot, and a change to a value that is reduced
  before comparing (a credential, a free-text field) cannot be seen. Both are stated in the change
  report's limitations. Any program running as the user can alter a snapshot, which every change
  report also says; the comparison shows what the saved scan said, not proof of what the files held.

## Consequences

- A body, a header field that Abri keeps, a plugin file or an install commit that changes is seen,
  with direction `unknown`, because new content may say anything. Claude Code, marketplaces, MCP
  servers and hook launchers have no content identity, and a same-version change to one of them is
  not seen; the report states this once.
- Identities cost one hash per file already read, and the snapshot grows by about 100 bytes per
  inventory entry. The performance fixture stays under the size limit.
- A new identity scheme or credential-name list makes the next comparison of content
  not comparable once, then the new snapshots compare normally.
- `abri diff` and every renderer work from reports and snapshots alone and need no second copy of
  the collector's logic.

## Alternatives Considered

- Hash the raw bytes: not chosen, because a credential changed in front matter would show as a
  content change, and a hash of raw bytes can stand in for the secret it contains.
- Keep identities in the scan and strip them from reports: not chosen, because one missed field
  would publish them; a type that cannot hold them is safer than a filter.
- Show a short prefix of the hash in the report: not chosen, because it can still be matched
  across scans and machines.
- Compare file sizes or modification times: not chosen, because both are easy to preserve or
  change without changing meaning.
- Diff the files themselves: not chosen, because storing file text breaks the rule that Abri keeps
  no body, snippet or protected content.

## References

- [ADR 0002](0002_reduce_secret_values_at_the_parse_boundary.md),
  [ADR 0011](0011_withhold_hash_shaped_plugin_values.md),
  [ADR 0013](0013_read_instruction_files_for_positions_and_counts_only.md),
  [ADR 0017](0017_write_snapshots_through_pinned_levels.md)
- [Privacy](../privacy.md)

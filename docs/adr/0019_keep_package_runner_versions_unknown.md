# ADR: Keep Package Runner Versions Unknown Until A Cache Records Them

## Date

2026-11-10

## Status

Proposed

## Context

An MCP server or hook started through `npx`, `uvx` or `pipx run` without a pinned version runs
whatever the runner resolves, and CC-SUPPLY-001 reports that. Epic FR-037 wants the report to
name the version a cached candidate would give, from the runner's store, without the network and
without running anything. Two things make that hard to do honestly:

- **What runs next is not what is stored.** `uvx` keeps using a cached version once it has one;
  a `pipx run` environment is rebuilt against the latest release after 14 days; npm documents
  only its staleness flags. A store shows a candidate at best.
- **No runner documents a record that ties a cached version to the launcher and its registry.**
  The npm cache is "an opaque directory" with no stability guarantee. The uv cache is made of
  versioned buckets that it is "never safe to modify". pipx documents `pipx_metadata.json`, but
  that file describes installed venvs under `$PIPX_HOME/venvs`, not the separate `pipx run`
  cache. Its `package` and `package_version` fields cannot prove that a distribution came from
  PyPI rather than a URL, a VCS or a local source, which epic FR-037 and the phase 3B spec require
  before a candidate is matched.

A store also lists every tool the user ever ran, not only the configured ones, so reading one is a
privacy decision as well as a design one. The sources, read on 2026-11-10, are research
R26.

## Decision

- `npx`, `uvx` and `pipx run` launchers keep a version state of `unknown`, with the reason
  `store-layout-unverified` that phase 3B (FR-3B08) already reports, until the runner documents
  a record of its execution cache that names the
  package, its resolved version and the registry it came from. Today no runner does, so no store
  is read, in V0.1 or later, until this ADR is superseded.
- When such a record exists, a release may read it only under this contract:
  - Only the documented roots and their variables (R26) are listed. No link is followed out of a
    root, and the safefs size and entry limits apply.
  - Only entries whose name matches a configured launcher's package are opened, by registry and
    exact name (npm scopes, PEP 503 normalisation), and only when the record proves that registry.
    Unmatched names are dropped before any fact exists and are never kept, logged or saved.
  - A selective, bounded reader takes the named fields and skips every other value without
    materialising it, so no ignored value can reach a fact, a log or a snapshot.
  - A version is kept only when it matches the registry's grammar (Semantic Versioning for npm,
    PEP 440 for Python) and is at most 64 characters. Every distinct valid version found becomes a
    candidate, deduplicated and in a fixed order (by precedence, then by text). One candidate is a
    cached candidate; several are candidates with the version `unknown`; none is `unknown`.
  - The evidence is always `inferred`. Store paths are not kept in reports or snapshots.
  - Fixtures include canaries in ignored scalar, object and array fields of matched and unmatched
    records, which must not reach facts, reports, snapshots, diagnostics or logs.
  - The release changes `docs/privacy.md` and extends the hostile matrix with a store input.
- An installed pipx application (`pipx install`) is a different component from a `pipx run`
  launcher. If it is ever inventoried, that needs its own decision and must not be used as
  evidence for a launcher.

## Consequences

- Reports keep saying "version unknown" for unpinned `npx`, `uvx` and `pipx run` launchers, and
  CC-SUPPLY-001 keeps reporting them. That is honest: a guessed version from an opaque cache would
  read as a fact.
- Abri reads nothing new and `docs/privacy.md` stays as it is.
- When a runner documents a suitable record, the contract above is the bar for the release that
  reads it, and this ADR is superseded by one naming that record.
- Alternatives rejected: registry lookups (network); running the runner or the server with
  `--version` (executes code); parsing the npm content store or the uv cache buckets (declared
  opaque); taking pipx's installed-venv metadata as evidence for `pipx run` (another cache, no
  registry provenance).

## History

- 2026-11-10: proposed in phase 6a (FR-614), from research R26.
- 2026-11-10: revised after `judge` (codex): rework, 2 blockers and 4 major findings. Accepted J1
  and J2 (no registry provenance; the pipx record is not the `pipx run` cache), J4 (selective
  reader and canaries in ignored fields), J5 (the plan's design shape amended, FR-614 narrowed by
  the user) and J6 (every distinct candidate kept); J3 accepted in part (section names added to
  R26's sources). The decision now keeps all three runners `unknown`.
- 2026-11-10: follow-up round (`--since`): approve-with-changes, 1 major, 1 minor. J2 accepted
  (`PIPX_VENV_CACHEDIR` is a derived path, not a setting, now said in R26). J1 rejected: the judge
  runs offline and asked for local copies of third-party pages, which the project does not keep;
  R26 now says the decision rests on the absence of a documented record, which no store detail
  changes.

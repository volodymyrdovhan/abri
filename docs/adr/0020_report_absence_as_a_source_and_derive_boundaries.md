# ADR: Report Absence As A Source And Derive The Boundaries Block

## Date

2026-11-14

## Status

Accepted

## Context

The missing-guardrail rules (`CC-GUARD-001` to `CC-GUARD-003`) report what a configuration lacks: no
deny rule, no sandbox, no refusal of prompts. Evidence in Abri is a cited source, and a missing key
has no line to cite. The "Boundaries found" block shows what does stand in the way, and a stored
copy would drift from the facts and widen the snapshot.

## Decision

- A source reference may carry `absent` (`not-set`, `file-not-found`, or the whole file when it
  cannot be read). A finding that rests on a missing setting cites every file that lacks it, each
  with its mark, and its evidence is at most `inferred` (`evidence_at_most`). An unreadable file is
  cited as a whole and the result is unknown, never clean.
- The "Boundaries found" block is derived from the facts when a report is rendered. It is an optional
  member of the JSON report (the scan schema stays at major version 2) and is not part of the
  snapshot. It lists a boundary only when its facts decide it, labels an undecided one as unknown, and
  states that a session mode or flag can override it.

## Consequences

- An empty configuration is not read as safe: the missing-guardrail rules say what they could not
  see. Old reports and snapshots stay readable, because the new members are optional.
- Changing what the block lists needs no snapshot migration. A comparison reports the facts, not the
  block.
- Alternatives rejected: citing no source for an absence (breaks evidence on every finding); storing
  the block in the snapshot (drift, a larger store).

## History

- 2026-11-14: accepted in phase 6b.

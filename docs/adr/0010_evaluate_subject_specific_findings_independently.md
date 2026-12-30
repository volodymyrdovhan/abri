# ADR: Evaluate Subject-Specific Findings Independently

## Date

2026-10-30

## Status

Accepted

## Context

A context can contain several MCP servers, hook handlers and possible data paths. A rule evaluated
against all of them at once can attach one subject's sources to another subject's finding or hide
an unknown behind a known result. Existing rules also depend on their context-wide evaluation and
stable identifiers.

## Decision

- A rule may opt in to evaluation per subject with `subject_kind`, which must be its only required
  fact kind. Each matching fact is evaluated independently in its context.
- The interpreter joins related route and sensitive-reach evidence into one path fact before
  subject-specific evaluation. A join uses facts from the same context only.
- Rules that do not opt in retain their context-wide evaluation. A revised rule that adopts
  subject-specific evaluation may produce different finding identifiers.

## Consequences

- Known and unknown outcomes for different subjects can coexist, with their own source evidence.
- New subject-scoped rules must define a stable subject and keep relationship logic in the
  interpreter, rather than joining unrelated facts in the rule engine.
- Per-path results can increase the number of findings in a context.

## Alternatives Considered

- Aggregate all subjects in one context: not chosen, because the outcome can hide uncertainty or
  cite unrelated sources.
- Change every existing rule to per-subject evaluation: not chosen, because unrelated rules do
  not need this behaviour and their identifiers should remain stable.

## References

- [Data model](../data-model.md#extension-and-path-facts)
- [Claude Code scan](../feature/claude-code-scan/README.md#mcp-servers-and-hooks)

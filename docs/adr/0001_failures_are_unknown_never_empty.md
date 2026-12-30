# ADR: Failures Are Unknown, Never Empty

## Date

2026-10-27

## Status

Accepted

## Context

A scan reads files that may be missing, unreadable, malformed or oversized, and runs an agent
and rules that may fail unexpectedly. A report that shows nothing in those cases reads as "no
risk found", which is the one outcome a security tool must not imply by accident.

## Decision

- A settings file that is missing, unreadable, malformed or over a limit makes the affected
  contexts unknown, naming the file and the reason. The scan still exits 0.
- A rule that fails during evaluation (an error or a cost overrun) is unknown in that context.
  The other rules and contexts continue, one warning names the rule and context, and the scan
  exits 3.
- An agent that fails unexpectedly is reported as one unknown agent entry, and the scan exits 3.
  The entry stands for all of that agent's contexts; the report does not list a result per
  context, because the agent defines the contexts and none can be listed once it has failed.
- The summary line never reads as empty when something was not assessed. A failed agent prints
  no "No Claude Code configuration found." and no "No findings."; unknown results beside
  decided ones print "No confirmed findings; some results could not be decided (below)."
- An invalid rule pack, or a rule that breaks the rule contract, fails closed: nothing is read
  and the scan exits 1.

## Consequences

- Unknown is a first-class result with a reason and a source, shown beside findings.
- Exit status 3 lets scripts tell "completed with gaps" from "completed" and from "failed".
- A failed agent gives a shorter report than a per-context list would. The cost is less detail
  on a rare path; a fact-completeness model in a later version may add per-context entries.
- The rule field `on_missing: unknown` is required and validated, so every rule states what a
  missing input means.

## Alternatives Considered

- A per-context unknown list when an agent fails: not chosen, because there is no context list
  to enumerate after the agent has failed, and a fallback list would be invented.
- Treating a missing or broken file as "no configuration": not chosen, because it hides the
  failure.

## References

- Related feature docs: [Claude Code scan](../feature/claude-code-scan/README.md)
- Related docs: [architecture.md](../architecture.md), [data-model.md](../data-model.md)

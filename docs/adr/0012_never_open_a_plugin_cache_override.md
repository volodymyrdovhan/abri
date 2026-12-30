# ADR: Never Open a Plugin Cache Override

## Date

2026-10-30

## Status

Accepted

## Context

`CLAUDE_CODE_PLUGIN_CACHE_DIR` moves the plugin root. It can be set in the environment or in any
settings file, and it names a path chosen by whoever wrote that file. Opening it would widen the
read boundary from inspected data. Which record files move with it is not established for every
supported version, and a project's settings can carry it before the project is trusted.

## Decision

- Abri records the presence of the variable in the supplied environment, without its value, and
  in the `env` block of managed, user, and every named project's settings, whatever that
  project's trust.
- When it is present, Abri opens neither the override nor the default `installed_plugins.json`,
  `known_marketplaces.json` or plugin directories, for every assessed home. Recorded installations,
  marketplaces and components are unknown (`plugin-cache-override`); settings declarations are
  still reported.
- Without an override, only the default root inside the selected home is used, and the report
  states that session-only overrides may be unseen.

## Consequences

- No path named by an override is ever touched, inside or outside the authorised roots.
- A project that sets the variable makes the whole home's recorded inventory unknown, even if the
  setting would not have taken effect. The cost is a less complete report, never a wrong one.

## Alternatives Considered

- Follow an override that lies inside an authorised root: not chosen, because the root would then
  be chosen by inspected configuration.
- Suppress only the project's own records: not chosen, because the home's records may live under
  the overridden root.

## References

- [Claude Code scan](../feature/claude-code-scan/README.md#plugins-and-marketplaces)
- [Architecture](../architecture.md#key-parts)

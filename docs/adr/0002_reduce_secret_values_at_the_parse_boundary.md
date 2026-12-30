# ADR: Reduce Secret Values At The Parse Boundary

## Date

2026-10-26

## Status

Accepted

## Context

Abri reads configuration that holds secrets: `env` values, and permission rules whose text is a
shell command that can carry an inline token, a header or a URL password. The product promise
is that it never reads, stores or prints a secret. Matching known token formats cannot keep that
promise, because a format list is always incomplete.

## Decision

- A value that may be a secret is reduced to its form (`reference`, `literal` or `empty`) in the
  decoder, and the value is discarded at once. Nothing downstream sees it.
- The reduction covers every `env` value and the secret-bearing parts of permission rule text:
  a URL password, the value of a credential-named query parameter, `NAME=value` or `--flag=value`
  word or header, and the word after a credential-named flag, even when that word starts with a
  dash. Wildcards stay, so the rule still classifies as it did.
- A name is credential-named when it matches a pattern in the rule pack's
  `credential-names.yaml`, ignoring case.
- The one exception is `CLAUDE_CONFIG_DIR` in user settings: a path, kept only when absolute.
- A credential-named `literal` becomes a `credential.literal` fact that records that a literal
  exists, never its content.

## Consequences

- Output, diagnostics and the scan structure cannot contain a secret value, whatever its format.
  A canary test plants random strings in `env` and in permission rules and checks every output.
- A rule's text in the report shows `<literal>`, `<reference>` or `<empty>` in place of a value.
- The command parser fails closed: a masked flag at worst, never a leaked value.
- New credential-named patterns are rule-pack data, versioned with the pack.

## Alternatives Considered

- Redacting by token-format matching: not chosen, because unknown formats would leak.
- Dropping permission rule text from the report: not chosen, because the rule text is the
  evidence the user needs to find the line to change.

## References

- Related docs: [privacy.md](../privacy.md)
- Related feature docs: [Claude Code scan](../feature/claude-code-scan/README.md)

## Amendment, 2026-10-28: templated references

The user approved a fourth form, `templated-reference`, for a documented fixed bearer scheme
followed solely by an environment reference, including a reference with a default. The decoder
discards the entire original value, prefix and default and retains only the form. An ambiguous
mixed literal and reference is unknown; it is not treated as a safe reference. This amendment
extends the same boundary to MCP, hook, plugin and marketplace configuration.

## Amendment, 2026-10-29: credential-bearing defaults

A non-empty default in a credential-named field or credential-named variable reference is a
possible literal finding, whether bare or bearer-prefixed. Keep only a form indicating a
non-empty default; discard the value and do not claim its contents are a credential. Empty
defaults remain references. Nested or malformed expansions are unknown, never safe. Apply the
same reduction to existing settings env as well as extension configuration; settings env is
still copied literally by Claude Code, not expanded. This narrows the previous amendment's
reference-with-default treatment.

## Amendment, 2026-10-30: extension endpoint paths

MCP and hook endpoint paths, query values, fragments and user-info are discarded at the parse
boundary because they may contain credentials or webhook secrets. The reduced endpoint retains
only the scheme, host, port and structural classification needed for supported decisions. A
policy comparison that needs a discarded path is unknown rather than guessed.

# ADR: Read The Version Of Homebrew Cask And npm Installs

## Date

2026-12-30

## Status

Accepted. Amends [0006](0006_read_the_version_from_the_launcher_link.md).

## Context

ADR 0006 maps the native installer's layout only, because the targets of the npm and Homebrew
launcher links were not confirmed. Those installs showed an unknown version. On 2026-12-30 both
were installed on fresh macOS runners (arm64 and Intel) without starting Claude Code:

- Homebrew cask: `<prefix>/bin/claude` links to `<prefix>/Caskroom/claude-code/<version>/claude`.
- npm global: `<prefix>/bin/claude` links to
  `../lib/node_modules/@anthropic-ai/claude-code/bin/claude.exe`. The path names no version; the
  package's `package.json` does.

## Decision

- A launcher is in one of these layouts only when it sits in a `bin` folder and its target is the
  observed path under the same prefix. Any other target stays `launcher-unmapped`.
- The cask version is the folder name in the link target.
- The npm version is `version` in the package's `package.json`, when `name` is
  `@anthropic-ai/claude-code`. The read is limited to 64 KiB, stays inside the package folder and
  runs nothing.
- A version must be dotted-numeric. A missing, oversized or damaged `package.json` gives an unknown
  version with its cause. Both mapped versions carry evidence `inferred`.
- The update mode of these installs stays unknown (`update-mode-unmapped`): only the native
  install's settings are established.

## Consequences

- One more file is opened, only for an npm install.
- The cask `claude-code@latest` was not observed and stays unmapped.
- A layout that Homebrew or npm changes later gives an unknown version, not a wrong one.

## Alternatives Considered

- Matching the package path under any prefix: not chosen, because only the same prefix was
  observed.
- Reading the cask's `.metadata` folder: not needed, the link target names the version.

## References

- Related ADRs: [0001](0001_failures_are_unknown_never_empty.md),
  [0003](0003_enforce_passive_and_offline_in_lint_and_tests.md),
  [0006](0006_read_the_version_from_the_launcher_link.md)

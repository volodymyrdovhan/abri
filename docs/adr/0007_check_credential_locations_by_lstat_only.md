# ADR: Check Credential Locations By Lstat Only

## Date

2026-10-28

## Status

Accepted

## Context

To say whether Claude Code can read a user's SSH keys, cloud credentials or `.env` files, Abri
needs to know whether those files exist and whether the user can read them. The product promise
is that Abri never reads a secret. Opening a key file, listing `~/.ssh` or following a link into
it would read more than that promise allows, and a location may itself be a link, a FIFO or a
device that an open would block on or redirect.

## Decision

- The locations are a fixed list of names in the rule pack (`rules/data/sensitive-locations.yaml`),
  under the home directory and under each named project. No directory is listed to find others.
- Each location is checked with `lstat` only, one path component at a time from the anchor down.
  The location and each directory above it are registered as metadata-only paths in `safefs`, so
  nothing else can touch them. Nothing is opened, listed or read, and no directory handle is
  taken.
- The first link on the way stops the walk: it is reported as a link and the location below it
  is unknown (`sensitive-link-not-followed`). A missing component gives "not found".
- Readability comes from the permission bits of the location and the search bits of each
  directory above it, against the user's id and groups. Access control lists are not read: bits
  that grant count as readable, and bits that deny make the readability unknown (`acl-not-read`).
- Only existence, readability and the link flag are kept. No content, size or hash.
- A `--project` or `--config-dir` path at or below a directory that holds a credential location
  is used as written and never resolved through its links.

## Consequences

- No credential file is ever opened; `TestOpenedFiles` fails if any access other than `lstat`
  touches a credential name, a `.env` file or a path below a credential directory.
- The walk has a race: a process of the same user that swaps an already-checked parent for a link
  between two `lstat` calls can make the second call describe another path. It gains nothing it
  could not do itself, and the walk still opens nothing. The report and the rules state it as a
  limitation.
- Keys with other names, and credentials stored elsewhere, are not found.
- A credential directory reached through a link (a `~/.ssh` that is a link, for example) gives an
  unknown result where Claude Code would read through it.

## Alternatives Considered

- Holding a no-follow directory handle per parent and checking each name relative to it: not
  chosen, because it opens the credential directories, which the metadata-only promise forbids.
- Listing `~/.ssh` to find every key: not chosen, because listing reads the directory.
- Opening a file to test readability: not chosen, because it reads a secret's file.

## References

- Related ADRs: [0002](0002_reduce_secret_values_at_the_parse_boundary.md),
  [0003](0003_enforce_passive_and_offline_in_lint_and_tests.md),
  [0008](0008_treat_uncertainty_asymmetrically.md)
- Related feature docs: [Claude Code scan](../feature/claude-code-scan/README.md#credential-locations)

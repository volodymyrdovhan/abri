# ADR: Bound Discovery At A Git File

## Date

2026-11-02

## Status

Accepted. Amends [ADR 0005](0005_trust_follows_the_repository_root.md) for the discovery bound only.

## Context

ADR 0005 made a project's repository root unknown whenever the nearest `.git` is a file, because a
file holding `gitdir:` is used by git worktrees, submodules and repositories with a separate git
directory, and Abri does not read the file to tell them apart. The consequence was larger than the
trust question it was written for: a project in a worktree had no parent instruction files, no
above-repository check and no project-level skills, agents or commands to bound, so a developer who
works in worktrees saw their whole project reported as not assessed. In all three cases the folder
holding the `.git` file is the git top level, and Claude Code loads `CLAUDE.md` and rules from the
worktree itself. Reading the file, or following its `gitdir`, would open a path taken from an
inspected file, which Abri's boundary forbids (ADR 0003, epic FR-030). The user chose to add no read.

## Decision

- When the nearest `.git` is a regular file, found by the same `lstat` search as before, the folder
  holding it bounds discovery: instruction parents, the folders above the repository root, project
  skills, agents and commands, and the `AGENTS.md` condition are read up to that folder. The file is
  never opened, its `gitdir` is never followed or checked, and nothing under a `gitdir` target is
  accessed.
- What a worktree may keep in its main checkout stays not decided, with the reason
  `gitfile-main-checkout`: workspace trust (ADR 0005's rule is unchanged), the local settings file
  with any `claudeMdExcludes` it sets, the project's server approvals, and the main checkout's
  read-through of skills, agents and commands when the project has none of its own. A kind the
  project provides itself has no read-through entry.
- A `.git` that is a link, another kind of entry, an entry that cannot be checked, or a search that
  reaches the limit before the top stays unknown with `repository-root-unknown` and bounds nothing.
- Abri cannot tell a worktree from a submodule without reading the file, so the reason text says the
  item "may live in the main checkout of a git worktree".

## Consequences

- A project in a worktree or submodule is assessed up to its top folder instead of reading as
  unassessed. Its instruction files whose loading depends on the unreadable local settings
  (`claudeMdExcludes`) are reported unknown with that reason, not loaded or not loaded.
- Unknown is still never shown as safe: every item that could depend on the main checkout is its
  own "not decided" line.
- The bound is derived from metadata alone, so the passive and offline rules are unchanged. A `.git`
  file that is swapped for a folder or a link between two `lstat` calls can change the bound for that
  scan, as for any other path.

## Alternatives Considered

- Read the first line of the `.git` file: not chosen, because it reads a file whose content decides
  where Abri looks next.
- Follow `gitdir` to the main checkout: not chosen, for the same reason and because the target is
  outside what the user named.
- Keep the whole repository unknown (ADR 0005 as written): not chosen, because it left the common
  worktree workflow unassessed for a question (trust) that is the only one the `.git` file really
  hides.

## References

- [ADR 0003](0003_enforce_passive_and_offline_in_lint_and_tests.md),
  [ADR 0005](0005_trust_follows_the_repository_root.md),
  [ADR 0008](0008_treat_uncertainty_asymmetrically.md)

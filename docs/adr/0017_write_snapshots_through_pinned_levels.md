# ADR: Write Snapshots Through Pinned Levels

## Date

2026-11-04

## Status

Accepted

## Context

Phase 5 saves a snapshot of each scan so the next scan can say what changed. That adds a second
write surface to ADR 0014's report files: a state directory of Abri's own, with folders and files
that live between runs and hold more than any report (content hashes and install commits that no
report holds). The risks are those of ADR 0014, plus three of its own: a scan that fails must not
leave the state directory changed, two scans of one scope can save at the same moment, and the
store is read and pruned by later runs, so a file in it that Abri did not write must never be read
as a baseline or removed. The user approved the new write surface with the specification of
phase 5.

## Decision

- The state directory is `<home>/Library/Application Support/abri` on macOS, from the platform's
  location table, or the absolute path in `ABRI_STATE_DIR`. Snapshots live in
  `snapshots/<scope key>/`. The scope key is a short hash of the canonical configuration homes and
  projects, so no path can be read from a folder name.
- `internal/reportfile` stays the only package that creates, links, removes or changes the mode of
  a file or folder. It gains a pinned folder, `Dir`: its parent is opened once, links in the
  parent's own path included, and the folder itself must be a real folder, not a link, checked
  without following it and bound by identity (the folder that was opened is the folder that was
  looked at). Every later step works through the handle. The same `forbidigo` rule refuses the
  create, link, remove and mode calls elsewhere, and `make lint-guards` plants `Mkdir`, `Link` and
  `Remove` in `internal/report` to prove it fires.
- The store checks every level from the top: the state directory, `snapshots/` and the scope
  folder must be folders, not links, owned by the user, with no group or other permission bits. A
  level that fails makes the state directory refused for that run: nothing is read from or written
  to it, and the scan says the change report was not compared.
- Looking never creates. A level that does not exist means the scope has no snapshots. Levels are
  created only by the save, after every requested report was written, one at a time with mode
  exactly `0700`: the folder is recorded right after it is created, bound by identity, and only
  then given its mode and checked through that handle, so a name replaced in between is refused and
  nothing else has its mode changed.
- A snapshot is written to a temporary file in the scope folder (exclusive creation, forced to mode
  exactly `0600`, synced), checked by name for type, owner, mode, size and identity, and then given
  its final name by a hard link, which fails instead of replacing when the name exists. The link is
  the commit point. Every property is checked before it, because both names are the same file
  afterwards. Two scans saving at the same moment therefore each keep a snapshot: the one that
  loses the name lists the folder again and takes the next. After the link only removing the
  temporary name remains; failing to do that is a warning (`cleanup-failed`), not a failed save,
  and a leftover temporary file is ignored by everything that reads the folder.
- Final names are `snapshot-<time>-<n>.json`, with the scan time in UTC at nanosecond width and a
  three-digit counter, so plain byte order is creation order. A scan time that does not order after
  the newest name (the clock moved back) takes that name's time with the next counter. Every
  other entry in a scope folder is foreign: never read, never a baseline, never removed.
- A snapshot is read through the pinned handle: the name is looked at without following a link, a
  link or another kind of file is refused, a file over 16 MiB is refused, the file opened must be
  the file looked at, and the owner is checked. A snapshot that is not valid JSON, is of another
  schema major version, lacks `complete`, lacks a required member or holds a value outside an enumeration of the published
  schema, or belongs to another scope is reported with its reason and left untouched.
- Retention keeps the newest ten. Every entry with a snapshot name is read in full and checked as a
  baseline would be; only one that passes is ranked, so a damaged, partial or foreign file never
  counts toward the ten and is never removed. A removal looks at the name again and removes only
  the file that was checked.
- Diagnostics carry a reason class only (`state-directory-refused`, `permission-denied`,
  `write-failed`, `prune-failed`, `cleanup-failed`), never an operating system error.

## Consequences

- A failed output leaves the state directory byte for byte as it was: nothing is created before the
  save, and the save comes after the reports. A snapshot that cannot be saved leaves the previous
  baseline in place (exit status 3).
- No snapshot is ever replaced, so a concurrent scan, a retry and a clock that moved back cannot
  overwrite one. The cost is a counter in the name and a re-listing on a collision.
- Pruning reads up to eleven snapshots per save, because correctness needs the full check of each.
  Phase 5 measures it on the performance fixture; a lighter validity check is the answer if it is
  too slow.
- Residual races, none of which can write outside the pinned folder: a name replaced between the
  creation of a folder and its recording is not noticed, which needs another process writing in the
  parent, an owner-only folder; an inode number can be reused after a delete, so identity alone
  does not tell a file from a copy made after it was removed; and a program running as the user
  can change a snapshot or the state directory at will, which every change report says. Snapshots
  are disclosed as unprotected against that, and Abri does not try to prevent it.
- A snapshot is checked for its required members and enumerated values, not against the whole scan
  schema, because the binary carries no schema validator. A snapshot altered in a way that keeps
  those valid is read as written, which the same-user disclosure above already covers.
- The native run of `internal/reportfile` and `internal/snapshot` on APFS passes, including the
  hard link that fails when the name exists and the exact modes under a restrictive umask.

## Alternatives Considered

- Write a temporary file and `rename(2)` it over the final name, as reports do: not chosen,
  because it replaces, so two scans choosing the same name would overwrite each other.
- A lock file per scope: not chosen, because a stale lock after a crash needs its own recovery and
  the hard link already gives mutual exclusion on the name.
- Create the state directory when the baseline is read: not chosen, because a scan whose reports
  then fail would have changed the state directory.
- Fall back to an older snapshot when the newest is damaged: not chosen, because a damaged or
  altered baseline should be visible, not worked around.
- A separate writer package for the state directory: not chosen, because two audited writers are
  harder to keep honest than one.

## References

- [ADR 0014](0014_write_reports_through_a_pinned_parent.md),
  [ADR 0016](0016_escape_each_report_format_for_its_own_context.md)
- [Privacy](../privacy.md)

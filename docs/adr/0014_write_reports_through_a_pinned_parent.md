# ADR: Write Reports Through A Pinned Parent

## Date

2026-11-02

## Status

Accepted

## Context

Until phase 4 Abri wrote nothing: the scanner read files and printed a report. Phase 4 adds report
files at paths the user names (`--json PATH`, `--html PATH`), which makes report writing Abri's one
write path. Writing at a user-named path is dangerous in four ways: the path can be a link to
somewhere else, it can be a file the scan itself read (a settings file overwritten by its own
report), the folder on the way can be swapped for a link between the check and the write, and a
failed write can leave a half-written file or a temporary file behind. The user approved the new
write surface with the specification of phase 4.

## Decision

- All file creation, renaming, removal and mode changes live in one package, `internal/reportfile`.
  A lint rule (`forbidigo`, with type analysis) refuses those calls on `os`, `os.Root` and
  `os.File` in every other package and in non-test code, and `make lint-guards` plants a write in
  `internal/safefs` and in `internal/report` to prove it fires. The read-only opens in `safefs`
  each carry a `nolint` that says they are read-only, so a write-capable open added there fires.
- Before the scan, each target's parent folder is opened once as an `os.Root`. The operating system
  resolves the parent's own components at that moment (`/tmp` is a link on macOS), and every later
  step works through the handle, so replacing a parent component afterwards cannot redirect the
  write. The final component is checked with `lstat` through the handle: a link, a folder, a named
  pipe or any other non-regular file is refused. A new name must be plain ASCII, because APFS can
  compare names without case and with Unicode normalisation, which Abri does not reproduce (as in
  ADR 0005); an existing file is identified by device and inode instead.
- Two reports that name the same file, by spelling, letter case, a link or a hard link, are both
  refused (`duplicate-output`) before anything is written.
- While the scan runs, a guard compares every file access with the pinned targets. `safefs` tells
  it about every open, `lstat`, link read and listing before it happens, and about the metadata of
  every handle it opened (`Opened`), so a file swapped in between the check and the open is still
  compared by identity. Project and home canonicalisation goes through `safefs.EvalSymlinks`, which
  reports each component. After the scan, every location the scan reports on is compared as well,
  because some are reported without being opened (a file outside the project, a location a setting
  stops). A target that matches any of them is refused as a source (`is-a-source`). The guard keeps
  one flag per target and no path or identity of anything the scan read, so a protected plugin path
  (ADR 0011) is compared and forgotten in the same call.
- A report is written to a temporary file in the pinned folder, created exclusively with mode
  `0600` and a random name, forced to `0600` (the umask can only narrow the mode), synced, closed,
  checked once more by `lstat`, and renamed over the target. The result is `0600` whatever the file
  was. On any failure the temporary file is removed and the target is left as it was. Parent
  folders are never created.
- Reports are rendered before any file is written, then the JSON file, the HTML file and standard
  output. A refused or failed report does not stop the others, and the exit status is 1, which takes
  precedence over 3. Each refusal is one line on standard error with the escaped display path and a
  reason class (`symlink`, `not-regular`, `directory-missing`, `permission-denied`,
  `is-a-source`, `duplicate-output`, `ambiguous-name`, `write-failed`), never an operating system
  error, because those can name inspected paths.

## Consequences

- A report can only land in the folder the user named, as a regular file only the user can read,
  and never over a file the scan looked at, short of the races below. The cost is refusals the
  user may find strict: a new report name with a non-ASCII letter, a path in a folder that does
  not exist, and a path that happens to be a source.
- Two races stay. A name that becomes a link between the final check and `rename(2)` is replaced
  rather than followed, so nothing outside the folder is written, but the name the user chose then
  holds the report. A file swapped in under a source's name after the scan has read it is not seen,
  and a source moved onto the report's name between the final check and `rename(2)` is replaced by
  name. Both need another process writing to the folder the user named, which could delete the
  source directly. Neither can write outside the pinned folder; a file the scan read is protected
  against the report's name, not against that process.
- Every read still goes through `safefs`, which now has a second contract: the guard sees what it
  does. A test fails if production code outside `safefs` calls a file-system function directly.
- Directory permissions, a full disk and a failing sync surface as `write-failed` or
  `permission-denied` and leave the previous file in place.

## Alternatives Considered

- Open the target path directly with `O_NOFOLLOW`: not chosen, because it protects only the final
  component and a swapped parent still redirects the write.
- Compare targets with the scan's recorded source list only: not chosen, because a file the scan
  checked and found absent, or reached through a link, is not in the list under the path the user
  typed.
- Write in place: not chosen, because a failure would leave a half-written report where a good one
  was.
- Create missing folders: not chosen, because a typo would silently create a tree.

## References

- [ADR 0001](0001_failures_are_unknown_never_empty.md),
  [ADR 0005](0005_trust_follows_the_repository_root.md),
  [ADR 0011](0011_withhold_hash_shaped_plugin_values.md)
- [Privacy](../privacy.md)

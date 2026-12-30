# ADR: Read Instruction Files for Positions and Counts Only

## Date

2026-11-02

## Status

Accepted

## Context

Until phase 3C Abri never opened free-form text a user or a repository wrote: it read structured
configuration, and the names of skills, agents and commands. Hidden and direction-changing
characters in an instruction file, and a skill's shell commands, can only be found by reading the
file. Instruction files are untrusted: they can hold secrets, instructions aimed at an AI, and
links to files Abri must never open, such as an environment file.

## Decision

- Abri opens an instruction file, rule, skill, agent or command, an `@` import target inside its
  roots, and the managed `claudeMd` setting, reads it whole into memory within the 16 MiB limit,
  scans it, and drops the bytes. The scans keep only a code point class with its line and column,
  per-class counts, a shell-command marker's form with its line and column, a count of imports, and
  the fixed frontmatter fields of the specification. No body text, snippet, length or hash is kept,
  printed or logged. A file over 4 MiB is a fact (it is over what Claude Code loads at launch), not
  a size.
- Every read goes through a verified directory root. The file is first resolved to its link-free
  path without being opened; that path is compared with the credential locations (every `.env*`
  name, the well-known credential files, home credential files and anything inside a key store
  folder), so a link with an innocent name to a credential file or an environment file is never
  opened (`lstat` only). A file with more than one name on disk is unknown and not opened, because
  no path check can show that another name is a credential file. The file is looked up by its device
  and inode in a map of files already read, so a file reached by two names or two spellings is
  opened once, and only then opened without following a final link, with the opened file compared
  with the resolved one. A file that changed in between is refused.
- One scan serves every name a file is reached by. It covers all kinds of file, and each name keeps
  the parts its kind can declare, with hooks and servers attributed to that name's source. A file
  that could not be read is unknown, not empty.
- Walks are bounded: 10,000 files, 10,000 directories (so a loop of links ends in one unknown
  entry), 256 imports per file and 256 imported files per memory file, and the scanners run in
  time linear in the size of the file.
- Folders above the repository root are never opened or listed. Abri checks by `lstat` whether five
  names exist there (`CLAUDE.md`, `CLAUDE.local.md`, `AGENTS.md`, `.claude/CLAUDE.md`,
  `.claude/AGENTS.md`), because they decide whether `AGENTS.md` is read. The `.claude` folder is
  looked at first, and the two names inside it only if it is a real folder.
- Import targets are shown by path only when they resolve to an existing file inside the roots.
  Every other target is a structural label, and the written path, which is body text, is dropped.
- Frontmatter is parsed from the first block only, at most 64 KiB, and aliases, repeated keys,
  custom tags and deep nesting are refused. Hooks and servers in it go through the same reducers as
  settings (ADR 0002). Descriptions and every other value are discarded.
- Content identities and hashes of bodies are not computed. They wait for protected snapshots.

## Consequences

- The privacy boundary now includes reading user text, but only in memory and only to produce
  positions and counts. Canary tests plant a marker in every body, description, shell command,
  import target and the managed text, and check that none reaches a fact, finding, report or log.
- A swap between the resolving and the opening of a file can change which file of the same approved
  name is read inside the same verified root; the identity check refuses a different file in the
  common cases. The residual cannot reach outside the root or a credential location by name.
- A swap of `.claude` above the repository root between its check and the check of the names inside
  it can change which entry's existence is reported. Nothing there is opened or read.
- A project whose `.claude` folder is a link out of the root, or is deeper than eight levels, is
  reported unknown, not empty.

## Alternatives Considered

- Hash bodies for drift detection: not chosen for 3C; a body hash can help guess low-entropy text,
  so identities stay in the owner-only snapshot of phase 5.
- Single-file roots for parent instruction files: not chosen, as in ADR 0004, because they cannot
  vouch for the directory above the file.
- Open the folders above the repository root: not chosen, because the brief limits reading to the
  repository and the existence of the files is enough to decide the `AGENTS.md` condition.
- Keep the written path of every import: not chosen, because a path is text from the body.

## References

- [ADR 0002](0002_reduce_secret_values_at_the_parse_boundary.md),
  [ADR 0004](0004_open_managed_policy_through_a_verified_root.md),
  [ADR 0007](0007_check_credential_locations_by_lstat_only.md),
  [ADR 0011](0011_withhold_hash_shaped_plugin_values.md)
- [Privacy](../privacy.md)

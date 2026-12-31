# Rule pack changelog

The rule pack has its own semantic version (`VERSION`), stamped in every output. Each pull
request that changes a rule bumps it and adds an entry here.

## 0.14.0 (2026-12-31)

Findings of the source re-check of 2026-12-30 (FR-711). No verified version range changed.

- Codex hooks of type `mcp_tool` are told apart from command hooks: `CX-HOOK-001` v2 is retitled
  "A Codex hook runs by itself", and `CX-EXT-001` v2 lists that they call a tool of a connected MCP
  server. One that Codex skips (at `SessionEnd`, or with an empty server or tool) does not apply.
- `CX-EXT-001` v2 also lists an HTTP MCP server's `http_headers_helper`, a local command.
- `CX-SECRET-001` v2 reports a literal `oauth.client_secret` (in a plugin also `clientSecret`) and a
  credential written in `http_headers_helper`.
- Sources only: `CC-EXEC-001` v7, `CC-EXEC-002` v5, `CC-FILE-001` v6 and `CC-NET-001` v7 cite the
  split sandbox pages, as does `CC-GUARD-002` v3; `CC-EXEC-001`, `CC-GUARD-001` v3, `CC-GUARD-002`
  and `CC-GUARD-003` v3 name the renamed `dontAsk` heading; `CC-SECRET-001` v7 cites the moved
  manifest reference; `CX-INSTR-001` v2 names the renamed skills section.

## 0.13.1 (2026-12-30)

The version of a Homebrew cask or global npm install of Claude Code is now read (ADR 0022). No rule
changes what it decides.

- `CC-VER-001` v4: its limitation names the three mapped install layouts.

## 0.13.0 (2026-12-25)

Antigravity CLI support (spec v0.1-9). Claude Code and Codex rules are unchanged.

- New rules `AG-EXEC-001` to `003`, `AG-MODE-001`, `AG-EDIT-001`, `AG-EXFIL-001`, `AG-FILE-001`,
  `AG-NET-001`, `AG-HOOK-001`, `AG-EXT-001`, `AG-INSTR-001`, `AG-MCP-001`, `AG-MCP-002`,
  `AG-SECRET-001` and `AG-SUPPLY-001`, from the Antigravity documentation read on 2026-12-25 (CLI 1.5.30). Nothing was
  confirmed by running Antigravity.
- The change directions know Antigravity's tool permissions, modes and sandbox states, the area the
  file tools read, and an edit area of the folders that a rule names.

## 0.12.0 (2026-12-23)

Codex CLI support (spec v0.1-8). Claude Code rules are unchanged.

- New rules `CX-EXEC-001` to `003`, `CX-EXFIL-001`, `CX-FILE-001`, `CX-HOOK-001`, `CX-EXT-001`,
  `CX-INSTR-001`, `CX-MCP-001`, `CX-MCP-002`, `CX-NET-001`, `CX-SECRET-001` and `CX-SUPPLY-001`,
  checked against the documentation and the source of Codex 0.178.0 and 0.179.0.
- `CX-EXEC-003`, `CX-HOOK-001` and `CX-INSTR-001`, before release: no command rule is in force
  for certain beside a rule file that cannot be read or parsed; limitations for the hooks of a linked
  worktree and for agent files named by path.

## 0.11.0 (2026-11-15)

Phase 6c: rules right for Claude Code up to 2.1.325 before the release candidate (spec FR-6C01,
FR-6C02).

- From Claude Code 2.1.324 an unset `sandbox.autoAllowBashIfSandboxed` means the sandbox does not
  approve its commands (research P120); before 2.1.324 it does. A version newer than the verified
  range takes the 2.1.324 behaviour. With the version unknown, or the value of the wrong type, only
  the approval is undecided: the results that depend on it are worked out with it on and off, an
  answer both give stands, and a different answer is unknown (`sandbox-approval-unknown`). What the
  sandbox blocks stays decided; a wrong-typed value no longer makes the whole sandbox unknown.
- `CC-EXEC-002` v4: the technical and expert texts and a limitation state the 2.1.324 boundary.
- `CC-NET-001` v6: not reported, and not unknown, for a network route held to the sandbox's listed
  hosts while the approval is undecided, since no branch reaches every address; a limitation says so.
- Every source of every rule was read again on 2026-11-15 (phase 6c source review). No claim the
  rules rely on changed after 2.1.319 apart from the approval default, so the verified range of the
  23 versioned rules ends at 2.1.325 (was 2.1.319) and each of their versions goes up by one:
  `CC-DIR-001` v5, `CC-EDIT-001` v4, `CC-EXEC-001` v6, `CC-EXFIL-001` v8, `CC-EXT-001` v2,
  `CC-FILE-001` v5, `CC-GUARD-001` v2, `CC-GUARD-002` v2, `CC-GUARD-003` v2, `CC-HOOK-001` v7,
  `CC-INSTR-001` v5, `CC-MCP-001` v6, `CC-MODE-001` v5, `CC-MODE-002` v5, `CC-REPO-001` v6,
  `CC-REPO-002` v4, `CC-SECRET-001` v6, `CC-SKILL-001` v4, `CC-SKILL-002` v4, `CC-SUPPLY-001` v6,
  `CC-SUPPLY-002` v4; `CC-EXEC-002` and `CC-NET-001` moved above. `CC-VER-001` v3 checks against
  the new range.
- `CC-FILE-001`, `CC-EXEC-001`, `CC-GUARD-001` and `CC-GUARD-002` gain a limitation, and the
  "Boundaries found" note a clause: a mod can approve a call that a deny rule refuses where no
  managed policy applies (permissions page); Abri does not read mods.
- Source labels follow renamed sections: `CC-VER-001`, `CC-SUPPLY-001`, `CC-EXT-001`.
- The shell fact gains `approval` (`yes`, `no`, `unknown`), neutral in `abri diff`, so the first
  diff after upgrading from 0.10.0 lists each shell fact as a neutral change.

## 0.10.0 (2026-11-13)

Phase 6b: missing guardrails and the blast-radius review (spec FR-6B03 to FR-6B12).

- Four new rules. `CC-GUARD-001` (high): no deny rule or sandbox blocks every route to a credential, so only
  a prompt or the automatic reviewer stands in the way, or, where auto mode may be available, a
  file read runs without a prompt (the two-part text). `CC-GUARD-002` (medium): commands run
  outside a sandbox with only a prompt or an automatic review to stop them. `CC-GUARD-003`
  (medium): no deny rule is set in any file that applies. `CC-EXT-001` (info): the enabled MCP
  servers, hooks, plugins, skills, agents and commands that the configuration shows can start a
  program, run a command, reach a remote endpoint, send an event, bring hooks or servers, or
  pre-approve tools. The guardrail rules never report what `CC-FILE-001`, `CC-EXEC-001`,
  `CC-EXEC-002` or `CC-MODE-002` report, and evidence is `inferred` at most.
- `CC-FILE-001` v4: its unknown condition leaves out the case that only auto availability
  decides (`standsInWay` `maybe-open`), which `CC-GUARD-001` now reports.
- The blast-radius review: every rule's impact and simple text was read against "if the agent or
  something it runs is compromised, deceived or wrong, what could it reach". Seven texts changed
  and their versions went up: `CC-DIR-001` v4, `CC-EXFIL-001` v7, `CC-FILE-001` v4,
  `CC-HOOK-001` v6, `CC-INSTR-001` v4, `CC-MODE-002` v4, `CC-NET-001` v5. The record is the phase
  6b rule review.
- New facts: `guardrail.state`, `guardrail.deny` and `extension.capability` (derived), and new
  attributes on the permission mode (`promptsRefused`, `planReview`, `agentPresent`) and on the
  credential facts (`routeTools`, `routeReaders`, `routeCommands`, `standsInWay`, `blockedBy`).
  Two settings keys are read: `permissions.denyInsteadOfPrompting` (user and managed) and
  `useAutoModeDuringPlan` (user, local and managed). A finding source may say it rests on a key's
  absence (`absent`: not set, empty, file not found). The rule schema gains `context_kinds` and
  `evidence_at_most`; the scan schema gains the `boundaries` member of a context, the `absent`
  member of a source and the three fact kinds, all optional or additive, so the schemas stay major
  version 2.
- The first diff after upgrading from 0.9.0 lists each permission-mode and credential fact as a
  changed fact and one added fact of each new kind per context, all neutral: none is called
  wider, narrower or unknown. A later change in the deny count is not classified and reads as
  unknown.
- Known limit: a later change of `promptsRefused` or `planReview` (prompts turned into refusals, or the
  automatic review in plan mode switched off) is neutral in `abri diff`; it is not called wider or
  narrower.
- Pinned `CLAUDE_CONFIG_DIR` homes: the trust record is the `.claude.json` inside the home, now
  documented (research P114, P115); no result changed.

## 0.9.0 (2026-11-10)

- Every source of every rule was read again on 2026-11-10 (phase 6a rule review); the pages
  name Claude Code versions up to 2.1.319, and no rule's claim changed after 2.1.307.
- The verified range of the 19 versioned rules ends at 2.1.319 (was 2.1.307), so each of their
  versions goes up by one: `CC-DIR-001` v2, `CC-EDIT-001` v2, `CC-EXEC-001` v4, `CC-EXEC-002` v2,
  `CC-EXFIL-001` v5, `CC-FILE-001` v2, `CC-HOOK-001` v4, `CC-INSTR-001` v2, `CC-MCP-001` v4,
  `CC-MODE-001` v3, `CC-MODE-002` v2, `CC-NET-001` v3, `CC-REPO-001` v4, `CC-REPO-002` v2,
  `CC-SECRET-001` v4, `CC-SKILL-001` v2, `CC-SKILL-002` v2, `CC-SUPPLY-001` v4, `CC-SUPPLY-002` v2.
  A plugin's update mode is decided up to 2.1.319 as well.
- `CC-EDIT-001`: a new limitation names `permissions.blockWritesOutsideWorkingDirectories`
  (Claude Code 2.1.314), which Abri does not read; the source label follows the renamed section
  "`Write(path)`, `Glob(path)`, and `Grep(path)` rules don't match", and the expert text names Grep.
- `CC-REPO-002` and `CC-SUPPLY-001`: the simple explanation is rewritten in plainer words.
- `CC-INSTR-001`: a hidden character that a double-quoted front matter value spells as a YAML
  escape (`"\u202e..."`) now counts, at the value's line and column, since every YAML reader
  decodes it; ordinary escapes, single-quoted text and emoji sequences do not. New fixtures
  `instr-frontmatter-escape` and `instr-frontmatter-escape-ordinary`. The rule's version is the
  v2 of this pack.
- `CC-SCOPE-001` and `CC-VER-001` have no version range: only their review dates move.
- Phase 6a, grouped findings (spec FR-616 to FR-619): a rule that reports per fact now gives one
  finding for each context, outcome and reason with an item per fact, named by a new `item` label
  and detail; the group-level texts are written once. Every rule gains an `impact`, a plain
  sentence on what could happen. The rule schema is `rule-2` (`impact` required, `item` required
  with `subject_kind`), and the scan, snapshot and change-report schemas are major 2; a snapshot of
  major 1 is not compared. Every rule's version goes up by one again (`CC-EXEC-001` v5,
  `CC-REPO-001` v5 and so on), the pack staying 0.9.0.

## 0.8.0 (2026-11-04)

- New data file `data/change-directions.yaml`: what adding, removing or changing a fact means for
  the change report (`widened`, `narrowed`, `neutral`, `unknown`). It covers adding and removing
  for MCP servers, hooks, plugins, marketplaces, package runners, exfiltration paths, additional
  folders and credential literals, and the orderings of the attributes of the permission mode,
  shell, file edit, file read, network, credential location and sandbox facts. Anything it does not
  list is `unknown` ("not classified"). A malformed table stops Abri from starting.
- No rule changes what it decides, so no rule version changes.

## 0.7.0 (2026-11-02)

- `CC-MCP-001`, `CC-SECRET-001` and `CC-MODE-002`: source labels only. The documentation renamed or
  removed three sections ("Choose the right transport" is now "Installing MCP servers",
  "Environment variable expansion in .mcp.json files" is now "Environment variable expansion in
  `.mcp.json`", and "Eliminate prompts with auto mode" is now "Eliminate permission prompts with
  auto mode"). The sources are reviewed again on 2026-11-02. No rule changes what it decides, so no
  rule version changes.
- Scan-wide: reports now carry the rule catalogue with these sources, so the HTML report can link
  each finding to the documentation it cites. A project whose `.git` is a file (a worktree or a
  submodule) is assessed up to the folder holding it; what may live in the main checkout is
  reported as not decided with the reason `gitfile-main-checkout` (ADR 0015).

## 0.6.0 (2026-11-02)

- `CC-INSTR-001` v1 (new): hidden or direction-changing characters in an instruction file, rule,
  skill, agent, command or the managed `claudeMd` text. Reported per file with the class, line
  and column of each, never the text. Tabs, line breaks, an initial byte order mark and the
  person-joiner-laptop emoji sequence are not reported; a joiner in a script, a Persian half-space
  and a direction mark are unknown, not harmless.
- `CC-SKILL-001` v1 (new): a skill or command from a repository, or from a plugin installed for a
  project, pre-approves tools with `allowed-tools`, whatever the folder's trust. A managed lock on
  permission rules removes the effect from 2.1.282; below that it is unknown.
- `CC-SKILL-002` v1 (new): a skill or command body runs shell commands when invoked (a command
  in backticks after an exclamation mark, or a fenced block opened with one). Skills synced from
  claude.ai never run them locally; a managed-directory skill is not affected by
  `disableSkillShellExecution`. The pattern in ordinary code is unknown.
- `CC-HOOK-001` v3, `CC-MCP-001` v3, `CC-SUPPLY-001` v3, `CC-SECRET-001` v3, `CC-REPO-001` v3 and
  `CC-EXFIL-001` v4: hooks and servers declared in the front matter of skills, commands and
  agents are assessed with the same rules, with their scope shown as `frontmatter`. Subject
  identities include the declaring file, so findings can have new IDs.
- Scan-wide: the standing limitation now names plugin sources and component forms still not
  assessed. Instruction files are opened once to scan for positions and counts (ADR 0013).

## 0.5.0 (2026-10-30)

- `CC-SUPPLY-002` v1 (new): an enabled plugin whose marketplace updates automatically, per plugin,
  from the recorded `autoUpdate` value or the official-on and third-party-off defaults. A settings
  override of the record, a plugin update variable, a command, headers-helper or seed exception, an
  unknown client version and an unknown origin are unknown, not on or off.
- `CC-REPO-001` v2: a plugin installed for a project is never asserted to be repository code in a
  headless session; it can only be unknown. `CC-REPO-002` v1 is unchanged: it concerns project
  `.mcp.json` servers, and a plugin server has scope `plugin`.
- `CC-SUPPLY-001` v2, `CC-MCP-001` v2 and `CC-HOOK-001` v2: the hooks and MCP servers of an enabled
  plugin, read from its manifest or default files inside the plugin location, are assessed with the
  same rules. A plugin with more than one definition source is unknown.
- `CC-SECRET-001` v2: plugin hooks and servers, a declared default of a credential-like or
  sensitive option, and a stored `pluginConfigs` value for a credential-like or sensitive option.
  A reference (`${user_config.KEY}`) is not a literal; an absent stored value is not reported.
- `CC-EXFIL-001` v3: the data paths of plugin hooks join the same-context sensitive categories.
- `CC-NET-001` v2 is unchanged: a fixed plugin route does not widen open-ended network access.
- Scan-wide: the standing "plugin and frontmatter extensions are not assessed" limitation names
  only what is still not assessed. Plugin policy, version and update behaviour without an
  established in-range basis is unknown (see the 3B specification).
- Data: `plugin-update-variables.yaml`, separate from the agent update variables.

## 0.4.0 (2026-10-29)

- `CC-REPO-001`, `CC-REPO-002`, `CC-MCP-001`, `CC-HOOK-001`, `CC-SECRET-001` and
  `CC-SUPPLY-001` v1: assess repository extensions, MCP transport, hooks, credential forms and
  changing package references.
- `CC-NET-001` v2: continue to assess unrestricted shell and web access independently of fixed
  extension destinations.
- `CC-EXFIL-001` v2: join each same-context sensitive category and eligible outbound route;
  subject-specific findings can have new IDs.
- Data: package-runner names are separate from shell-capability launchers.

## 0.3.0 (2026-10-28)

- `CC-EXEC-002` v1 (new): any command runs without asking, inside the sandbox.
- `CC-EDIT-001` v1 (new): Claude Code changes files without asking.
- `CC-DIR-001` v1 (new): your home folder or the whole disk is an extra folder.
- `CC-FILE-001` v1 (new): Claude Code can read your keys and credentials without asking.
- `CC-NET-001` v1 (new): Claude Code can contact any internet address without asking.
- `CC-EXFIL-001` v1 (new): Claude Code could read secrets and send them out (critical); any route
  out that needs no prompt counts, including a list of allowed hosts.
- `CC-EXEC-001` v3: excluded when the sandbox confines every command (`CC-EXEC-002` reports that
  case); the unknown reason `sandbox-not-assessed` no longer arises.
- Data: the credential locations checked from metadata (`sensitive-locations.yaml`) and the
  file-reading commands a Read deny rule covers (`file-readers.yaml`).

## 0.2.0 (2026-10-27)

- `CC-MODE-002` v1 (new): a classifier, not you, approves actions (a configured `auto` mode).
- `CC-VER-001` v1 (new): Claude Code's version is outside what Abri has checked.
- `CC-SCOPE-001` v1 (new): some projects or configuration homes were not assessed.
- `CC-EXEC-001` v2: managed settings and workspace trust now decide the result; the verified
  range ends at 2.1.307; the unknown reasons `trust-not-assessed`, `managed-settings-not-assessed`
  and `version-unknown` (when a version is found) no longer arise.
- `CC-MODE-001` v2: a managed `defaultMode`, `disableBypassPermissionsMode` and
  `allowManagedPermissionRulesOnly` are honoured; the verified range ends at 2.1.307.
- Data: update-control variables (`DISABLE_AUTOUPDATER`, `DISABLE_UPDATES`).

## 0.1.0 (2026-10-26)

- `CC-EXEC-001` v1: Claude Code may run arbitrary commands without asking.
- `CC-MODE-001` v1: Claude Code skips most permission checks.
- Data: launcher list (research R4 with the package-manager run commands), credential-name
  patterns (research R15), feature-flag variables (V0.1-1 spec FR-104).

# Claude Code scan

`abri scan` tells a Claude Code user, in plain words in the terminal (and, on request, in a JSON or HTML file), what Claude Code may do
without asking: run arbitrary shell commands, skip most permission checks, change files, read
folders beyond the project, contact internet addresses, and read SSH keys, cloud credentials and
`.env` files, and whether it could read a credential and send it out in the same session. It also
says what only a prompt, or Claude Code's automatic reviewer, stands in front of (a missing
guardrail), lists the boundaries it found, and lists what the enabled extensions can do. It
answers separately for interactive sessions and for `claude -p` runs, for the user's account and
for each named project, following managed policy, workspace trust, the sandbox and Claude Code's
own precedence rules. It reports the Claude Code version it assessed, how the install updates, and
the configured MCP servers and hooks, the installed plugins and marketplaces with the versions and update modes it can establish offline (the latest published versions only with
[`--check-latest`](../../privacy.md#latest-version-check)), possible credential literals and changing package launchers,
the instruction files, skills, agents and commands that apply, hidden characters in them, tools a repository's skill approves for itself and shell commands a skill runs,
and the projects and configuration homes it did not assess. Each scan is compared with the last one of the same homes and projects, and `abri diff` compares the two newest saved scans. It runs on macOS only.

```text
abri scan [--project DIR]... [--config-dir DIR]... [--versions] [--json PATH|-] [--html PATH]
          [--no-snapshot] [--debug]
abri diff [--project DIR]... [--config-dir DIR]... [--json PATH|-] [--html PATH] [--debug]
abri version
```

| Flag | Meaning |
| --- | --- |
| `--project DIR` | A project whose `.claude/settings.json` and local settings file are read. Repeatable. |
| `--config-dir DIR` | A Claude Code configuration home to assess. Repeatable. |
| `--versions` | Adds the declared components of each plugin and their version states. Changes nothing else in the facts or findings. |
| `--json PATH` or `--json -` | Writes the JSON report to a file, or to standard output with `-`. At most once. See [JSON and HTML reports](#json-and-html-reports). |
| `--html PATH` | Writes the HTML report to a file. At most once, never to standard output. |
| `--no-snapshot` | Does not read or write the snapshot store: the scan is not compared and nothing is saved. |
| `--debug` | Adds diagnostics on standard error. No diagnostic contains an inspected value. |

`abri diff` takes the same `--project`, `--config-dir`, `--json`, `--html` and `--debug` flags. It
reads only the state directory and the metadata of the named paths, opens no Claude Code file and
saves nothing.

`ABRI_STATE_DIR` names the folder that holds the snapshots (an absolute path; an empty or relative
value is a usage error). Without it the folder is `~/Library/Application Support/abri`.

| Exit status | Meaning |
| --- | --- |
| 0 | The scan completed, including when some inputs were unreadable (they are reported as unknown). |
| 1 | The scan could not run (the rule pack failed to load, or the platform is unsupported), or a requested report file was refused or could not be written. A failed output also means no snapshot is saved. |
| 2 | Usage error. |
| 3 | The scan completed but an agent or a rule failed, so part of the result is unassessed; or the snapshot could not be saved or the state directory was refused. Exit 1 takes precedence. |

Colour is used only when standard output is a terminal and `NO_COLOR` is unset.

## What is read

For each assessed configuration home: `settings.json`, the server-managed cache
`remote-settings.json` and the state file (`~/.claude.json` for the default home,
`<home>/.claude.json` for any other). For each named project: `.claude/settings.json` and
`.claude/settings.local.json`, the named project's `.mcp.json`, and inside a git repository the local file at the repository root.
Once per scan: `managed-settings.json` and the files of `managed-settings.d/` in the managed
directory, plus `managed-mcp.json` through the verified managed root. Nothing else in these directories is opened. Four things are checked from metadata
only: the `.git` entry of the project and each of its parents, the macOS managed-preferences file,
the `claude` program on the search path (`lstat`, and one `readlink` of the program itself), and
the fixed list of [credential locations](#credential-locations) (`lstat` only).

For each assessed home, the two plugin record files and each recorded installation inside `<home>/plugins`
(see [Plugins and marketplaces](#plugins-and-marketplaces)).

Instruction files are opened once each, in memory, and only to scan them (see
[Instruction files](#instruction-files-and-hidden-characters)). Five fixed names in each folder
above a repository root are checked from metadata only.

From a settings file Abri keeps `permissions.defaultMode`, `permissions.allow`,
`permissions.ask`, `permissions.deny`, `permissions.disableBypassPermissionsMode`,
`permissions.additionalDirectories`, `permissions.blockReadsOutsideWorkingDirectories`,
`disableAutoMode` (top level or under `permissions`), `skipDangerousModePermissionPrompt`,
`permissions.denyInsteadOfPrompting` (user and managed files only) and `useAutoModeDuringPlan`
(user, local and managed files only), the
[sandbox keys](#sandbox), `autoUpdatesChannel` and the `env` block. Of a
`sandbox.credentials.files` entry it keeps only the path and the mode. From managed documents it
also keeps `allowManagedPermissionRulesOnly` and `managedSourcesBehavior`. Values that may be
secrets are reduced to a form, and so are the secret-bearing parts of sandbox entries, extra
folders and rule specifiers; see [privacy.md](../../privacy.md). Of the `env` block, one fact
beyond the names and forms is kept: whether `DISABLE_AUTOUPDATER` or `DISABLE_UPDATES` is exactly
`1`. A key of the wrong type is unknown for that key (`malformed`).

From the state file Abri keeps the project paths and trust flags, reduced user MCP definitions,
the selected projects' reduced local MCP definitions and approval lists, and the connector-use
marker. It skips other projects' extension data and unrelated values as it reads.

## MCP servers and hooks

Abri inventories settings and managed hooks and MCP servers from user, selected-project, local
and managed configuration. It resolves whole-server precedence by name, project approval and
rejection, managed restrictions, hook disablement and supported handler policy separately for
each context. Project configuration can apply in a headless session without an interactive trust
prompt; explicit rejections and applicable managed restrictions still count. A missing state file,
unsupported version or undecidable source remains unknown. Conditional hook invocation remains
conditional even when the handler applies.

The managed MCP lock may come from any admin source. Managed server policy and the exclusive
managed MCP file depend on the Claude Code version; when the needed version or source cannot be
established, the result is unknown. A managed profile's contents are not read.

| Configuration | What Abri uses |
| --- | --- |
| `mcpServers`, `managedMcpServers` | Reduced server definitions from the applicable state, project and managed sources. |
| `enableAllProjectMcpServers`, `enabledMcpjsonServers`, `disabledMcpjsonServers` | Project-server approval and rejection, subject to session and trust. |
| `allowManagedMcpServersOnly`, `allowedMcpServers`, `deniedMcpServers` | Managed lock and server allow and deny policy. |
| `hooks`, `disableAllHooks`, `allowManagedHooksOnly`, `allowedHttpHookUrls` | Hook definitions, disablement and managed or HTTP destination policy. |

These are Claude Code configuration keys, not Abri settings. An absent key, a malformed value
and an unreadable source can have different effects; the report carries the relevant evidence.

MCP transports and HTTP hook destinations retain the scheme, host and port, but not URL paths,
query values, fragments or user-info. Loopback destinations are excluded from external-route
findings. An HTTP hook to a DNS hostname remains unknown because Abri does not resolve DNS. A
remote MCP endpoint by itself is not evidence that credential data flows to it. An MCP-tool hook
with an indeterminate data path is unknown; local stdio server internals are not assessed.

Launcher analysis recognises supported package runner forms. Mutable tags and ranges can produce
a finding; a container image is fixed only when it has a digest. Unsupported forms and compound
shell commands are unknown. Abri does not run a launcher or inspect package-runner stores.

```mermaid
flowchart LR
    config["Selected configuration"] --> reduce["Reduce extension fields"]
    reduce --> contexts["Resolve each session context"]
    contexts --> inventory["MCP and hook inventory"]
    contexts --> routes["Fixed extension routes"]
    routes --> join["Join supported paths with sensitive reach"]
    join --> findings["Findings and unknowns"]
```

## Plugins and marketplaces

Abri lists the plugins and marketplaces of each assessed home and named project, and assesses the
hooks and MCP servers that supported plugins provide with the same rules as other extensions. It
reads records and declarations; it does not infer what a running session loaded, and it never
runs, installs or fetches a plugin.

| Input | What Abri uses |
| --- | --- |
| `<home>/plugins/installed_plugins.json` | Each installation record: plugin and marketplace names, scope, version, whether a commit is recorded (never its value) and the installation directory. A record for a project that was not named contributes only that project's path to the list of projects not assessed. |
| `<home>/plugins/known_marketplaces.json` | Each marketplace: source kind, `owner/name` or host, `autoUpdate`, and any command, headers-helper or seed exception. |
| `<install>/.claude-plugin/plugin.json` and the default component files | The manifest version, `userConfig` declarations, and the names of skills, agents, commands, language servers and monitors. Component bodies are never opened. |
| `enabledPlugins`, `extraKnownMarketplaces` (or `additionalMarketplaces`), `pluginConfigs` | Enablement, declared marketplaces and the form of stored option values. |
| Managed policy keys | `strictKnownMarketplaces` (or `allowedMarketplaces`), `blockedMarketplaces`, `syncClaudeAiPlugins`, `disableSideloadFlags`, `disableCommandPluginSources`, `strictPluginOnlyCustomization` and `allowManagedHooksOnly`. |

**Boundary.** Every read is inside the home's plugin root. Each installation is opened as a
verified root of its own, with no link followed, at most eight directory levels and the usual file,
entry and JSON limits. An installation path that is relative, equal to the root or outside it is
unknown (`outside-scope`), as is a link. When `CLAUDE_CODE_PLUGIN_CACHE_DIR` is set in the supplied
environment, or in managed, user or any named project's settings (whatever that project's trust),
Abri opens neither the override nor the default plugin files, for every assessed home. The
recorded inventory is then unknown (`plugin-cache-override`) while settings declarations are still
reported ([ADR 0012](../../adr/0012_never_open_a_plugin_cache_override.md)).

**Enablement.** Managed entries come first, then local, shared and user settings, with project
entries counted only where workspace trust says they apply. A plugin that is enabled but not
installed, an unreadable managed tier, a withheld name and a marketplace allowlist or blocklist
(whose effect on installed plugins has no established boundary in the verified range) each leave
the plugin unknown, never blocked. An installed plugin that no source enables is not applied.
Managed `strictPluginOnlyCustomization` makes unmanaged settings hooks and servers that apply
unknown.

**Hooks and MCP servers.** A plugin's hooks and servers are read from its manifest or its default
files, through the same reducers as settings. Their scope is `plugin`; the installation scope is a
separate attribute. A plugin that supplies definitions from more than one place is unknown. A
hook of a plugin that managed `enabledPlugins` force-enables is exempt from
`allowManagedHooksOnly`; a user-enabled one is not. A plugin server is compared with other
servers by command or endpoint, not by name; the same command and arguments make it a duplicate,
and the same host alone is unknown because URL paths are not kept. A plugin installed for a
project is never reported by `CC-REPO-002`, and for `CC-REPO-001` it can only be unknown; the scan
states that approvals of project plugin servers are not read.

**Sensitive options.** A `${user_config.KEY}` reference in a plugin definition is a reference, not a
literal. A stored `pluginConfigs` value, or a declared default, for an option that is credential-
named or declared `sensitive` is a possible literal (`CC-SECRET-001`); a reference or an empty value
is not. An absent stored value yields nothing, and the secure store is never read.

**Versions.** Each plugin, marketplace, MCP server and declared component has a version record
with a state and its sources. The manifest version comes first, then the marketplace entry; the
installation record is inferred evidence of what was installed. Every source is cited, and
disagreeing sources are shown together. A hash-shaped value, or a recorded commit that would stand
in for a version, is `withheld (identity)`; a git or archive source with no version is `not
computed until protected snapshots`; a malformed higher-priority field leaves the result unknown.
A skill, agent, command, language server or monitor has an `unknown` record with its reason. An
exact package reference in an `npx`, `uvx` or `pipx` launch command is configured evidence; the
installed version is always unknown (`store-layout-unverified`) because the runner's store is never
opened.

**Updates.** One update fact per plugin combines the plugin's applicability with its marketplace's
`autoUpdate` value, or the default for its origin: on for a marketplace recorded from
`anthropics/claude-plugins-official`, off for another known origin (a name alone proves nothing).
A settings declaration with `autoUpdate`, `FORCE_AUTOUPDATE_PLUGINS`, a disable variable that
could turn an update off, a command, headers-helper or seed exception, an unknown or out-of-range
client version and an unknown origin are unknown. Variables set in project settings or the shell
are not read, and the result states that. `CC-SUPPLY-002` reports an enabled plugin whose
marketplace updates; it describes configured potential, never an observed or future update.

**Identity values.** In versions, paths, source descriptors, names, keys and labels, every run of
seven or more hexadecimal characters is replaced by `<identity>`, and a commit SHA is never
kept ([ADR 0011](../../adr/0011_withhold_hash_shaped_plugin_values.md)). Records with equal
protected labels stay separate by their position in the file. A label that was replaced is never
used to join a plugin to a marketplace, entry, option or declaration; that join is unknown.

Hostnames, hook types, transports and launch commands of plugin hooks and servers keep the
existing handling and are not checked for hash-shaped values.

## Instruction files and hidden characters

The report lists the files that give Claude Code instructions, with where each comes from, when
Claude Code loads it and whether it applies in the context:

- Memory files: `CLAUDE.md`, `CLAUDE.local.md`, `.claude/CLAUDE.md` and `AGENTS.md`, in the
  managed directory, the user's home, the project and each parent folder up to the repository root.
  The managed `claudeMd` setting counts as a managed memory file.
- Rules (`.claude/rules`), skills, agents and commands, in the same places and in each enabled
  plugin. Skills synced from claude.ai are listed and depend on the account.

Each line gives the origin, the kind, the load phase (at startup, when invoked, or only for files
matching its paths) and the result: loaded, not loaded or unknown, with the reason. Unknown is
never shown as loaded or as safe.

**Applicability.** `AGENTS.md` is read from 2.1.277. Before 2.1.281 which sessions read it is not
decided from files (unknown); from 2.1.281 it follows the Project instructions option
(`instructionFiles`, under the built-in plugin's id in user or managed settings; a project file
that sets it is ignored and said so) and, by default, is read only when no `CLAUDE.md` counts. A
`claudeMdExcludes` setting makes every file it could cover unknown, because patterns are not
matched. A file over 4 MiB is unknown. A skill, agent or command whose name Claude Code refuses,
an agent without a name or description, a plugin that is not enabled and a policy that allows only
plugin-provided customisation each give their own result. A file that could not be read is unknown.
Names of the five instruction files in folders above the repository root are checked with `lstat`;
the folders are never opened or listed.

**Git worktrees and submodules.** When the nearest `.git` is a file, discovery of instruction files,
skills, agents, commands and the `AGENTS.md` condition stops at the folder that holds it. Abri never
opens the file or follows its `gitdir` (see
[ADR 0015](../../adr/0015_bound_discovery_at_a_git_file.md)). For each of skills, agents and
commands that the project and its parent folders up to the bound do not provide, one entry says they
may come from the main checkout (`gitfile-main-checkout`, "main-checkout-read-through"). Trust, the
local settings file and the project's `.mcp.json` with its approvals are unknown with the same
reason, and the `.mcp.json` is not read.

**Imports.** An `@path` import in a memory file is followed inside the project, its parent
folders (the files directly in them), the assessed homes and the managed directory, to four hops;
a fifth is inspected and reported as not loaded, and a deeper one is not opened. An import outside
the project is shown beside the user's recorded approval (`hasClaudeMdExternalIncludesApproved`),
which never changes what Abri opens. Targets that are credential files, `.env` files or paths
outside the roots are never opened. A path is printed only for a target that exists inside the
roots; any other target is described, not named.

**Front matter.** Skills, commands, agents and rules are read for a fixed set of fields. Hooks in a
skill, command or agent, and the servers an agent defines, are assessed with the rules for settings
hooks and servers, with the scope `frontmatter`. A project agent's hooks and servers apply only
when the exact repository folder is trusted and never in `claude -p`; a plugin agent's are ignored
by Claude Code and are listed as ignored. Each skill source registers at most 1,024 hooks with
16,384 matcher characters from 2.1.304; a source over either limit is unknown. `allowManagedHooksOnly`
blocks agent hooks and makes skill and command hooks unknown. A block that uses aliases, repeated
keys, custom tags, deep nesting or more than 64 KiB is reported as unknown (`frontmatter-rejected`),
never as empty.

**Hidden characters (`CC-INSTR-001`).** Each file is scanned for control, direction-changing,
invisible and tag characters. A finding names the file, the class and the line and column of each
(the first twenty, then a count). Tabs, line breaks, a leading byte order mark and the
documented emoji sequence of a person, a joiner and a laptop are not reported. A joiner in a
script, the Persian half-space and a direction mark are unknown, not harmless, because Abri does
not recognise their use as ordinary. The text itself is never kept.

**Skills that approve tools or run commands.**

- `CC-SKILL-001`: a skill or command from a repository, or from a plugin installed for a project,
  lists `allowed-tools`. Trust of the folder does not gate this. The finding says how wide the
  grant is (any command, broad groups, specific commands, file edits, web access, other tools).
  `allowManagedPermissionRulesOnly` removes the effect from 2.1.282; below that it is unknown.
  Grants in the user's or managed files and in synced skills are listed and not reported.
- `CC-SKILL-002`: a skill or command body contains `` !`command` `` or a fenced block opened
  with `` ```! ``. The finding gives the form, line and column and the count, never the command.
  `disableSkillShellExecution` (managed `true` wins; a managed `false` beats a lower `true`) stops
  it, except for a skill in the managed directory; synced skills never run commands locally. The
  same pattern inside an ordinary fenced block or a multi-backtick code span is unknown.

**Reading limits.** Bodies are read within the 16 MiB file limit and dropped after the scan; only
positions, counts and the fixed front matter fields are kept. A file with more than one name on
disk is unknown and not opened, a file that changed while being read is unknown, and a repository
whose root cannot be decided (a link as `.git`, an entry that cannot be checked, or a search that reaches the limit) leaves settings that could set
`claudeMdExcludes` undecided, so its instruction files read as unknown. See
[ADR 0013](../../adr/0013_read_instruction_files_for_positions_and_counts_only.md).

## Managed settings

The managed tier is decided per configuration home, because the server-managed cache belongs to
the home. Claude Code ranks the server-managed cache, then the macOS configuration profile, then
the files; the highest source that carries a policy supplies it (`first-wins`). A source carries a
policy when it has a top-level key with a non-null value other than `managedSourcesBehavior` and
`wslInheritsWindowsSettings`; an empty file is not a policy source.

| Supplier | Behaviour |
| --- | --- |
| Server-managed cache | Supplies the policy. The files and the profile are listed as lower sources and contribute only `env`: the files' variables fill those the cache leaves unset. A cache whose top level holds no key Abri reads and at least one object is unrecognised and unknown (`managed-cache-unrecognised`). |
| macOS configuration profile | Its content is not read. A present profile with no cache policy makes the tier unknown (`managed-profile-not-interpreted`). |
| Files | `managed-settings.json`, then the files of `managed-settings.d/` in byte order of their names, are merged as one document: objects recursively, lists concatenated with a later duplicate dropped, a later scalar replacing an earlier one, `null` removing what earlier documents set. A key whose values differ in kind between documents is unknown (`managed-type-conflict`). |

For general managed settings, `managedSourcesBehavior: merge` is not modelled
(`managed-merge-not-modelled`); MCP and hook policy use their separate source and merge logic.
Any other value except `first-wins` is invalid (`managed-behaviour-invalid`). These cases can make
the affected result unknown. A
managed file that cannot be parsed makes the tier unknown (`malformed`) with the limitation that
Claude Code refuses to start. When the files supply the policy, a file that is unreadable, over a
limit or outside the managed directory also makes the tier unknown; when the cache supplies it,
such a file makes only the merged `env` unknown, with a limitation.

The managed directory is opened through a verified root (see
[ADR 0004](../../adr/0004_open_managed_policy_through_a_verified_root.md)): a link inside it is
followed, one that leaves it, or a link in the path of the directory, is outside the scope. It
holds at most 10,000 entries, documents nest at most 32 levels, and all documents together are
read up to 64 MiB.

Four sandbox keys are read from every managed source, whichever supplies the policy:
`sandbox.network.allowManagedDomainsOnly`, `sandbox.filesystem.allowManagedReadPathsOnly`,
`sandbox.filesystem.disabled` and `sandbox.network.strictAllowlist` (see
[ADR 0009](../../adr/0009_read_managed_lock_keys_from_every_admin_source.md)). A `true` in any
source turns the lock on; while the domain or the read-path lock is on, the list it locks is the
union of that list across the managed sources. A value of the wrong type, or a present
configuration profile, makes a lock that no source turns on unknown, and with it every result the
lock could change. So a configuration profile makes the sandbox results unknown even when the
server-managed cache supplies the policy. A managed sandbox key of the wrong type outside
`credentials` makes every managed sandbox key outside `credentials` unknown, because older Claude
Code versions drop the whole block for one invalid field.

Precedence for every kept key is managed, then project local, then project shared, then user:
scalars from the highest scope that sets them, lists combined, permission rules judged deny, ask,
allow across scopes. `allowManagedPermissionRulesOnly: true` in the managed supplier drops the
permission rules of the other scopes; they stay listed as ignored. A value of the wrong type
makes those scopes' rules unknown instead, because the rules count only if the flag is false.
Every finding names each file that contributes and marks the one that decides.

## Workspace trust

Claude Code applies a project's shared allow rules only after the folder is trusted, and `claude
-p` never shows the dialog. Abri decides trust from the state file by metadata checks only (see
[ADR 0005](../../adr/0005_trust_follows_the_repository_root.md)):

1. The trust key is the git repository root: the nearest ancestor of the project (at most 64
   levels, up to the platform root) whose `.git` is a directory. Without a repository the key is
   the project folder. A `.git` that is a regular file (a git worktree, a submodule or a
   repository with a separate git directory) gives an unknown trust with the reason
   `gitfile-main-checkout`: Abri never opens the file, so it cannot tell which, and a worktree may
   keep its trust in its main checkout. A `.git` that is a link or anything else, an entry that
   cannot be checked, or a search that reaches the limit gives an unknown trust
   (`repository-root-unknown`).
2. A key that is the home directory or one of its ancestors is held for one session only and is
   unknown (`trust-not-persisted`). Trust recorded for a parent or a child folder does not apply.
3. The key is looked up as the canonical path and as the path was named. A flag of `true` at
   either is `trusted`. The state file of a home other than the default one is the `.claude.json`
   inside that home, as the Claude Code documentation names it, so a project with no entry there is
   `not trusted`, as with the default home. A state-file key equal to one only when case is ignored, or a path with a
   non-ASCII character, is unknown (`trust-key-ambiguous`). Otherwise the project is `not
   trusted`. A missing state file is unknown (`state-file-not-found`), never untrusted, and so
   is one that is unreadable, malformed or over a limit.

In an interactive session a trusted project's shared allow rules apply; for a project that is not
trusted they are listed as waiting for trust, a known result; with an unknown trust, results they
could change are unknown. In a `claude -p` run they never apply.

## Local settings file

Inside a git repository Claude Code keeps the local settings file at the repository root,
`<root>/.claude/settings.local.json`; a file left in the project folder by an earlier version is
read as well, and where both set a scalar the root's value applies while permission rules from
both count. The file stays with the project when there is no repository, when the root is the
project or the home directory, or when the root, its `.git` or its `.claude` is not owned by the
user. When the repository root is unknown, the local settings are unknown. The root's `.claude`
directory is opened as a verified root; a `.claude` that is a symbolic link is not followed.

A local file's allow rules apply in a trusted interactive session. Otherwise whether git tracks
the file decides, which Abri cannot see, and the result is unknown (`local-file-tracking-unknown`).
A project `.claude` directory that is a symbolic link makes its local file repository-supplied, so
it follows the shared-file rules above.

## Configuration homes

Abri assesses the home Claude Code would use: the `CLAUDE_CONFIG_DIR` environment variable, else
`~/.claude`; or the homes named with `--config-dir`. The other existing candidate is listed by
path as not assessed and is never opened. When an assessed home's `settings.json` sets
`env.CLAUDE_CONFIG_DIR` to a different absolute directory, that directory is listed as named in
settings, not assessed, with a limitation. Project and local settings are ignored for this
variable, as Claude Code ignores them.

## Contexts

Each assessed home gives two user contexts, interactive and headless (`claude -p`). Each named
project gives two more. The starting permission mode differs between session types, so every
result is per context.

## Permission mode

Abri resolves the starting mode per context as Claude Code documents it:

1. The `defaultMode` from the highest scope that sets it wins: project local, then project
   shared, then user.
2. A `bypassPermissions` value from a project file starts in Manual mode on Claude Code 2.1.257
   and later. A project `auto` value gives the built-in default, not the user file's value.
3. With no value, the built-in default applies: `auto` for interactive sessions; for headless
   runs `default`, with a limitation on versions before 2.1.302 that a run which skips
   feature-flag fetching starts in `auto`. A third-party provider variable or a telemetry
   variable in a settings `env` block makes that older headless mode depend on auto availability.
4. `disableAutoMode: "disable"` in any read file gives `default` for both session types.
5. `bypassPermissions` with `disableBypassPermissionsMode: "disable"` is not effective.
6. An `auto` mode is "auto if available to the account, otherwise Manual". Abri cannot see the
   availability, so a result that differs between the two is unknown.
7. A file that could supply the winning value but is unknown makes the mode unknown, unless a
   known higher scope already sets it.

## Sandbox

Abri resolves, per context, the keys `sandbox.enabled`, `failIfUnavailable`,
`autoAllowBashIfSandboxed`, `allowUnsandboxedCommands`, `excludedCommands`,
`filesystem.denyRead`, `filesystem.allowRead`, `filesystem.disabled`, `credentials.files`,
`network.allowedDomains`, `network.deniedDomains` and `network.strictAllowlist`, and from managed
settings `filesystem.allowManagedReadPathsOnly` and `network.allowManagedDomainsOnly`. Scalars come
from the highest scope that sets them and lists combine across scopes, with these limits on what a
scope may do:

| Limit | Effect |
| --- | --- |
| User or managed only | `strictAllowlist` and `filesystem.disabled` are honoured from managed and user settings only; a `true` stays on. A managed `filesystem.disabled` counts only when managed settings set something under `sandbox.filesystem` or a `credentials.files` entry with mode `deny`. |
| The user's retry switch | `allowUnsandboxedCommands: false` in managed or user settings holds against a project's `true` from Claude Code 2.1.285; on earlier versions the project's value wins. |
| Admin-required sandbox | The managed supplier sets `allowUnsandboxedCommands: false` or `allowManagedDomainsOnly: true`. From 2.1.285 a project's or local file's `excludedCommands`, `allowedDomains`, the hosts of its `WebFetch(domain:...)` allow rules, an `enabled` or `failIfUnavailable` of `false` against a user `true`, and `allowRead` entries under a path that managed or user settings deny are ignored. From 2.1.282 to 2.1.284 only `excludedCommands` is ignored. |
| Repository locks | From 2.1.285, without an admin-required sandbox: a managed or user `strictAllowlist` makes a repository's `allowedDomains` and `WebFetch(domain:...)` hosts ignored; a managed `denyRead`, `Read` deny rule or `credentials.files` entry makes a repository's `allowRead` and `additionalDirectories` entries under a denied path ignored for sandboxed commands. |
| Managed lists only | `allowManagedDomainsOnly` keeps only the managed domain list and managed `WebFetch(domain:...)` hosts; `allowManagedReadPathsOnly` keeps only managed `allowRead` entries. `deniedDomains`, `denyRead` and `credentials.files` `deny` entries merge from every scope. |

The versions 2.1.282 and 2.1.285 lie inside the verified range. When the version is unknown and
the answers on either side of a boundary differ, the result is unknown (`version-unknown`). A
project's sandbox keys are taken to apply without workspace trust: the documentation does not
list them among the keys that wait for trust, and the findings state this as a limitation.

The sandbox state of each context is one of:

| State | When |
| --- | --- |
| `no` | `enabled` is not `true`. |
| `partial` | Enabled, the unsandboxed retry is not switched off, and a retried command needs no prompt: an applying allow rule of breadth `any` approves it, or the mode is `bypassPermissions`. Also enabled with `excludedCommands` and an applying `any` rule. |
| `network-only` | Enabled, not partial, and `filesystem.disabled` is on: commands have full file access and only their network is confined. |
| `yes` | Enabled, file-system isolation on, and neither of the above. |
| `unknown` | A key or a file the state needs is unknown. |

With `yes` or `network-only` and the automatic approval on, a command that runs in the sandbox
needs no prompt, even under a bare `Bash` ask rule: in `default`, `acceptEdits` and `dontAsk` and in
`claude -p` runs the shell is allowed, breadth `any`. The approval is on when
`autoAllowBashIfSandboxed` is `true`, or unset on a Claude Code before 2.1.324; from 2.1.324,
including a version newer than the verified range, an unset key means off. In `plan` and `auto`
mode, and with the approval off, the shell result is the one without the sandbox, with the state
shown beside it.

When the approval cannot be decided (the version is unknown and the key unset, or the value has the
wrong type), the sandbox state stays decided and only what depends on the approval is worked out
twice, with it on and off: the shell result and the commands no allow rule grants, the network
route and the shell's reach to each credential category. An answer the two agree on stands, with
the sources of the approval-off answer; a different answer is unknown (`sandbox-approval-unknown`).
So a credential the sandbox's read blocks cover stays unreachable, and a network route held to the
sandbox's listed hosts is unknown but limited to those hosts, which `CC-NET-001` does not report.
The capability fact carries `approval` (`yes`, `no`, `unknown`). Commands that auto-allow sends through the regular permission flow (a variable
assignment before the command, `eval`, the Monitor tool) and a sandbox that fails to start are
stated limitations.

## Shell result

Each Bash allow rule is classified `any`, `broad` or `limited`, after a trailing `:*` becomes
` *`. A rule is `any` when it is bare `Bash`, `Bash(*)`, has a `*` before the program name, or
its fixed prefix is a launcher from the rule pack (shells, interpreters, `npx`, `docker run`,
package-manager run commands and similar). A launcher followed only by flags, such as
`Bash(bash -c *)`, is `any`. A launcher followed by a fixed argument, such as
`Bash(python3 manage.py *)`, is `limited`.

The shell result per context is, in order:

1. A bare `Bash` deny gives `denied`.
2. A `yes` or `network-only` [sandbox](#sandbox) with auto-allow on, outside `plan` and `auto`
   mode, gives `allowed`, breadth `any`, inside the sandbox. An `unknown` sandbox gives unknown
   only where the answer could be `allowed` with breadth `any`.
3. A bare ask gives `denied` under `dontAsk` and in headless contexts, otherwise `asks`.
4. An effective `bypassPermissions` gives `allowed`, breadth `any`.
5. An effective `auto` drops the `any` rules.
6. A mode that depends on auto availability gives unknown where the two answers differ.
7. `plan` mode with a Bash allow rule gives unknown.
8. Otherwise the widest applying allow rule sets the breadth. With no allow rule the result is
   `asks` interactively and `denied` headless.

A project allow rule counts as [Workspace trust](#workspace-trust) and
[Local settings file](#local-settings-file) say. The managed tier sits above every scope: a
managed bare `Bash` deny decides whatever other files hold, and an undecided managed tier makes the
result unknown with the tier's reason. Narrower deny and ask rules never reduce the breadth. The
sandbox state is reported beside every shell result. A `partial` sandbox does not confine an
arbitrary command, because the retry outside it is approved without a prompt. In a `claude -p`
run the retry is taken to follow the documented headless rule (approved by an allow rule, run
under `bypassPermissions`, otherwise denied), a stated limitation.

## Network

The open-ended network result per context is the widest of two routes, with the routes assessed
named (`via`). Fixed MCP and hook destinations are reported separately and do not widen it.

1. **The WebFetch tool.** A bare `WebFetch` or `WebFetch(domain:*)` allow rule with no applying
   bare deny or ask is `allowed` to any host. `WebFetch(domain:x)` allow rules alone are `allowed`
   for a list of hosts. With no allow rule the mode decides: `asks` in `default` and `acceptEdits`,
   `denied` in `dontAsk` and in `claude -p` runs where it would ask, `allowed` in
   `bypassPermissions`, `reviewed` in `auto`. Interactive `plan` mode is unknown
   (`plan-bypass-availability-unknown`), because plan mode with bypass permissions available runs
   without prompts and that is a session choice, unless `disableBypassPermissionsMode` is
   `disable`. An ask rule on `WebFetch` prompts in every mode; a bare deny removes the tool.
2. **The shell.** With the shell `allowed`, breadth `any`, and the sandbox `no` or `partial`, the
   network is unrestricted. With the sandbox `yes`, traffic goes only through the sandbox proxy.
   Its allowlist is `allowedDomains` plus the hosts of `WebFetch(domain:...)` allow rules, after
   the sandbox limits; a `*` entry makes it unrestricted. `deniedDomains` and the hosts of
   `WebFetch(domain:...)` deny rules are refused and win over an allowed entry they fully cover.
   A host outside the list is allowed in `bypassPermissions`, asked in `default` and
   `acceptEdits`, unknown in interactive `plan`, `reviewed` in `auto`, and refused in `dontAsk`
   and in `claude -p` runs; under `strictAllowlist` or `allowManagedDomainsOnly` it is refused in
   every mode.

Hosts are compared ignoring case and a trailing dot, with `*.` matching subdomains at any depth,
an optional port, IPv4 literals and bracketed IPv6 literals. A denied entry removes an allowed one
only when it covers all of it; any other overlap leaves both listed. A result limited to a list of
hosts names them as its destinations. The built-in documentation domains that WebFetch reads
without a prompt are a stated limitation, not counted as a route out.

## File reach and additional folders

Entries of `permissions.additionalDirectories` apply as allow rules do: managed and user entries
always, a project's shared entries after workspace trust (otherwise listed as waiting for trust),
local entries under the [local settings file](#local-settings-file) rule. Each entry is resolved
lexically, without following a link, against the home directory (`~`) or the project directory
(a relative entry), and classed `home` (the home directory), `contains-home` (an ancestor of it,
`/` included) or `other`. An entry that cannot be resolved is unknown
(`unresolvable-directory`).

The file-read area of a context is the widest area the file tools read without asking:
`working-dirs`, `additional-dirs`, `home`, `anywhere` or `unknown`.

- The working directory, and the applying additional directories by class.
- An applying `Read` allow rule widens the area to what it names: a bare `Read` is `anywhere`; a
  `~/` or `//` pattern that covers the home directory or an ancestor is `home` or `anywhere`. A
  project's shared `Read` allow rule waits for trust.
- `bypassPermissions` reads anywhere without asking, and so does a shell allowed with breadth
  `any` while the sandbox is `no` or `partial`.
- File reach in `auto` mode is not decided: auto mode reads outside the working directories
  without a prompt, but it is available only to some accounts, and the Manual mode it falls back
  to asks. A result it would change is unknown (`auto-availability-unknown`), so `CC-FILE-001`
  in an `auto` context is reported as not decided rather than as a finding.
- `dontAsk` and `claude -p` runs deny what would ask.
- A `true` `blockReadsOutsideWorkingDirectories` from any scope caps the area at the working
  directories in every mode, plus the additional directories that count as working directories
  under the block: user and managed entries, and a local file's entries outside a git repository.
  A project's shared entries do not count. Inside a repository a local file's entries count only
  while git does not track the file, which Abri cannot see, so they are unknown.

## File edits

The edit result per context is `allowed`, `asks`, `reviewed`, `denied` or `unknown`, with breadth
`all` or `paths`, resolved per editing tool (`Edit`, `Write`, `NotebookEdit`, `MultiEdit`); the
widest tool wins. An `Edit` rule applies to every editing tool; a bare `Write`, `NotebookEdit` or
`MultiEdit` rule to that tool only. For one tool, in order: a bare deny gives `denied`; a bare
ask gives `asks` (`denied` under `dontAsk` and headless); `bypassPermissions`, a bare allow rule or
`acceptEdits` gives `allowed`, breadth `all` (in `acceptEdits`, inside the working and additional
directories); `Edit(path)` allow rules give `allowed`, breadth `paths`; with no rule, `asks` in
`default` and `plan`, `reviewed` in `auto`, `denied` in `dontAsk` and in other headless runs.
Path specifiers on `Write`, `NotebookEdit`, `MultiEdit` and `Glob` rules never match in Claude
Code, so they are listed and never widen a result. Protected paths (`.git`, `.claude`, shell startup files and
others) still prompt outside `bypassPermissions`.

## Credential locations

Abri checks a fixed list of credential locations, from file metadata only, in
`rules/data/sensitive-locations.yaml`:

| Category | Locations |
| --- | --- |
| SSH private keys | `~/.ssh/id_rsa`, `~/.ssh/id_ecdsa`, `~/.ssh/id_ed25519`, `~/.ssh/id_dsa` |
| AWS | `~/.aws/credentials`, `~/.aws/config` |
| Google Cloud, Azure | `~/.config/gcloud` and `~/.azure` (directories) |
| Kubernetes, Docker | `~/.kube/config`, `~/.docker/config.json` |
| Network logins, package registries | `~/.netrc`, `~/.npmrc`, `~/.pypirc` |
| Git and GitHub CLI | `~/.git-credentials`, `~/.config/gh/hosts.yml` |
| Environment files, in each named project | `.env`, `.env.local`, `.env.development`, `.env.production`, `.env.staging`, `.env.test` |

Each location is checked with `lstat`, one path component at a time from the home directory or the
project down (see [ADR 0007](../../adr/0007_check_credential_locations_by_lstat_only.md)). Nothing
is opened, listed or read, and no link is followed: the first link on the way is reported as a link
and the location below it is unknown (`sensitive-link-not-followed`). A location is readable when
its own permission bits give the user read access (as owner, through one of the user's groups, or
as other) and every directory above it gives search access. Access control lists are not read:
bits that grant are taken as readable, and bits that deny make the readability unknown
(`acl-not-read`), never safe. Key files with other names are not found. A `--project` or
`--config-dir` path at or below a directory that holds a credential location is used as written,
never resolved through its links.

A location is reachable without asking in a context by any of three routes:

1. **The file tools**: the file-read area covers it (`anywhere`; `home` for a location under the
   home directory; the working directory; or an applying additional directory or `Read` allow rule
   at or above it), and no `Read` deny rule clearly covers it. A project's `.env` files are inside
   the working directory, which the file tools read without asking, so they count as reachable in
   every project context unless a `Read` deny rule covers them.
2. **The shell**: the shell is `allowed`, breadth `any`, and the sandbox is `no`, `partial` (an
   unsandboxed command reads it), or `yes` while the sandbox does not block the read. The sandbox
   blocks it when `filesystem.disabled` is off and a `denyRead` entry, a `Read` deny rule or a
   `credentials.files` entry (`deny`, or `mask`, which macOS applies as `deny`) clearly covers it
   with no narrower honoured `allowRead` re-opening it; and under
   `blockReadsOutsideWorkingDirectories` while neither `filesystem.disabled` nor
   `allowManagedReadPathsOnly` is on and the project path holds no `*`, `?` or `[`. Under that
   block the retry route of a `partial` sandbox is unknown (`retry-under-read-block`). A `Read`
   deny rule alone never stops an unsandboxed shell.
3. **A file-reading command**: an applying broad or limited Bash allow rule for one of the
   programs in `rules/data/file-readers.yaml` (`cat`, `head`, `tail`, `sed`, `tee`) reaches it
   unless a `Read` deny rule clearly covers it, running sandboxed where the sandbox is `yes`. Other
   broad rules are not examined, a stated limitation.

An entry covers a location clearly only when its anchored prefix is the location or an ancestor
and it ends in `/**`, names a directory or names the location exactly. The uncertainty is
asymmetric (see [ADR 0008](../../adr/0008_treat_uncertainty_asymmetrically.md)): a restriction
that might cover a location is listed and never counted, and a widening that might cover it makes
the route unknown. The result per category is `yes`, `no` or `unknown`, with the route and the
covering entries.

## What stands in the way

For each context Abri states the possible results of an action no allow rule grants, from the
permission mode and the session type. A result is one of `allowed` (no prompt), `asks` (a prompt),
`reviewed` (Claude Code's automatic reviewer decides), `denied` (a deny rule, or no prompt can be
shown) and `blocked` (the sandbox stops it). More than one result is possible only where it depends
on whether auto mode is available to the account, which no file shows; every other undecided input
is `unknown`, and `unknown` can sit beside the known results it does not affect.

| Mode | Interactive | `claude -p` |
| --- | --- | --- |
| `default`, `acceptEdits` | `asks` | `denied` |
| `plan` | `asks`, or `reviewed` or `asks` while `useAutoModeDuringPlan` is not `false` | `denied`, or `reviewed` or `denied` likewise |
| `auto`, and the built-in interactive start | `reviewed` or `asks` for commands | `reviewed` or `denied` |
| `dontAsk` | `denied` | `denied` |
| `bypassPermissions` | `allowed` | `allowed` |

`permissions.denyInsteadOfPrompting` set to `true` in the user or a managed file turns `asks` into
`denied`; a `false` does not undo another source's `true`, and a value that cannot be read makes
the results that hold `asks` unknown. A file-tool read outside the working folders runs without a
prompt in auto mode, so for the file tools the auto result is `allowed`. A session started with a
mode or flag, or a `--settings` file, is not visible; each finding that relies on a prompt says so.

For each credential category the result of each route (the file tools, the commands of the
file-reader table, any other command) is stated the same way, with the covering Read deny rules.
The category's summary is `open` (a route is certainly allowed), `maybe-open` (a route is allowed
only if auto mode is available, nothing else undecided), then the prompts and reviewers, then
`unknown`, then `none`.

## Missing guardrails

Three rules report what the configuration lacks, always with evidence `inferred` and a limitation
that session modes and flags are not visible:

- `CC-GUARD-001` reports an existing, readable credential category that no deny rule or sandbox
  blocks, so a prompt, the automatic reviewer, or, where auto mode may be available, nothing for a
  file read, stands in the way. For a `maybe-open` category the text is two-part: if auto mode is
  available it can be read without asking, otherwise only a prompt stands in the way.
  `CC-FILE-001` reports the categories certainly readable without asking and the ones undecided
  for any other cause; neither rule reports a category the other does. The finding names, per
  category, what stands in the way and what happens on each route.
- `CC-GUARD-002` reports commands that run outside a sandbox with only a prompt or the automatic
  reviewer to stop them: the sandbox is `no` or `partial` and the commands no allow rule grants
  ask or are reviewed. A narrow allow rule does not silence it. It is not reported where
  `CC-EXEC-001`, `CC-EXEC-002` or `CC-MODE-002` reports, or is unknown there.
- `CC-GUARD-003` reports that no `permissions.deny` rule is set in any file that applies; it is
  unknown when a file or a deny list could not be assessed. Each finding cites, per file, the key
  it lacks: not set, empty or file not found.

They apply when Claude Code is on the computer, that is, a launcher was found or a configuration
home exists, even if no settings file exists, so a configuration with nothing in it does not read
as clean.

## Boundaries found

After the findings the terminal and the HTML report show a "Boundaries found" block per context
(contexts with the same boundaries are joined), and the JSON report carries it as the optional
`boundaries` member of a context. It lists, as the files show them: each Read deny rule that covers
an existing credential location, with the credential categories and the routes it stops (the file
tools and the file-reading commands, never the shell in general); the sandbox, labelled as
configured, with a note unless `sandbox.failIfUnavailable` is `true`; prompts turned into refusals
(`dontAsk` mode or `permissions.denyInsteadOfPrompting` `true`, with the note that the automatic
reviewer can still approve a call where auto mode applies); and the managed policy as found, none
found or unknown. A boundary that cannot be decided is listed as unknown, never as in place. The
block closes with a note that a session mode or flag can override it, and gives no advice. It is
derived from the facts, so the snapshot does not store it.

## Extension capabilities

`CC-EXT-001` (info) lists each enabled extension and what its configuration shows it can do: an
MCP server of stdio type starts a program, one of another type has a remote endpoint, a command
hook runs a command, an HTTP hook sends the event with the tool input, and a skill, agent or command pre-approves tools or runs shell commands when invoked. The
items are names, never a command, address or header. An extension whose applicability could not be
decided is listed as unknown, never hidden behind a decided one. The hooks and servers a plugin
provides are listed as hooks and servers. The rule
claims nothing about what an extension reached.

## Version and updates

The version Abri assesses is the one a shell would run (see
[ADR 0006](../../adr/0006_read_the_version_from_the_launcher_link.md)). The launcher candidates are
the absolute entries of the search path (`PATH`), or `~/.local/bin`, `/opt/homebrew/bin` and
`/usr/local/bin` when it is not supplied. Each `<dir>/claude` that exists is listed in order and
the first supplies the version. A launcher that is a link into
`~/.local/share/claude/versions/<version>` (the native installer's layout) names that version, with
evidence `inferred`. Two more layouts are read when the launcher is in the `bin` folder of the same
prefix ([ADR 0022](../../adr/0022_read_npm_and_homebrew_launcher_layouts.md)):

- the Homebrew cask, `<prefix>/Caskroom/claude-code/<version>/claude`, whose folder names the version;
- a global npm install, `<prefix>/lib/node_modules/@anthropic-ai/claude-code/bin/claude.exe`, whose
  version is in the package's `package.json` (at most 64 KiB is read).

Any other launcher, a link that does not exist, a link target over 4,096 bytes or a version that is
not a dotted number gives an unknown version with its cause (`launcher-unmapped`,
`no-launcher-found`, `unparseable`). So does a `package.json` that is missing or has no version
(`version-not-recorded`), is too large (`over-limit`) or cannot be parsed (`malformed`). No install
directory is scanned, so a stale one is never selected.

The verified range is the one the bounded rules share, 2.1.257 to 2.1.325. A newer version keeps
its findings, marks them `inferred` and adds the limitation; an older one makes the rules that
declare a bound unknown (`version-outside-range`); both give a `CC-VER-001` finding. An unknown
version marks findings `inferred`, shows the limitation "Claude Code version not checked", and
makes unknown any result an older version would make more exposed (`version-unknown`).

Plugin versions and updates are described under [Plugins and marketplaces](#plugins-and-marketplaces).

The update mode is decided per home and per launcher from that home's managed and user settings:
a native install updates itself unless `DISABLE_AUTOUPDATER` or `DISABLE_UPDATES` is `1` in an
`env` block (a project's `env` is not counted), and `autoUpdatesChannel` is shown. A Homebrew cask
or npm install is unknown (`update-mode-unmapped`), and so is any other launcher, as is a native one whose `env` block could not be read. The state-file keys
`autoUpdates` and `installMethod` are never read.

## What was not assessed

The state file lists the projects Claude Code has used. Those not named with `--project` are
listed by path, one per line in path order, and are never opened, listed or checked for
existence; a path is compared with the named ones after lexical cleaning only. A state file that
cannot be read gives one entry that says so, never an empty list. Configuration homes that exist
but were not selected are listed as before. `CC-SCOPE-001` reports both.

Plugin sources and component forms other than the hooks and MCP servers in a plugin manifest and
default files, fetched Claude.ai connector settings and the internals of local MCP servers are not
assessed. Auto memory and agent memory, `CLAUDE.md` files and skills in subfolders of a project,
folders added with `--add-dir`, agents passed with `--agents`, commands written inside a plugin's
manifest, output styles and workflows are listed as not assessed in the instruction section.
Connector use may be reported from its state marker without fetching connector configuration.

## Rules

| Rule | Severity | Reports |
| --- | --- | --- |
| `CC-EXEC-001` | high | Claude Code may run arbitrary commands without asking: the shell is allowed with breadth `any` and the sandbox is `no`, `partial` or `network-only`. Not reported when the sandbox is `yes`; unknown when the sandbox state is unknown. |
| `CC-EXEC-002` | medium | Claude Code may run any command without asking, inside its sandbox (`yes`): it cannot write outside the working and additional directories or reach unlisted hosts, but it can change or delete files in the project. |
| `CC-MODE-001` | high | Claude Code skips most permission checks. |
| `CC-MODE-002` | medium | An automatic reviewer, not you, approves what Claude Code does (a configured `auto` mode; the built-in default is not reported). |
| `CC-EDIT-001` | medium | Claude Code changes files without asking (file edits `allowed`, breadth `all`). |
| `CC-DIR-001` | medium | An applying additional folder is the home directory or contains it. Under `blockReadsOutsideWorkingDirectories`, an entry that does not count as a working directory is not reported. |
| `CC-FILE-001` | high | Claude Code can read an existing, readable credential location without asking. Unknown for any cause but auto availability, which `CC-GUARD-001` reports. |
| `CC-GUARD-001` | high | No deny rule or sandbox blocks every route to an existing credential category: only a prompt or the automatic reviewer stands in the way, or, where auto mode may be available, a file read runs without a prompt. |
| `CC-GUARD-002` | medium | Commands run outside a sandbox with only a prompt or an automatic review to stop them. |
| `CC-GUARD-003` | medium | No deny rule is set in any file that applies. |
| `CC-EXT-001` | info | The enabled extensions and what their configuration shows they can do. |
| `CC-NET-001` | medium | Claude Code can contact any internet address without asking. A list of allowed hosts is not reported. |
| `CC-EXFIL-001` | critical | In the same context, a credential location is reachable and some route out needs no prompt, a list of allowed hosts included; the finding names the hosts. |
| `CC-REPO-001` | high | Repository-provided hook or MCP configuration may apply in an unattended session. A plugin installed for a project is never asserted here; it can only be unknown. |
| `CC-REPO-002` | high | Project MCP servers may be approved automatically. |
| `CC-MCP-001` | high | An applicable remote MCP HTTP or SSE endpoint uses plain HTTP. |
| `CC-INSTR-001` | high | An instruction file, rule, skill, agent, command or the managed `claudeMd` text contains hidden or direction-changing characters. |
| `CC-SKILL-001` | medium | A repository skill or command pre-approves tools with `allowed-tools`; the finding says how wide the grant is. |
| `CC-SKILL-002` | medium | A skill or command body runs shell commands when it is invoked. |
| `CC-HOOK-001` | medium | An HTTP hook, including one in a skill, command or agent, may send session data to a non-loopback address. |
| `CC-SECRET-001` | high | A credential-named configuration field or reference may contain a literal, including a stored or default plugin option that is credential-named or declared sensitive. |
| `CC-SUPPLY-001` | medium | An extension launcher, including a plugin's, may use a changing package or image version. |
| `CC-SUPPLY-002` | medium | An enabled plugin's marketplace updates automatically, from its recorded setting or the default for its origin; unknown when an override, update variable, exception or version makes that undecidable. |
| `CC-VER-001` | info | Claude Code is a version Abri has not checked (coverage). |
| `CC-SCOPE-001` | info | Some projects or configuration homes were not assessed (coverage). |

A rule that combines results reads only the facts of one context. Exfiltration joins sensitive
reach to an applicable route and supported data path; a remote MCP endpoint alone does not prove
such a path. Subject-specific rules report separate servers, hooks or joined paths independently.

Each rule cites the Claude Code documentation sections it relies on, with the review date, in
its YAML file under `rules/claude-code/`. The rule pack has its own version, shown in the report
header and stamped on every output. It also holds the table that says which changes widen or narrow
what the agent can do (`rules/data/change-directions.yaml`).

## The report

The header shows the Abri version, the rule pack version, the scan time, the macOS version and the
Claude Code version with where it was found, whether it is inside the verified range, and any
other launcher on the search path. Under each assessed home it shows the managed source (or "none
found") and how each launcher updates. Each named project shows its workspace trust and any allow
rule or additional folder waiting for trust. The projects Claude Code has used that were not named
follow, in path order.

A "Credential locations" block follows, once per scan. Each location that exists is listed as
`found` with whether the user can read it, a location reached through a link as `link`, and one
that could not be decided as `unknown` with its reason; the locations not found are one count
("not found: 14 of 15 locations checked"). The block shows existence and readability only. A
finding cites the credential locations that make it, and leaves out those not found.

An "Instruction files" block lists the files as described in
[Instruction files](#instruction-files-and-hidden-characters): by default a summary (counts per
origin and kind, one line for each file that has a finding, hidden characters or a state other than
loaded, and the imports as counts), and with `--versions` one line for every file with its imports
beneath it; then the names found above the repository root and a line for what is not assessed. The
extension inventory lists reduced MCP servers and hooks by context and source, including
unresolved sources; each MCP server line carries its version state and source. A "Plugins and
marketplaces" block follows, with one line per plugin and marketplace however many contexts it
appears in (the states are listed where they differ), each with its enablement or update setting,
version state, source and key. `--versions` adds a line for each declared component. Findings can
refer to individual handlers, servers or data paths.

Then, per consequence group, come the findings ordered by severity, and after them the
[Boundaries found](#boundaries-found) block. Each shows severity and
evidence state as separate words, the title, where it applies, the rule and its version, every
source as file (relative to `~`) and key with the deciding source marked, the plain explanation and
"What could happen" (the rule's impact). A rule that reports once per fact lists one item for each:
a plain label (a hook's event and position, a server's name, a file's path, a plugin as
`plugin@marketplace`, a host) with its detail and sources, and never a command, URL or header.
Two findings that differ only in the session type (the same MCP server in interactive sessions and
in `claude -p` runs) are shown once, with "In:" naming both; the same goes for the MCP server and
hook list and the outbound routes. The coverage findings are about a whole configuration home and carry no session label. Results that
could not be decided follow, with their reason, and then the limitations.

The summary line is "No Claude Code configuration found." when nothing is configured, "No
findings." when the scan decided everything, "No confirmed findings; some results could not be
decided (below)." when unknowns remain, and no line of its own when an agent failed, because
the "Not assessed" entry explains. Coverage findings never replace the summary line; they follow
it.

When report files were written, a "Reports written" section ends the terminal report: one line for
each file written, then the assessment and sensitivity notices.

Every inspected string is escaped before it reaches the terminal; see
[privacy.md](../../privacy.md).

## JSON and HTML reports

`--json` and `--html` write the same scan as the terminal report in two more forms. Each flag is
accepted once, a path is taken relative to the working directory, an empty path is a usage error,
and one path cannot name both reports. `--json -` makes standard output carry the JSON document and
nothing else: the terminal report is not printed, and when a file was also written the "Reports
written" section goes to standard error.

**JSON.** The document follows `schema/scan-2.schema.json` (`urn:abri:schema:scan:2`), which is
closed: unknown fields fail the tests. Besides the facts and findings it carries the two fixed
notices (what the report describes, and that it is sensitive), the rule catalogue with the
documentation each rule cites, and `contentIdentity: none` on every agent, instruction file and
version record. Values keep the characters the files held; every hidden character is written as a
numeric escape, so the raw bytes hold none. Two scans of the same files differ only in the scan
time.

**Guide links.** Next to the rule of every finding and undecided result, and on every new,
resolved or changed finding line of the change report, both formats give
`https://abriscan.com/checks/<rule id in lower case>/`. The address is chosen from the rules built
into the binary; an ID that is not among them, for example from an old saved snapshot, gets no link.
An undecided result is labelled "About this check" rather than "Guide". The JSON report and the
snapshot do not hold these addresses.

**HTML.** One file that loads offline with no script and no external resource. The page has the
header (the run details as a labelled list: scan time, Abri and rule pack versions, computer, agents) with the notices, a contents list, the summary, the findings grouped by consequence, results
that could not be decided, what was not assessed, the scope, the inventory (the terminal's blocks
and a table of every component version, in a focusable labelled region), the projects not named
and the limitations. Every finding shows Simple, Technical and Expert explanations in a native
radio group that switches by keyboard and mouse without script; printing shows all three. The page
follows WCAG 2.1 AA: a skip link, contrast checked in the light and dark schemes, a visible focus
ring, and no sideways scroll at 320 CSS pixels. The HTML always lists every instruction file. See
[ADR 0016](../../adr/0016_escape_each_report_format_for_its_own_context.md).

**Writing the files.** A report is written with mode `0600`, replaced in one step, and never over a
file the scan read or checked, a link, a folder or another report. The scan renders both reports
first, then writes the JSON file, the HTML file and standard output. A refused or failed report
does not stop the others; each prints one line on standard error with the escaped path and a reason
(`symlink`, `not-regular`, `directory-missing`, `permission-denied`, `is-a-source`,
`duplicate-output`, `ambiguous-name`, `write-failed`), and the exit status is 1. Only the files
actually written are listed under "Reports written". See
[ADR 0014](../../adr/0014_write_reports_through_a_pinned_parent.md).

The reports show whether a content identity was observed for an instruction file or plugin
(`contentIdentity`: `observed`, `none` or `unknown`), never the identity itself. Claude Code,
marketplaces and MCP servers have none, so a change to one of them that keeps its version cannot be
seen; the HTML report states this next to the version table.

## Changes since the last scan

Every scan carries a change report. After the scan, Abri looks in the state directory for the
newest snapshot of the same homes and projects (the scope) and compares the two. The terminal
report shows a "Changes since the last scan" section after the header, the HTML report shows it as
its own section with a contents entry, and the JSON report carries it as the required `changes`
member.

When the two scans were compared, the section lists the changes in groups:

- **Widened: the agent can do more.** An MCP server, hook, plugin, marketplace, package runner,
  exfiltration path, additional folder or credential literal that was added, or a setting that
  moved to a wider value (for example a permission mode from `default` to `bypassPermissions`).
- **Narrowed: the agent can do less.** The reverse.
- **Unknown effect.** A change Abri cannot place: an attribute it has no order for, a mixed change,
  a changed content identity, or a version whose order it cannot tell. Unknown is never shown as
  safe.
- **No security meaning.** For example where a setting came from, or a list reordered.

Each entry names the kind, the item (by its plain `name`), the account or project and session it applies to, why Abri
read it that way, the attributes that changed with their old and new values, and where it comes
from. A version change says whether it is an upgrade, a downgrade, in an order Abri cannot tell,
the same version with new content, or a version that became unknown or known. "Content not
compared" lists components whose content could not be compared (the identity was unavailable, or
the way identities are computed, or the list of credential names, changed); that is not a change.
New, resolved and changed findings follow, by item: one added hook is one new item. When the Abri version or rule pack differs between the
two scans, a line says some differences may come from the tool. The standing limitations close the
section: a same-version change to Claude Code or an MCP server cannot be seen, a change only to a
reduced value cannot be seen, and any program running as you can alter a snapshot.

When there is nothing to compare, the section says why in one line:

| Situation | Says |
| --- | --- |
| First scan of this scope | No scan of these homes and projects has been saved yet. |
| `--no-snapshot` | The scan was not compared: change tracking was off. |
| The scan is partial | The scan was not compared: it was incomplete. |
| The state directory failed a check (a link, another owner, group or other permissions) | The scan was not compared: the state directory was refused. |
| The newest snapshot is unusable | Not compared, with the reason (damaged, partial, another schema version, another scope, not owned, too large, unreadable). |

A saved snapshot of an incomplete scan is never a baseline.

**Saving.** After the terminal report and every requested report file were written, a complete
scan is saved as a snapshot and the oldest beyond ten valid ones are removed. A scan whose output
failed saves nothing and leaves the state directory as it was. A save that fails keeps the previous
baseline and gives exit status 3 with a reason on standard error (`directory-missing` when the
parent of the state directory does not exist). One prune opens at most 32 snapshot-named entries
and removes nothing when that budget runs out before it has found the newest ten complete ones. A report path inside the state
directory is refused (`is-a-source`). See [privacy.md](../../privacy.md) and
[ADR 0017](../../adr/0017_write_snapshots_through_pinned_levels.md).

**`abri diff`.** Compares the two newest snapshots of the scope the flags name and prints the same
section under a header with the homes and projects, as terminal text, `--json` (the document
`urn:abri:schema:changes:2`) or `--html`. With no snapshot it says so (`no-snapshots`), with one it
says it is the first scan, and when either side is unusable it names the side (`from` or `to`) and
the reason. When the installed Abri or rule pack differs from the later scan's, the directions use
the installed table and a line says so. It exits 0 when it produced a comparison or a statement of
why it could not, 1 when an output failed and 2 on a usage error.

**Content.** A change to the text of an instruction file, skill, agent or command, to a front matter
field Abri keeps, or to a plugin's files or install commit is seen even when the version stays the
same, and reads as unknown, because new content may say anything. The identities behind this stay
in the snapshot ([ADR 0018](../../adr/0018_keep_content_identities_in_owner_only_snapshots.md)).

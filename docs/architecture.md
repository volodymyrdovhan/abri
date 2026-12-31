# Architecture

Abri is one static Go binary. A scan reads a few configuration files, checks a fixed list of
credential locations from metadata, turns both into facts, evaluates rules over the facts and
prints a report, and writes the JSON and HTML reports when asked. It then compares the scan with the
last saved one and saves a snapshot. It starts no program and opens no credential file, and it opens no network
connection unless `--check-latest` is given and confirmed (see "Latest version check"). Its write paths are the report files the user names and its own snapshot store.

## Principles

- **Passive, and offline unless asked.** Files are read, never executed. No `os/exec`, no process
  or socket system calls, and no networking package outside `internal/registry`, which only
  `cmd/abri` imports, for `--check-latest` (ADR 0021). Lint rules and a test over the binary's
  import graph enforce this.
  Only `internal/reportfile` creates, links, renames, removes or changes the mode of a file, and
  only for the paths named with `--json` and `--html` and for the snapshot store (lint-enforced).
- **Deterministic.** The same files and the same rule pack give the same bytes of output.
  Findings have stable ids and a fixed order. There is no model inside the product.
- **Unknown is never safe.** An input that cannot be read or decided is reported as unknown
  with its reason. Every fact and finding carries its source file, key, rule version and
  evidence state. See [data-model.md](data-model.md).
- **Inspected content is untrusted data.** It is parsed, reduced and escaped. It never changes
  control flow beyond parsing. See [privacy.md](privacy.md).
- **Agents and operating systems are separate axes.** Agent code never names an operating
  system path; it asks the agent's location table. Operating-system code never names an agent.

## System context

```mermaid
flowchart LR
    user(["Developer"])
    abri["abri (CLI)"]
    files[("Claude Code settings, MCP configuration, managed policy and state file")]
    meta[("git entries, claude program: metadata only")]
    creds[("credential locations and .env files: metadata only")]
    sys[("macOS system version file")]
    out[("report files named with --json and --html")]
    state[("snapshot store: Application Support/abri or ABRI_STATE_DIR")]
    user -->|"abri scan"| abri
    abri -->|"read only, confined"| files
    abri -->|"lstat and readlink"| meta
    abri -->|"lstat only, never opened"| creds
    abri -->|"read only"| sys
    abri -->|"write: pinned folder, mode 0600, never a file the scan read"| out
    abri -->|"read and write: owner-only folders 0700, files 0600, hard-link commit"| state
    abri -->|"report on standard output, diagnostics on standard error"| user
```

## Latest version check

`--check-latest` runs after the scan is complete, so no answer can reach a fact, a finding or a
snapshot. Each agent's interpreter records, beside the scan, the package references of its MCP
servers and hooks (`facts.PackageUse`). `internal/pkgconfig` reads the package manager
configuration and says which names to hold back, `internal/latest` picks the names and compares the
versions, `cmd/abri` asks on standard error, and `internal/registry` makes the requests. The results
reach the three reports; with the flag the JSON report is a `report-1` document
(`schema/report-1.schema.json`) that wraps the scan.

## Layers

The module is `github.com/volodymyrdovhan/abri`. Dependencies point inward; `depguard` layer
rules in `.golangci.yml` reject the others.

| Layer | Packages | Rule |
| --- | --- | --- |
| Composition | `cmd/abri` | Flags, wiring, exit statuses. No logic. |
| Application | `internal/app` | The scan use case, the tracker that compares and saves, and `abri diff`. Declares the ports it needs. |
| Domain | `internal/facts`, `internal/latest`, `internal/drift`, `internal/rules`, `internal/platform`, `internal/agents/claudecode`, `internal/agents/claudecode/interpret` | Pure: no file, process or network access. |
| Infrastructure | `internal/safefs`, `internal/rulepack`, `internal/report`, `internal/reportfile`, `internal/snapshot`, `internal/platform/darwin`, `internal/platform/fake`, `internal/agents/claudecode/collect`, `internal/pkgconfig`, `internal/registry` | Adapters that implement the ports. |
| Data | `rules/`, `schema/` | The embedded rule pack (rules and their data files) and the JSON Schemas used by tests. |

Within the Claude Code agent:

| Package | Files | Role |
| --- | --- | --- |
| `agents/claudecode` | `locations.go`, `pathbases.go`, `collected.go` | The location table per operating system; `PathBases`, which resolves a path entry from a settings file lexically against the home directory, the configuration home or the project, used by both the collector and the interpreter; the collected types. |
| `claudecode/collect` | `settings.go`, `mcp.go`, `hooks.go`, `merge.go`, `managed.go`, `sensitive.go`, `paths.go` and others | Decodes and reduces settings and extensions, merges managed documents, reads managed locks, and checks credential locations by `lstat`. |
| `claudecode/interpret` | `contexts.go`, `mcp.go`, `hooks.go`, `network.go`, `exfil.go`, `packagerunner.go`, `sandbox.go`, `reach.go`, `possible.go`, `guardrails.go`, `capabilities.go` and others | Resolves permissions, sandbox and reach per context, the possible results of a command or read that no rule grants, the guardrail facts, extension capabilities, MCP and hook applicability, fixed routes, launcher forms and supported exfiltration joins. |

Codex is a second agent beside Claude Code, with the same three parts: `agents/codex` (location
table, collected types), `codex/collect` (reads and reduces the TOML, rule, hook, plugin and
instruction files) and `codex/interpret` (the layers of a context and the facts they give). What more
than one agent needs is in `agents/reduce` (command and secret
reductions, package runners), `agents/mcpversion` (the version record of an MCP server), `agents/hidden` (hidden characters) and `agents/protect` (which paths
hold credentials and are never opened). Codex rules are
`rules/codex/CX-*`. The Antigravity CLI is a third agent of the same form: `agents/antigravity`,
`antigravity/collect` (reads and reduces the JSON settings, server, hook, plugin and instruction
files), `antigravity/interpret` and the rules `rules/antigravity/AG-*`. No agent imports another. The
diagram below shows the Claude Code packages only.

Interfaces are declared by their consumer. `internal/app` declares five ports.

| Port | Implemented by | Purpose |
| --- | --- | --- |
| `RuleSource` | `internal/rulepack` | Load the embedded rule pack. |
| `Platform` | `internal/platform/darwin`, `internal/platform/fake` | Report operating-system facts. |
| `Agent` | `internal/agents/claudecode/collect`, `internal/agents/codex/collect`, `internal/agents/antigravity/collect` | Collect and interpret one agent's configuration. |
| `ScopeResolver` | `internal/agents/claudecode/collect` | Name the configuration homes and projects a request selects, for the scope key. |
| `SnapshotStore` | `cmd/abri` over `internal/snapshot` | Newest snapshots, save and prune for one scope. |

## Dependencies between packages

```mermaid
flowchart TD
    cmd_abri["cmd/abri"]
    app["internal/app"]
    facts["internal/facts"]
    rules["internal/rules"]
    plat["internal/platform"]
    cc_loc["agents/claudecode"]
    cc_int["claudecode/interpret"]
    darwin["platform/darwin"]
    fake["platform/fake"]
    cc_col["claudecode/collect"]
    safefs["internal/safefs"]
    report["internal/report"]
    reportfile["internal/reportfile"]
    snap["internal/snapshot"]
    drift["internal/drift"]
    rpack["internal/rulepack"]
    rulesdata["rules/"]
    celgo[/"github.com/google/cel-go"/]
    yaml[/"go.yaml.in/yaml/v3"/]

    cmd_abri --> app
    cmd_abri --> darwin
    cmd_abri --> cc_col
    cmd_abri --> cc_int
    cmd_abri --> rpack
    cmd_abri --> report
    cmd_abri --> reportfile
    cmd_abri --> snap
    cmd_abri --> rulesdata
    app --> facts
    app --> rules
    app --> drift
    drift --> facts
    snap --> facts
    snap --> reportfile
    app --> plat
    rules --> facts
    cc_int --> facts
    cc_loc --> plat
    cc_col --> cc_loc
    cc_col --> facts
    cc_col --> plat
    cc_col --> safefs
    cc_col --> cc_int
    cc_int --> cc_loc
    cc_int --> rules
    darwin --> plat
    darwin --> facts
    darwin --> safefs
    fake --> plat
    fake --> facts
    fake --> safefs
    rpack --> rules
    report --> facts
    rules --> celgo
    rpack --> yaml
```

The tests use one more module, `github.com/santhosh-tekuri/jsonschema/v6`, to check output
against the schemas in `schema/`. It never links into the binary.

## A scan

```mermaid
sequenceDiagram
    autonumber
    actor Dev as Developer
    participant Cmd as cmd/abri
    participant App as internal/app
    participant Pack as internal/rulepack
    participant Rules as internal/rules
    participant Plat as platform/darwin
    participant Agent as Claude Code agent
    participant Rep as internal/report
    participant File as internal/reportfile

    Dev->>Cmd: abri scan --project dir --json a.json --html b.html
    participant Track as app.Tracker
    participant Snap as internal/snapshot

    Cmd->>File: Pin the report files (refusal per file, not fatal)
    Cmd->>App: Scan(request), every file access also observed by the guard
    App->>Pack: Load (fail closed, exit 1)
    App->>Rules: Compile and check the rule contract (fail closed, exit 1)
    App->>Plat: Info (macOS version)
    App->>Agent: Scan: collect, then interpret per context
    Note over Agent: collect: settings, MCP and hooks, plugin records, instruction files (scanned in memory),<br/>managed policy, state file, launchers, credential locations by lstat only
    Note over Agent: interpret per context: permissions and reach, plugin applicability,<br/>instruction files, extension applicability, fixed routes and supported exfiltration paths
    Agent-->>App: sources, contexts, facts (error: agent unknown, exit 3)
    App->>Rules: Evaluate per context
    Rules-->>App: findings and unknowns, ordered
    App-->>Cmd: scan, content identities and scope (the guard marks the report files the scan read or checked)
    Cmd->>Track: Track: newest snapshot of the scope, compare (a partial scan is not compared)
    Track->>Snap: Newest (reads only, creates nothing)
    Track-->>Cmd: scan with its change report
    Cmd->>Rep: JSON, HTML (escaped per format)
    Cmd->>File: Write a.json, then b.html (atomic, 0600, skipped if refused)
    Cmd->>Rep: Terminal, with the files written
    Cmd->>Track: Commit, only after every output succeeded
    Track->>Snap: Save (hard link is the commit point), then prune to ten
    Rep-->>Dev: report on standard output, diagnostics on standard error
```

The rule pack is loaded and compiled before any agent runs, so an invalid rule stops the scan
before a file is read. The report files are pinned before the scan and written after it, so a
report can never replace a file the scan read. The snapshot is saved last, so a failed output
leaves the store as it was.

## Key parts

- **`internal/safefs`** is the only way to open a configuration file. It resolves roots to
  canonical paths, follows at most 8 symlinks, refuses a file over 16 MiB or one that is not a
  regular file (decided from metadata, before opening; files open with `O_NONBLOCK`), and never
  opens anything outside a root. `OpenVerifiedRoot` opens a directory that may be attacker-
  influenced (the managed directory, a repository's `.claude`) without following a link and holds
  it, so a swap after the check cannot redirect a read ([ADR 0004](adr/0004_open_managed_policy_through_a_verified_root.md)).
  A verified root can also bound the directory depth below it (eight levels for a plugin).
  `Resolve` follows every link inside a root to a link-free file without opening it, and
  `ReadResolved` opens that name without following a final link and refuses the read unless the
  opened file is the one resolved. The caller compares the resolved path with the protected
  locations in between, so a file is never opened by a name that leads to a credential.
  `Lstat` and `Readlink` are allowed only for registered metadata paths; each credential location
  and every directory above it is registered for `lstat` alone. An observer hears of every open,
  metadata check, link read and listing before it happens, and an `Opened` hook gets the metadata
  of every handle that was opened, before anything is read; the report guard and the tests use both.
  `EvalSymlinks` resolves a path to its link-free form, `..` included, one component at a time and
  reports each one it checks, so canonicalising a project or a home is observed like any other read.
- **`internal/agents/claudecode/collect`** reads the settings and selected MCP files, the managed policy (files,
  drop-ins, server cache), the state file, the repository root and the launchers, and reduces
  secret-bearing values at the parse boundary. It decides the managed tier per home, the workspace
  trust per project ([ADR 0005](adr/0005_trust_follows_the_repository_root.md)) and the version
  ([ADR 0006](adr/0006_read_the_version_from_the_launcher_link.md),
  [ADR 0022](adr/0022_read_npm_and_homebrew_launcher_layouts.md)). It reads the four managed
  sandbox lock keys from every managed source
  ([ADR 0009](adr/0009_read_managed_lock_keys_from_every_admin_source.md)) and checks the
  credential locations component by component with `lstat`
  ([ADR 0007](adr/0007_check_credential_locations_by_lstat_only.md)). It composes collection and
  interpretation, so it satisfies `app.Agent` itself. It reads each assessed home's plugin records
  and each recorded installation through verified roots inside `<home>/plugins`, never follows a
  plugin cache override ([ADR 0012](adr/0012_never_open_a_plugin_cache_override.md)) and reduces
  hash-shaped plugin values to a placeholder before they reach a key or identifier
  ([ADR 0011](adr/0011_withhold_hash_shaped_plugin_values.md)). It inventories instruction
  files, rules, skills, agents, commands and in-root `@` imports: each file is resolved, checked
  against the protected locations, opened once and scanned in one pass for hidden characters, shell
  markers, imports and the fixed front matter fields, and only positions and counts are kept
  ([ADR 0013](adr/0013_read_instruction_files_for_positions_and_counts_only.md)). Folders above the
  repository root are checked with `lstat` for five names and never opened. When the nearest `.git`
  is a regular file it is never opened: discovery stops at the folder holding it and what may live
  in the main checkout is unknown ([ADR 0015](adr/0015_bound_discovery_at_a_git_file.md)).
- **`internal/agents/claudecode/interpret`** builds, per context, the layers that apply (managed
  documents, local files, the shared file, user settings), gates project rules by trust, and
  resolves the starting permission mode, the sandbox state, the shell result, the network routes,
  the file-read area, file edits, additional folders and the reach of each credential category.
  Path entries are compared lexically with the fixed locations only, never accessed, and an
  uncertain match is resolved asymmetrically
  ([ADR 0008](adr/0008_treat_uncertainty_asymmetrically.md)). It also produces the version,
  update-mode and coverage facts for each home. MCP and hook applicability, extension routes and
  supported sensitive-data paths are resolved per context with their sources. Instruction files get
  a load phase and applicability once per scan (the `AGENTS.md` condition, `claudeMdExcludes`, name
  and agent rules, plugin enablement and policy), and the hooks and servers in their front matter
  join the other extensions. Plugins are resolved
  per context too: enablement, policy, the hooks and servers they provide (joined with the other
  extensions before credentials, routes and exfiltration are derived), version records and update
  facts.
- **`internal/rules`** checks each rule against the rule contract, compiles its CEL programs
  once, with a cost limit, and evaluates them per context or opted-in subject. An evaluation error makes that rule
  unknown in that context; the other rules and contexts continue. A rule with a subject kind is
  evaluated per fact and the results are merged into one grouped finding with one item per fact; a
  rule may also name further fact kinds of the same context that each evaluation sees, and may cap
  its evidence at `inferred` when it rests on what a configuration lacks.
- **`internal/report`** renders the three outputs from the one scan and escapes every inspected
  string for the format it lands in ([ADR 0016](adr/0016_escape_each_report_format_for_its_own_context.md)).
  The terminal and HTML renderers show a finding once when two contexts differ only in session
  type; the scan and the JSON report keep one per context. The "Boundaries found" block of each
  context is derived from the facts when a report is rendered and is not stored in a snapshot
  ([ADR 0020](adr/0020_report_absence_as_a_source_and_derive_boundaries.md)).
  The terminal report shows the version, the managed source, the update mode, the workspace trust,
  what waits for trust, the credential locations (existence and readability only), an instruction
  file summary and the lists of what was not assessed. The HTML report is one file assembled from an
  embedded `html/template` and stylesheet, with the policy hash computed from the stylesheet; it
  reads a view model of escaped strings and the same section writers as the terminal, so the two
  describe the inventory in the same words. The JSON report is the scan encoded with a final pass
  that rewrites hidden characters as numeric escapes. One classification of the scan (which summary
  sentence applies, which findings are substantive) serves the terminal and the HTML.
- **`internal/reportfile`** is the only package that writes a file (the reports and, through `Dir`,
  the snapshot store). `Pin` opens each target's parent
  folder once as an `os.Root` and classifies the final name; `Guard` compares every file access of
  the scan with the pinned targets by name and by identity and keeps one flag per target, nothing
  about what was read; `Write` creates a `0600` temporary file in the pinned folder, syncs it and
  renames it over the target ([ADR 0014](adr/0014_write_reports_through_a_pinned_parent.md)). A
  refusal carries a reason class only, never an operating system error.
- **`internal/drift`** is the pure comparison of two sides (a scan and its content identities). Facts
  are matched by id, repeated ids by order; each added, removed or changed fact gets a direction
  from the rule pack's table, a version class and a content verdict, and findings are listed as new,
  resolved or changed. Nothing in it reads a file or the clock. An unknown part makes the whole
  change unknown.
- **`internal/snapshot`** is the store. It opens the state directory level by level through
  `reportfile.Dir` handles, reads each snapshot through the handle with full checks, saves by
  temporary file and hard link, and prunes to the newest ten valid ones
  ([ADR 0017](adr/0017_write_snapshots_through_pinned_levels.md)). It is the only package that
  turns a content identity into a stored record
  ([ADR 0018](adr/0018_keep_content_identities_in_owner_only_snapshots.md)).
- **`internal/platform`** holds the value types; `darwin` implements them over an injected root
  (`/` in production), so it runs on any host; `fake` maps the same anchors into a fixture
  tree. Both answer the collector's `UserAccess` question: whether a file's owner, group and
  permission bits let the user read or search it, decided from the metadata alone.

## Failure behaviour

| Situation | Result | Exit status |
| --- | --- | --- |
| Rule pack fails to load or a rule breaks the contract | Nothing is read | 1 |
| Unsupported operating system | Message on standard error | 1 |
| Usage error | Usage on standard error | 2 |
| A settings, managed, state or launcher input is missing, unreadable, malformed or over a limit | The results it could change are unknown, with the file and the reason | 0 |
| A credential location cannot be checked, is behind a link, or its permission bits deny the user | That location is unknown with its reason; never reported as safe | 0 |
| A requested report file is refused or cannot be written | One line on standard error with the path and a reason class; the other outputs are still produced; the target is left as it was; no snapshot is saved | 1 |
| The state directory fails a check, or the baseline is unusable | The scan is not compared, with the reason; nothing in the store is changed | 0 |
| The snapshot cannot be saved or pruned | One line on standard error with a reason class; the previous baseline stays | 3 |
| The agent fails unexpectedly | One unknown agent entry stands for all its contexts | 3 |
| A rule fails during evaluation | That rule is unknown in that context | 3 |
| Success | Report | 0 |

See [ADR 0001](adr/0001_failures_are_unknown_never_empty.md).

# Data model

A scan builds one in-memory structure, `facts.Scan`, renders it, saves an owner-only snapshot of it
and exits. There is no database: the only thing kept between runs is the snapshot store described
below. The structure is described by `schema/scan-2.schema.json` (`urn:abri:schema:scan:2`), which
is the canonical field list; this page explains how the parts relate. Two more documents have their
own schemas: the snapshot (`schema/snapshot-2.schema.json`, `urn:abri:schema:snapshot:2`) and the
`abri diff` document (`schema/changes-2.schema.json`, `urn:abri:schema:changes:2`). The rule files
have `schema/rule-2.schema.json`. A snapshot of major version 1 is not compared (`incompatible-schema`).

```mermaid
erDiagram
    SCAN ||--o{ AGENT : assesses
    SCAN ||--o{ SOURCE : reads
    SCAN ||--o{ CONTEXT : evaluates
    SCAN ||--o{ FACT : holds
    SCAN ||--o{ FINDING : reports
    SCAN ||--|| CHANGE_REPORT : "compares with the last scan"
    CONTEXT ||--o{ FACT : has
    CONTEXT ||--o{ FINDING : "is judged in"
    FACT }o--o{ SOURCE : "cites by key"
    FINDING }o--o{ SOURCE : "cites by key"
```

| Part | What it is |
| --- | --- |
| Scan | The tool and rule pack versions, the scan time, the platform, the scope (homes and projects), the limitations, the two fixed notices, the rule catalogue, and the parts below. `configured` says whether any configuration was found; `partial` says part of the result was not assessed (exit status 3). |
| Agent | One AI client: name, version, where the version came from or why it is unknown, how it sits against the verified range (`in-range`, `older`, `newer`, `unknown`), a state, `contentIdentity`, and every launcher found with its own version record. |
| Source | One input: its path, scope (user, project, project local, managed, managed remote, managed profile, install), role (settings, state file, launcher, configuration home, credential location) and state. A credential location is a source read by metadata only. |
| Home | A configuration home, assessed or only listed; an assessed one also carries its managed policy: which sources exist, which supplies the policy and which rank below it. |
| Context | One place and session type a rule is judged in: an agent, a configuration home, an optional project and `interactive` or `headless`. A project context carries the workspace trust (`true`, `false`, `unknown`) and, when unknown, the reason. |
| Fact | A normalised statement about a context and, where applicable, a subject, with its evidence. Kinds include permissions, sandbox and reach, reduced MCP servers and hooks, extension routes, launcher and credential forms, and joined exfiltration paths. |
| Finding | The outcome of one rule in one context: a finding or an unknown, with severity, evidence state, consequence, `impact`, explanations and sources. A rule that reports once per fact carries one item per fact; see [Grouped findings](#grouped-findings). |
| Change report | What changed since the last scan of the same homes and projects, or the reason it cannot be said. Always present; see [Change report](#change-report). |

## Sandbox and reach facts

Each context carries one fact of each of these kinds; the combination rules read them only within
their own context.

```mermaid
flowchart LR
    sandbox["sandbox"]
    shell["capability.shell"]
    network["capability.network"]
    fread["capability.file-read"]
    fedit["capability.file-edit"]
    dirs["directory.additional"]
    sensitive["resource.sensitive"]
    sandbox --> shell
    sandbox --> network
    shell --> network
    shell --> sensitive
    sandbox --> sensitive
    dirs --> fread
    fread --> sensitive
```

| Kind | What it states |
| --- | --- |
| `sandbox` | The sandbox state (`no`, `partial`, `network-only`, `yes`, `unknown`) after the scope limits and the managed locks, with the keys that decide it. The shell result carries the same state as `sandboxed`. |
| `capability.network` | The widest route out that needs no prompt (`allowed`, `asks`, `reviewed`, `denied`, `unknown`), whether it is limited to a list of hosts, the hosts, and the routes assessed. |
| `capability.file-read` | The widest area the file tools read without asking, and the applying additional folders that are the home directory or contain it. |
| `capability.file-edit` | Whether edits run without asking, and whether for every file or for some paths. |
| `directory.additional` | One applying or waiting additional folder, with its class and scope; the report lists the waiting ones. |
| `resource.sensitive` | One credential category: whether a location exists, whether the user can read it, whether it is reachable without asking, by which route, and the entries that cover it. Every location of the category, found or not, is cited as a source. |

Lists are kept in facts as counts and short joined strings, so rule conditions see only scalars
and a long list never meets the evaluation cost limit.

## Extension and path facts

`extension.mcp-server` and `extension.hook` facts describe individual reduced definitions and
their applicability. `capability.extension-route` represents a fixed destination separately from
the open-ended `capability.network` result. `credential.literal` records only a name, form and
possible-literal result, and `extension.package-runner` records a supported launcher assessment.
`capability.exfil-path` joins a sensitive reach and a relevant route in the same context, preserving
their source evidence. A remote MCP endpoint alone is not a demonstrated credential data path.

`extension.plugin` and `extension.marketplace` describe each recorded or declared plugin and
marketplace in a context. `extension.component-version` is the version record of a plugin,
marketplace, MCP server or declared component, with a state (`configured`, `inferred`, `unknown`,
`withheld`, `not-computed`), its sources and whether they can be compared; withheld and
not-computed states carry `unknown` evidence. `extension.plugin-update` is one plugin's effective
automatic update result. A plugin's hooks and servers are ordinary `extension.hook` and
`extension.mcp-server` facts with scope `plugin`, the plugin and its installation scope as
attributes, and a subject that includes the record's position in its file, so records with equal
reduced labels keep distinct facts. These kinds use the existing `facts` array; the scan schema is
unchanged.

Every `extension.mcp-server` fact that names a server has such a record, for all three agents
(subject `version:server:<server subject>`, built by `internal/agents/mcpversion`). Its `version` is
the package reference fixed in the launch command (`state` `configured`). A floating reference is
`unknown` with reason `version-not-fixed`; a digest or commit is `withheld`; anything else is
`unknown` with a reason. `installed` is always `unknown`, with `installedReason`: no package store
is read and nothing is looked up.

`instruction.file` is one inventoried instruction file, rule, skill, agent, command or location
that could not be listed, with its origin, load phase, applicability and read state; it carries
positions and counts, never text. `instruction.hidden` is the hidden-character result of one file
(the class, line and column of each of the first twenty, and the exact counts), `instruction.import`
is one `@` import with its status, hop and the user's recorded approval, `instruction.tools` is a
repository skill's or command's tool grant, `instruction.shell` is its shell-marker result, and
`extension.mcp-reference` is a server name an agent lists without defining it. Hooks and servers in
front matter are ordinary `extension.hook` and `extension.mcp-server` facts with scope
`frontmatter`. These kinds use the existing `facts` array; the scan schema is unchanged.

## Guardrail and capability facts

Three kinds are derived from the facts above, once per context, so one rule can read what the
configuration lacks or what an extension can do without changing the sources of the shipped rules.

| Kind | What it states |
| --- | --- |
| `guardrail.state` | The possible results of the commands no allow rule grants (`residual`, a comma-joined set in the fixed order `allowed`, `asks`, `reviewed`, `denied`, `blocked`, `unknown`), who stands in the way (`residualGuard`: `open`, `prompt`, `reviewer`, `prompt-or-reviewer`, `unknown`, `none`), the plain-words `approver` and `grantedText`, and the sandbox state and words. Its sources are the files that lack `sandbox.enabled`. |
| `guardrail.deny` | How many `permissions.deny` rules apply (`denyCount`) and whether every applying file was assessed (`denyKnown`, with a `reason` when not). Its sources are the files that lack the key, each with an `absent` mark. |
| `extension.capability` | One enabled extension and one capability its configuration shows: `starts-program`, `remote-endpoint`, `runs-command`, `sends-http`, `pre-approves-tools` or `runs-shell`, with the extension's plain label and `applies` (`yes` or `unknown`). It is derived from the MCP server, hook and instruction facts; an unknown capability is always kept, because a label is not an identity. |

`permission.mode` also carries `promptsRefused` and `planReview` (`yes`, `no`, `unknown`) and
`agentPresent`; `resource.sensitive` carries, per route, the possible results (`routeTools`,
`routeReaders`, `routeCommands`), the summary `standsInWay`, the plain-words `standsText` and
`routesText`, and `blockedBy`, the Read deny rules that cover the category with the routes they stop
and the key that holds them. A source reference and a finding source may carry `absent` (`not-set`,
`empty` or `not-found`): the finding rests on what that file lacks. All of these use the existing
`facts` array, and the change directions classify each as neutral except the deny count, which has
no order and is unknown when it changes.

## Report contract

The scan structure is also the JSON report, so a report received alone is complete. Two parts exist
for that reason. The notices are the two fixed statements every report carries: that Abri reads
configuration files and describes what the configuration allows, and that the report is sensitive.
The rule catalogue lists every rule of the pack with its version, title and the documentation each
cites (a URL, a section and the date it was reviewed), so the HTML report is a function of the scan
alone. `contentIdentity` is a state on every agent, instruction file, plugin and version record:
`observed` (an identity was computed and is held in the snapshot), `none` (the component has no
content identity) or `unknown` (with `contentIdentityReason`). Reports never carry a hash or a
commit, only the state ([ADR 0018](adr/0018_keep_content_identities_in_owner_only_snapshots.md)).
The schema is closed for the version record and for the change report, and tests check that its
enums list every fact kind, scope, direction, version class and reason the code can emit.

Subject-aware rules evaluate one required fact kind per subject. A finding and an unknown for
different subjects can coexist without combining their evidence. Context-wide rules retain their
existing evaluation; see [ADR 0010](adr/0010_evaluate_subject_specific_findings_independently.md).

### The latest version check

`abri scan --check-latest --json` writes a different document, `urn:abri:schema:report:1`
(`schema/report-1.schema.json`): `schema`, `scan` (the whole scan-2 object, unchanged) and `latest`.
A consumer tells the two apart by `schema`. It is written whatever the answer to the question was,
so a script gets one shape for one command line. Nothing in `latest` is in a fact, a finding, a
snapshot or a change report.

| Field of `latest` | What it is |
| --- | --- |
| `status` | `checked`, `declined` (not confirmed) or `nothing-to-check` |
| `checkedAt`, `hosts` | Present only when requests were made |
| `packages[]` | `registry` (`npm`, `pypi`, or `docker` and `go`, which are never asked), `name`, `pinned` (the exact version the command references), `latest`, `result` (`matches`, `older`, `higher`, `not-fixed`, `unknown`, `not-checked`) and, for the last two, `reason` |

The schema lists every `reason`. A new status, result or reason value is a new report version.

## Grouped findings

A rule with a `subject_kind` is evaluated once per fact, and the findings that share a rule, a
context, an outcome and a reason are merged into one `Finding`. Its `items` hold one entry per fact:

| Member | Content |
| --- | --- |
| `id` | Derived from the rule, the context and the subject. |
| `subject` | The fact's identifier, used for matching. |
| `label` | A plain name for the item: a hook's event with its position (`PostToolUse, 2 of 4`) and a matcher only when every alternative is a known tool name, an MCP server's name, an instruction file's display path, a credential literal's key, a plugin as `plugin@marketplace`, a package runner's package, an outbound route's host. A command, URL, header or any other value is never in a label. |
| `detail` | The technical and expert text for that item. |
| `sources` | The item's own sources. |

The finding's `id` is derived from the rule, the context, the outcome and the reason. Its
`subjects` and `sources` are the unions of its items'; its evidence state is the weakest of theirs.
`impact` is one or two plain sentences about what could happen if the configuration is misused or
deceived, written as a possibility. A group of one is a finding with one item. Rules without a
`subject_kind` have no items. The terminal and HTML reports show one finding when two findings
differ only in their context; the scan, the JSON report, snapshots and the change report keep one
finding per context.

The JSON report writes each context with an optional `boundaries` member and a `boundariesNote`:
what the settings put in the way in that context, as `kind` (`deny-rule`, `sandbox`,
`prompts-refused`, `asks-first`, `managed-policy`), `state` (`in-place`, `unknown`, `none-found`), `label`,
`covers`, `note` and `sources`. It is derived from the facts when the report is written, so the
scan, the snapshot and the change report never carry it. It is optional, so the scan schema stays
at major version 2.

## Identity

Ids are derived, not assigned: a context id joins the agent, a short hash of the home path, a
short hash of the project path (or `user`) and the session type. Fact, finding and item ids are a
SHA-256 over their identity fields. The same files give the same ids, which keeps output stable
and lets the change report compare two scans. Facts that share a kind, context and subject (an MCP
server configured at two scopes, for instance) take the scope into the id, and the comparison
matches repeated ids by their order. A plugin value that held a hash-shaped run reaches an
id, key or subject only after the run is replaced by `<identity>`; two records whose protected
labels are equal are told apart by their position in their file, never by the replaced value.

## Evidence

Every fact and finding carries one evidence state:

| State | Meaning |
| --- | --- |
| `observed` | Seen directly at scan time |
| `tested` | Confirmed by a controlled test |
| `configured` | Read from a configuration file, with the version known |
| `inferred` | Derived from configuration plus documented behaviour, or the version is unknown |
| `unknown` | Could not be determined |

When facts are combined, the weakest state wins. `unknown` is never presented as safe: a source
that cannot be read, or a result that cannot be decided, keeps its reason (`unreadable`,
`malformed`, `over-limit`, `outside-scope`, `symlink-loop`, `state-file-not-found`,
`repository-root-unknown`, `gitfile-main-checkout`, `trust-not-persisted`, `trust-key-ambiguous`,
`managed-profile-not-interpreted`, `managed-merge-not-modelled`, `managed-behaviour-invalid`,
`managed-type-conflict`, `managed-cache-unrecognised`, `no-launcher-found`, `launcher-unmapped`,
`update-mode-unmapped`,
`unparseable`, `version-unknown`, `unresolvable-directory`, `sensitive-link-not-followed`,
`acl-not-read`, `retry-under-read-block`, `plan-bypass-availability-unknown`,
`sandbox-approval-unknown` and others), and a
finding with the outcome `unknown` names the file or key it is about.

A credential-location fact keeps evidence `configured`: the metadata was observed, and the
limitation that access control lists are not read is stated by the rules that use it.

A fact cites its sources as a source id and a key, and marks the source that decided the value.
The report shows each as file and key.

## Change report

`facts.ChangeReport` is the `changes` member of every scan. `comparable` is one of:

| State | Meaning |
| --- | --- |
| `yes` | Two complete snapshots were compared; `changes`, `notCompared` and `findings` are filled. |
| `first-scan` | The scope has no earlier snapshot (for `abri diff`, only one). |
| `no-snapshots` | `abri diff` found no snapshot in the scope. |
| `no` | A snapshot exists but cannot be compared; `reason` says why (`not-regular`, `not-owned`, `oversized`, `unreadable`, `corrupt`, `partial`, `incompatible-schema`, `different-scope`) and `side` names the failing snapshot in a diff. |
| `not-compared` | This scan was not compared; `reason` is `no-snapshot` (tracking off), `scan-incomplete` or `state-directory-refused`. |

Each change is an added, removed or changed fact with its direction and a `name`, a plain label for
the item: the fact's `name` attribute, else its `path`, else its `event`, else the kind label
(taken from the later scan's fact, or the earlier scan's for a removed one). `subject` stays the
identifier used for matching. The direction is one of `widened` (the agent can do
more), `narrowed`, `neutral` (no security meaning) or `unknown`. The direction comes from the
rule pack's table `rules/data/change-directions.yaml`: per fact kind, whether adding or removing it
widens, and per attribute an order from narrower to wider or a neutral mark. An attribute outside
the table, or a value outside its order, is `unknown`. A fact whose changes mix directions is
`unknown` ("mixed"); one unknown part makes the whole `unknown`. Version changes carry a class
(`upgraded`, `downgraded`, `changed-order-unknown`, `same-version-new-content`, `became-unknown`,
`became-known`); versions are ordered only when both parse as SemVer or dotted-numeric, and an MCP
server's package reference is ordered only when the package name is the same and both records name
the registry (a Go version without its leading `v`). A changed content
identity is a change with direction `unknown`; when it cannot be compared (`identity-scheme-changed`,
`credential-names-changed`, `identity-unavailable`) the component is listed in `notCompared`, and its
settings and version are still compared. New, resolved and changed findings are listed beside the
facts by item: adding or removing one hook is one new or resolved item, and `unchanged` counts
unchanged items. A `versionNote` names the Abri or rule pack versions that differ between the two scans.

## Snapshots

A snapshot is the scan of one run plus what a later comparison needs and a report must not carry:
the scope key, the content identities by fact, the identity scheme number and a hash of the
credential-name patterns the identities were computed with. It is written only for a complete scan,
after every requested report was written, to
`<state directory>/snapshots/<scope key>/snapshot-<UTC time>-<nnn>.json` with mode `0600` in
folders of mode `0700`. The scope key is a short hash of the canonical homes and projects, so a
different set of homes never compares against these. The newest ten valid snapshots are kept. A
damaged, partial or foreign file is never read as a baseline, counted or removed. How the files are
written and read is [ADR 0017](adr/0017_write_snapshots_through_pinned_levels.md).

## Lifecycle

A scan is built, evaluated, rendered and, when it is complete and every requested output was
written, saved as a snapshot. The files written are the report files the user names and the
snapshot store. Output is deterministic for the same files, the same rule pack, the same baseline
and the same clock: two scans differ only in the scan time.

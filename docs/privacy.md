# Privacy

Abri inspects the configuration of tools that often hold secrets. It is built so that it never
needs to see one.

## What Abri reads

Only the settings and MCP files named in [the Claude Code scan](feature/claude-code-scan/README.md),
the managed policy files, the state file and the system version file (on Linux, `/etc/os-release` or
`/usr/lib/os-release`). Reads are confined to the
selected configuration homes, named projects and the managed directory, bounded in size, and made
through one package (`internal/safefs`). For some checks (the macOS configuration profile, the other
configuration homes, the `.git` entries above a project, the `claude` program on the search path,
the credential locations) Abri takes file metadata and does not open the file. The exception is
Claude Code installed by npm: Abri reads the version from the `package.json` of the package the
`claude` link points into. A `.git` that is a
file (a git worktree or a submodule) is never opened and its `gitdir` is never followed, so the main
checkout is not read.

The state file (`~/.claude.json`) holds account details, identifiers and prompts. A token reader
keeps project path keys and trust flags, reduced user MCP definitions, selected projects' reduced
MCP definitions and approval lists, and the connector-use marker. It skips unrelated values and
other projects' extension definitions. Project paths not named on the command line are listed
and are never opened, listed or checked for existence.

For each assessed home, the two plugin record files and each recorded installation inside
`<home>/plugins` are read through verified roots: the manifest, the fixed component definition
files and the names in the default component directories. Skill, agent and command files are
opened only as described under "Instruction files" below. A plugin cache override is never opened, nor are package-runner stores or the
platform's secure credential store. Package manager configuration is read only for the
[latest version check](#latest-version-check).

Abri does not read prompts, transcripts, credential files, key files, `.env` files or account
data; how it recognises such a file, and where that ends, is under "Protected files" below. It starts no program, so nothing the configuration names is run. It makes no network call, and
nothing leaves the machine, unless you add `--check-latest` to a scan and confirm the
[latest version check](#latest-version-check). It writes two things: the report files you name (see "Report files"
below) and, unless you pass `--no-snapshot`, one snapshot per complete scan in its own state
directory (see "Snapshots" below). It creates nothing else.

## Protected files

The scans of all agents refuse the same files, whatever setting, import or link leads to them: a settings,
`.mcp.json`, plugin or instruction file that is a link to one is reported as not read, with the
reason. Refused are:

- environment files: a name that starts with `.env`, ends in `.env` or has `.env.` in it;
- private keys and encrypted secrets: `id_rsa` and its kin, `.pem`, `.key`, `.p12`, `.pfx`, `.age`;
- the credential locations below, `.netrc`, `.npmrc`, `.pypirc`, `.git-credentials` and
  `.credentials.json` wherever they sit, and anything in a folder named `.ssh`, `.gnupg`, `.aws`,
  `.azure` or `.kube`;
- Codex's sign-in files, and the `secrets`, `sessions` and `archived_sessions` folders of `~/.codex`
  and of the homes `CODEX_HOME` or `--codex-home` give;
- Antigravity's sign-in files wherever they sit (`mcp_oauth_tokens.json`, `oauth_creds.json`,
  `google_accounts.json`); and in `~/.gemini` and the folders `--antigravity-home` names, any file but
  Markdown with `oauth`, `token` or `credential` in its name, the `antigravity`, `antigravity-ide`,
  `tmp` and `history` folders, and everything in `antigravity-cli` but its settings, key bindings,
  skills and themes, because conversations and transcripts are kept there;
- any `.jsonl` file, the form of history and session files, and any `.claude.json` but the state file
  of an assessed home, which is reduced as described above;
- a backup copy of one of these, or a file in a backup copy of such a folder, when its name follows a
  common form: `auth.json.bak2`, `auth.json.bak.gz`, `auth.json-2026-01-02`, `auth copy.json`,
  `auth (1).json`, `.netrc~`, `.aws.bak/credentials`.

On every system, names are compared as macOS compares them, without regard to letter case or its Unicode variants, and
a home folder that is a link is protected under both of its paths. A file with more than one name on
disk is not opened, because another name could be a credential file. Two limits: a copy under a name
of another form (`my-tokens.json`, or the Finder's word for "copy" in another language) is not
recognised, and when a credential location is itself a link to a file with an ordinary name, Abri does
not follow it, so it does not recognise that file under its own name.

## Codex

In the Codex home (`~/.codex`, `CODEX_HOME` or `--codex-home`), a named project's `.codex` folder
and `/etc/codex`, Abri reads `config.toml` and profile files, `managed_config.toml`,
`requirements.toml`, command rules, hook files, the manifest and definition files of installed
plugins, and the instruction files (`AGENTS.md`, its alternatives, skills, agents and prompts).
Skills also come from `~/.agents/skills` and a project's `.agents/skills`; they are looked for up to
six folders deep, and agents in every folder below `agents`, within a fixed limit that the report
mentions when it is reached. A link to a folder is followed only inside the place being searched. In
a checkout whose `.git` is a file, Abri opens neither that file nor the main checkout, so it reports
the hooks Codex may take from there as unknown. Of a macOS configuration profile it only checks that
one exists. `auth.json`, `.credentials.json` and everything in the home's `secrets`, `sessions` and
`archived_sessions` folders are never opened, and neither is any other file under "Protected files"
above. A command rule file that is a link is passed over, as Codex does, so its rules are not shown.
For an npm install it reads the version from the `package.json` of the `@openai/codex` package the
launcher links into. Values are reduced as described under "What Abri keeps from a value". The report lists, by path only, the folders Codex's
trust tables name that you did not name with `--project`.

## Antigravity

In the Antigravity folder (`~/.gemini` or `--antigravity-home`), Abri reads
`antigravity-cli/settings.json`, and from `config` the files `config.json`, `mcp_config.json` and
`hooks.json` and the plugins' manifests and definition files. It reads instruction files (`AGENTS.md`,
`GEMINI.md`, rules, skills and agents) there and in `~/.agents/skills`. For a named project it reads the
same kinds of file from the project's folder up to the root of its repository, in `.agents` and the
three other names Antigravity accepts for that folder, and `.gemini/config.json` at that root. It opens the
files of projects in `config/projects` only to tell whether one may hold permission rules: it compares
their keys with a fixed list and the folders they list with the projects you named, and keeps nothing
from them. Files that name customisations elsewhere are reported and not
followed. The `agy` program is found on the search path and never opened or run, so its version is shown
as unknown. The report lists, by path only, the trusted folders that you did not name with `--project`.

## Instruction files

Abri opens memory files (`CLAUDE.md`, `CLAUDE.local.md`, `AGENTS.md`), rules, skills, agents,
commands, the targets of `@` imports inside the project, the assessed homes and the managed
directory, and the managed `claudeMd` setting. This is the one place it reads text that people
write, and it reads it only in memory, to find hidden or direction-changing characters, shell-command
markers and `@` imports. It then drops the text.

- Kept: a character's code point, line and column, a count per class, a marker's form with its
  line and column, a count of imports, and the fixed front matter fields (name, hook and server
  definitions reduced as in settings, tool grants). Never kept, printed or logged: body text, a
  snippet or a length. A content identity of the file (a hash) is computed from the bytes already
  held and kept in the snapshot only (see "Snapshots"); it never reaches a report, the terminal or a
  log.
- Import targets are shown by path only when they are an existing file inside the roots above.
  Every other target is shown as a structural label, because the path as written is body text.
- A file is resolved to its link-free path first and is never opened if that is one of the "Protected
  files" above, or if the file has more than one name on disk. The open does not follow a final link
  and is compared with the resolved file, so a file that changed in between is refused.
- Folders above the repository root are never opened or listed. Abri checks by `lstat` only whether
  five fixed names exist there.
- A file over 4 MiB is reported as over what Claude Code loads at launch; over 16 MiB it is not read.

See [ADR 0013](adr/0013_read_instruction_files_for_positions_and_counts_only.md).

## Report files

`--json PATH` and `--html PATH` are the only way Abri writes a file. The report describes your
computer's setup, including file locations and tool names, so each file is created with mode `0600`
(readable by you only, whatever the umask) and carries the notice "Sensitive" that says so. It
holds the scan the terminal report is drawn from, which contains no secret value, no instruction
file text, snippet, length or hash, and no hash or commit of any plugin or component.

- A report is written to the folder you name, as a regular file, by a temporary file that is renamed
  over the target, so a failed write leaves the target as it was. A link, a folder, a missing
  folder, a file the scan itself read or checked, and two reports for one file are refused with a
  reason on standard error. The scan reads nothing because of a report path, and the guard that
  compares them keeps one flag per path and no path or identity of anything the scan read.
- A refused path is shown escaped, with a reason class and never an operating system error, which
  could name an inspected path.
- The HTML file loads no script, font, image or other resource, so opening it contacts nothing; a
  strict Content-Security-Policy enforces that. Its links go to a section of the same page, to
  the documentation pages a rule cites or to the online guide of a finding's check. Abri requests
  none of them; a page is opened only when you click or copy its address.
- A guide address is `https://abriscan.com/checks/<rule id>/`, fixed for each shipped rule. It holds
  no path, version or anything else from your scan, and the report sends no referrer. The terminal
  report prints the same addresses. Opening one tells the site which check you looked up, along
  with what any web request shows, such as your IP address.
- Do not share a report without removing what you would not show a stranger.

See [ADR 0014](adr/0014_write_reports_through_a_pinned_parent.md) and
[ADR 0016](adr/0016_escape_each_report_format_for_its_own_context.md).

## Snapshots

After a complete scan whose requested reports were all written, Abri saves a snapshot so the next
scan can say what changed. It holds the scan, the content identities of instruction files and
plugins, and a hash of the credential-name patterns those identities were computed with.

- **Where:** `~/Library/Application Support/abri/snapshots/<scope key>/` on macOS,
  `~/.abri/snapshots/<scope key>/` on Linux, or below the absolute folder in
  `ABRI_STATE_DIR` (an empty or relative value is a usage error). The scope key is a short hash of
  the homes and projects, so no path can be read from a folder name. Folders are `0700` and files
  `0600`; the state directory is created only by a save, never by looking.
- **Identities:** a file's identity is a hash of its front matter, reduced as everywhere else (a
  credential value never reaches it, so changing only a credential changes no identity), and its
  unchanged body. A plugin's is a hash of its files' identities, with the install commit kept as a
  second part. They live in the snapshot and nowhere else: no report, terminal line, diagnostic or
  log can hold one, and reports show only whether an identity was observed.
- **Sensitivity:** a hash of a short or common file can be guessed by someone who holds the
  snapshot, so a snapshot is as sensitive as the report. A change to a value Abri reduces before
  comparing (a credential, free text) cannot be seen. The change report says both.
- **Integrity:** any program running as you can alter or replace a snapshot. Abri does not try to
  prevent that; the change report says it shows what the saved scan said, not proof of what the
  files held. A snapshot that fails its checks is reported with a reason and not used.
- **Keeping:** the newest ten valid snapshots per scope. A file Abri did not write is never read,
  counted or removed. `--no-snapshot` neither reads nor writes the store.
- **Never inside a report target:** a report path inside the state directory is refused, by its
  written form before the scan and by its resolved form after it.

See [ADR 0017](adr/0017_write_snapshots_through_pinned_levels.md) and
[ADR 0018](adr/0018_keep_content_identities_in_owner_only_snapshots.md).

## Credential locations

Abri checks a fixed list of credential locations: the default SSH private key names, the AWS,
Google Cloud, Azure, Kubernetes and Docker credential files, `.netrc`, `.npmrc`, `.pypirc`,
`.git-credentials`, the GitHub CLI hosts file, and the `.env` files of each named project (the
full list is in [the Claude Code scan](feature/claude-code-scan/README.md#credential-locations)).
On Linux, Claude Code's sign-in file, `.credentials.json` in its home, is on the list too.
For each it keeps three things, from `lstat` alone:

- whether it exists;
- whether the user's permission bits allow reading it (or that this could not be decided);
- whether the path leads through a symbolic link.

From these three facts, and from the settings Abri already reads, it works out what stands between
the agent and each location (a deny rule, the sandbox, a prompt, the automatic reviewer). That
uses two more keys of the same settings files, `permissions.denyInsteadOfPrompting` (user and
managed) and `useAutoModeDuringPlan` (user, local and managed), kept as a true, false or unreadable
state; no value of a credential is involved.

It never opens, lists or reads a location, never follows a link to one, and keeps no content,
size, date or hash. A directory that holds a credential location is never listed, and a path
named on the command line inside one is not resolved through its links. See
[ADR 0007](adr/0007_check_credential_locations_by_lstat_only.md).

## What Abri keeps from a value

A value that may be a secret is reduced to its form at the point it is parsed, and the value is
discarded at once. The forms are:

| Form | Meaning |
| --- | --- |
| `reference` | A reference with no non-empty default |
| `reference-with-default` | A reference contains a non-empty literal default, which is discarded |
| `templated-reference` | A supported template contains a reference without a non-empty default |
| `templated-reference-with-default` | A supported template contains a reference with a non-empty default, which is discarded |
| `literal` | Anything else that is not empty |
| `empty` | No value |
| `unknown` | The form cannot be determined safely |

This applies to:

- every value in a settings `env` block;
- MCP and hook environment variables, headers, arguments and command fields: credential-bearing
  values are reduced, including non-empty defaults and credential-named referenced variables;
- MCP and HTTP-hook URLs: user-info, paths, query values and fragments are not retained in the
  endpoint, and credential-bearing parts of command-like text are reduced;
- the program of a Codex or Antigravity MCP server, hook, notify or status command: only its base
  name is kept, and `<unknown>` where a path with spaces or an assignment leaves the name unclear;
- a package runner's target: kept only when it has the form of a package, module or image
  reference of that runner, so a path or a file of this computer is `unknown`;
- the same reductions on a saved snapshot when it is compared: a value an older Abri kept in full
  does not enter the change report (the old snapshot file itself is not rewritten);
- the secret-bearing parts of permission rule text (`permissions.allow`, `ask` and `deny`): a
  URL password, the value of a credential-named query parameter, the value of a credential-named
  `NAME=value` or `--flag=value` word, the word after a credential-named flag (even when it
  starts with a dash), and the value of a credential-named header. Wildcards stay, so a rule
  still classifies as it did;
- the same parts of sandbox values and folder lists: `sandbox.excludedCommands`, the allowed and
  denied domains, the `filesystem` read lists, `credentials.files` paths and
  `permissions.additionalDirectories`. Of a `credentials.files` entry only the path and the mode
  are kept; every other field is discarded as it is parsed.

A name is credential-named when it matches a pattern in `rules/data/credential-names.yaml`, for
example `*TOKEN*`, `*PASSWORD*`, `*API_KEY*`, `*AUTH*` and `COOKIE`. Matching ignores case;
hyphens in field and header names are compared as underscores. A non-empty default can produce a
possible-literal finding, but its value, length and hash are not kept.

In a Codex command rule prefix and an Antigravity command rule only these words are kept: the first word, a word starting with a
dash, a common program or subcommand word (`git`, `push`, `install`), a word of up to two
characters, a path from `/`, `./`, `../` or `~/` and a script file name. Any other word, a word
with other characters or digits outside the end, and what follows a credential-named flag is shown
as `<reduced>`. The limit: a secret written in one of the kept shapes, for example as the first
word, attached to a flag (`-pSECRET`), inside a path or equal to a common word, still reaches the
report. Of an Antigravity command rule written as a pattern nothing is kept, and of a web address in a
rule only the host name.

The one exception is the value of `CLAUDE_CONFIG_DIR` in user settings. It is a path, and it is
kept only when absolute, to report where Claude Code may read another configuration home.

Plugin option values are reduced the same way: a stored `pluginConfigs` value and a declared
`userConfig` default are kept only as a form, and a `${user_config.KEY}` reference is a reference.
The names of options and the sensitivity an option declares are kept.

A package runner's target is kept only when it has the form of a registry, module or image
reference. A path on this computer, or an argument that holds anything else, is shown as unknown.

In plugin versions, paths, source descriptors, names, keys and labels every run of seven or more
hexadecimal characters is replaced by the constant `<identity>`, so no commit SHA, digest or
hash-shaped version is kept, shown or hashed again into an identifier
([ADR 0011](adr/0011_withhold_hash_shaped_plugin_values.md)). The constant keeps neither the
length nor the equality of what it replaced. A source descriptor keeps only a kind, an
`owner/name` or a host: refs, shas, URL paths and user-info are dropped.

## Latest version check

`abri scan --check-latest` is the only thing in Abri that connects anywhere. Without the flag, no
setting, variable or file turns it on, and the package manager configuration below is not opened.

**What is asked, and what is sent.** After the scan, Abri lists on standard error every host and
every package name it would send, and asks `Send them? [y/N]`. Only `y` or `yes` followed by Enter
sends anything. It then makes one request for each name:

| Host | Request |
| --- | --- |
| `registry.npmjs.org` | `GET /<name>/latest` |
| `pypi.org` | `GET /pypi/<name>/json` |

The request holds the package name and the fixed `User-Agent: abri`. It carries no version you use,
no file path, no cookie, no credential and no identifier. No redirect is followed, proxy variables
are ignored, and at most 100 names are asked about.

**What the registry also sees.** As with any connection, the registry and the networks on the way see
your computer's IP address and the time. From the names together a registry can tell which packages
you have configured.

**What is held back.** A name is not sent when Abri cannot tell that it comes from the public
registry. That is so when a package manager setting or variable names another source, when a sign-in
for the npm registry is configured (scoped names), when a configuration file that applies cannot be
read in full, when a server or hook changes where settings are read from, and when the launch command
has a form that may change the source. Only `npx`, `uvx` and `pipx run` in their plain forms are
checked. Held names are listed in the report with the reason and are not sent.

**Files read for this.** Only to find a custom source or a sign-in: `~/.npmrc`, the global npm
configuration files and `$PREFIX/etc/npmrc`; the `pip.conf` files of the user and the system; the
`uv.toml` files of the user and the system; and, in each named project and the folders above it,
`.npmrc` (up to the repository root), `uv.toml` and `pyproject.toml`. An `.npmrc` can hold a token:
Abri keeps only which keys are present and whether a source is the public one. No value is stored,
printed or sent. `.npmrc` is otherwise a protected file, and it stays one for everything else.

**The limit of this.** A private source set somewhere Abri does not read, such as a shell start-up
file that only the agent's session runs, a wrapper program, or a configuration file at a path not
listed above, is not seen. The name would then be in the list you are asked to confirm: read it, and
answer no if a name should not leave your computer.

**Results.** Each is what a command references against what the registry names as latest: matches,
older, not latest because its number is higher, version not fixed, unknown with its reason, or not checked. Every failure is unknown.
Nothing says that a server is up to date or safe, and the installed version stays unknown. The
results create no finding and are not saved in a snapshot.

## What the report shows

Paths are shown relative to `~`. Setting names appear (a setting called `DB_PASSWORD` is named);
values do not. Rule text appears with reduced values, such as `Bash(deploy --token <literal>)`.

## Untrusted text

Everything Abri reads is untrusted data. Before any inspected string reaches the terminal or the
HTML report it is escaped: every control, invisible and bidirectional character becomes a visible escape
(`\x1b`, `\u202e`, `\U000e0001`), as does every invalid UTF-8 byte, and a backslash is doubled so
an escape cannot be forged. The set includes the C0 and C1 controls, the zero-width and
direction marks, the embedding and isolate controls, U+061C, the line and paragraph separators,
and the tag characters. The renderer is the only package that writes to the terminal. In the HTML
report the visible escapes are escaped again for the place they land, by `html/template`. In the
JSON report each value keeps its characters, and every control, invisible or bidirectional
character in the file is written as a numeric escape, so the raw bytes hold none; a script that
decodes the JSON must escape the strings for its own output.

## How this is tested

Fixtures plant random canary strings in `env` values and in permission rules (a dash-prefixed
flag value, a header, an assignment and a URL password), in managed `env` blocks and rules
(including a rule the merge drops as a duplicate), in sandbox values (a URL password in a domain
and in a folder, a credential-named flag and assignment in `excludedCommands`, a credential-named
query value in a read path, and a discarded `credentials.files` field), and in the keys around
the project paths of a state file (account, identifier, a session's first prompt, another
project's server settings, history text). A test checks that no canary, and no substring of eight
or more characters of one, appears in standard output, standard error or the scan structure.
Extension canaries also cover headers, arguments, URL components, defaults and unselected project
state. Plugin canaries plant hash-shaped values and a URL credential in versions, install paths,
cache directory names, source `sha`, `ref` and git URL fields, component file names, server names,
hook events, env names and a container digest, and check that no whole value and no substring of
eight or more characters appears in facts, ids, the terminal or diagnostics, that changing only a
credential changes nothing, and that two records differing only in a hash keep stable, distinct
output. Static dependency and file-access checks support the passive boundary: only
`internal/registry` may use the network, only the command wiring imports it, and a test walks the
binary's whole import graph. Tests of the latest version check use an in-process registry and look
for planted tokens in every output, request and snapshot. Runtime observation
of denied network and process activity on macOS is `make verify-offline`, which scans a
generated fixture under a profile that kills the scan on either (except for network-class checks
on regular files in its own output folder, which macOS 27 raises for a hard link) and fails on any
difference in the reports. It also runs `diff`, `version`, a scan with proxy and registry variables set and
`--check-latest` answered no, which all survive, and `--check-latest` answered yes, which is killed
when it connects. That profile does not restrict file writes.
Another records every file access of every fixture and fails if anything other than `lstat`
touches a credential location, a `.env` file or a path below a credential directory. Hostile
fixtures carry escape sequences, bidirectional marks, `../` names and symlinks out of the tree;
their golden output holds no raw control character. Canaries are also checked in the JSON and HTML
reports, in their SHA-1, SHA-256 and base64 forms, and pairs of scans that differ only in the length
or equality of a protected plugin value must produce identical output on every surface. A test
records every file access of every fixture and the report guard sees each of them.
Instruction fixtures plant a marker in every body, description, shell command, import target and
the managed `claudeMd` text, and a test checks that none reaches the terminal, the facts or a
finding. The access recorder allows an open only of the instruction files a fixture names, once
each, and `lstat` alone above the repository root.
A hostile matrix puts each class of hostile value (terminal controls, bidirectional marks, markup,
`../` names, links out of the tree, oversized, deeply nested, malformed and invalid UTF-8 values)
into every input Abri parses, the snapshot store included. A finding's item labels are checked the
same way: a hook command, URL or header never appears in one.
Snapshot tests plant canaries and credential values in front matter and plugin files and check that
no identity, digest or extracted value appears on any surface (terminal, JSON, HTML, `abri diff`
output, diagnostics, logs), that a type no renderer receives is the only one that can hold an
identity, and that pairs of scans differing only in a credential value give identical identities.

# Using Abri

This page describes Abri 0.1.0-rc.3.

Abri shows what the AI agents on your computer can do, what changed since the last time you looked,
and why it matters. It assesses Claude Code, Codex CLI and the Antigravity CLI. It reads configuration
files and never runs an agent or starts a server. It opens no network connection unless you add
`--check-latest` and confirm. What it reads, and how it treats
secrets, is in [privacy](../privacy.md). Install it first: [Install Abri](install.md).

## Check the version

<!-- rehearse: usage-version -->
```bash
abri version
```

It prints `abri 0.1.0-rc.3+` and the commit it was built from. Every report carries the same
version.

## Scan

<!-- rehearse: usage-scan -->
```bash
abri scan --html report.html --json report.json
```

This prints the report in the terminal and also writes an HTML file and a JSON file in the current
folder. Without the two options it only prints. Open `report.html` in a browser: it loads nothing
from the internet by itself. Each finding links to the online guide of its check on `abriscan.com`
(the terminal prints the address); the site is contacted only if you open it, and the address names
the check and nothing from your computer. Each finding names a rule, such as `CC-EXEC-001`, that you can look up in the
[rule reference](rules.md): what it checks, why it matters and what it cannot see.

Scan more than the default:

```text
abri scan [--project DIR]... [--config-dir DIR]... [--codex-home DIR]... [--antigravity-home DIR]...
          [--versions] [--json PATH|-] [--html PATH] [--no-snapshot] [--check-latest] [--debug]
```

| Option | Meaning |
| --- | --- |
| `--project DIR` | Also assess a project: its `.claude/settings.json` and local settings, its `.codex` folder, and the `.agents` folders Antigravity uses. Repeatable. |
| `--config-dir DIR` | Assess another Claude Code configuration home. Repeatable. |
| `--codex-home DIR` | Assess this Codex home instead of `~/.codex` or `CODEX_HOME`. Repeatable. |
| `--antigravity-home DIR` | Assess this Antigravity folder instead of `~/.gemini`. Repeatable. |
| `--versions` | Add the declared components of each plugin and their version states. |
| `--json PATH` or `--json -` | Write the JSON report to a file, or to standard output with `-`. |
| `--html PATH` | Write the HTML report to a file. |
| `--no-snapshot` | Do not compare with the last scan and do not save this one. |
| `--check-latest` | Also compare package versions with the latest published ones, after asking. See [below](#check-the-latest-versions). |
| `--debug` | More diagnostics on standard error. They never contain what Abri inspected. |

A report describes your computer's setup, including file locations and tool names. Abri writes it
readable by you only. Do not share it without removing what you would not show a stranger. A
report path that is a link, a folder or a file the scan itself read is refused, and nothing is
written through it.

## MCP server versions

Every MCP server of Claude Code, Codex CLI and Antigravity CLI is listed with what its launch
command says about its version, so that an old or a moving one stands out. The terminal report shows
it on the server's line, the HTML report has a "Versions" table and the JSON report an
`extension.component-version` fact.

| The report says | Meaning |
| --- | --- |
| `version name@1.2.3 (configured, launch command)` | The command names this exact version. Compare it with the current one yourself. |
| `version not fixed (launch command)` | The command names no exact version (for example `name`, `name@latest` or a range), so each start can fetch different code. |
| `version withheld (identity)` | The command fixes a digest or commit, which is not shown as a version. |
| `version unknown (…)` | Abri cannot tell, for the reason given: no package tool is used (a local program or a remote server), the command has a form Abri does not read, or the entry is damaged. |

`abri diff` and the next scan report a change of version: upgraded, downgraded, or no longer fixed.

A scan alone does not know the latest version of anything. It does not open the package tools'
stores either, so the installed version is unknown, also for a pinned one.

## Check the latest versions

```text
abri scan --check-latest
```

After the scan, Abri lists the hosts and every package name it would send and asks
`Send them? [y/N]`. Answer `y` to send the names to the public npm and PyPI registries; any other
answer sends nothing. Only the names are sent; the registries also see your IP address and the time.
Read the list: answer no if a name in it is private.

The report gains a "Latest published versions" section:

| The report says | Meaning |
| --- | --- |
| `older than latest` / `not latest: its number is higher` / `matches latest` | How the exact version the command references compares with the one the registry names as latest. It says nothing about what is installed or whether it is safe. |
| `version not fixed` | The command names no exact version; the latest one is shown. |
| `unknown: …` | No answer could be used, for the reason given. |
| `not checked: …` | The name was not sent, for the reason given: a private or custom source may apply, the command form is not covered, or you did not confirm. |

Commands with no plain package name, such as a path or a URL, are not listed. Only `npx`, `uvx` and
`pipx run` are checked. What is read and held back is in
[privacy](../privacy.md#latest-version-check). With `--json`, the report is then a
`urn:abri:schema:report:1` document with the usual scan under `scan` and the results under `latest`.

## See what changed

Each complete scan is saved, and the next scan says what changed since:

<!-- rehearse: usage-rescan -->
```bash
abri scan
```

The "Changes since the last scan" section lists new, resolved and changed findings, and says so
plainly when there is nothing to compare, for example on the first scan. To compare the two newest
saved scans without scanning again:

<!-- rehearse: usage-diff -->
```bash
abri diff
```

`abri diff` takes `--project`, `--config-dir`, `--codex-home`, `--antigravity-home`, `--json`, `--html` and `--debug`. It saves nothing.

Saved scans are kept in `~/Library/Application Support/abri/` on macOS and `~/.abri/` on Linux, or in the absolute folder named by
the `ABRI_STATE_DIR` environment variable. Abri keeps the newest ten per set of homes and projects,
readable by you only. A saved scan is as sensitive as a report. [Remove](removal.md) explains how
to delete them.

## Exit status

| Status | Meaning |
| --- | --- |
| 0 | The scan completed, including when some inputs could not be read (they are reported as unknown). |
| 1 | The scan could not run, or a requested report file was refused or could not be written. |
| 2 | Usage error. |
| 3 | The scan completed but part of it could not be assessed, or the scan could not be saved. |

Unknown is never the same as safe: when Abri cannot tell, it says unknown and says why.

## Limits of this release

This is a pre-release. Abri assesses Claude Code, Codex CLI and the Antigravity CLI on macOS and Linux. It has been checked
against Claude Code up to the version the release notes name, and against the documentation and
source of Codex CLI 0.178.0 and 0.179.0; for a newer version it says its results are less certain. It describes what a
configuration allows, not what ran.

The Claude desktop app, the Claude Code VS Code extension and the Codex app and IDE settings of their
own are not assessed. They can add servers and permission choices that Abri does not read, so an agent
used there may do more than a report says.

### On Linux

No agent has been run on Linux to check what Abri says about it, and Abri has not scanned a real
Linux setup. What it reports there comes from each agent's documentation.

- Abri cannot see whether a sandbox can start. A configured sandbox is reported as unknown, never as
  protection, except where Claude Code's `sandbox.failIfUnavailable` is `true`.
- It finds an agent's program on your search path. Where it cannot read a version from it, which
  includes some installs by a package manager, the version is unknown.
- Managed settings are read from `/etc/claude-code` and `/etc/codex`. No other managed policy source
  is looked for.
- The system keyring is not checked.
- Windows and WSL are not supported.

For Codex, one scan of a real Codex setup found defects, which were fixed; Codex behaviour has not
otherwise been checked on a real installation. Command-line flags such as `--yolo`, approvals given
during a session and policy that a signed-in workspace receives from the cloud are not visible to it.

For Antigravity, only the CLI (`agy`) is assessed, not the app or the IDE. Its behaviour comes from the
documentation read on 25 December 2026 and has not been checked against a running Antigravity. One
read-only scan of one real `agy` 1.6.2 installation found defects in how Abri read its files, which
were fixed. Abri still does not read the version of Antigravity. Expect
"unknown" more often than for the other agents: when no mode is set, or the mode is `auto`, what runs
without asking depends on your account and version, and permission rules kept with a project or shared
between Antigravity products have no published format. What a project adds, such as servers and hooks,
is unknown until its folder is in Antigravity's list of trusted folders.

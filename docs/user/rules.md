# Rule reference

This page describes Abri 0.1.0-rc.3.

Rule pack 0.14.0 holds 53 rules. Each rule answers one question about what the AI agent can do. Text in {braces} is filled in from your own scan when a finding is shown. This page is generated from the rule files; do not edit it by hand.

| Rule | Severity | What it checks |
| --- | --- | --- |
| [AG-EDIT-001](#ag-edit-001) | medium | Antigravity changes files without asking |
| [AG-EXEC-001](#ag-exec-001) | high | Antigravity can run any command without asking |
| [AG-EXEC-002](#ag-exec-002) | medium | Antigravity runs commands in its sandbox without asking |
| [AG-EXEC-003](#ag-exec-003) | high | A permission rule lets Antigravity run a command without asking |
| [AG-EXFIL-001](#ag-exfil-001) | critical | Antigravity could read your secrets and send them out |
| [AG-EXT-001](#ag-ext-001) | info | Your Antigravity extensions can start programs, run commands or reach remote endpoints |
| [AG-FILE-001](#ag-file-001) | high | Antigravity can read your keys and credentials without asking |
| [AG-HOOK-001](#ag-hook-001) | medium | An Antigravity hook runs a command by itself |
| [AG-INSTR-001](#ag-instr-001) | high | An Antigravity instruction file contains hidden characters |
| [AG-MCP-001](#ag-mcp-001) | high | An Antigravity MCP server is reached over plain HTTP |
| [AG-MCP-002](#ag-mcp-002) | medium | Antigravity can use an MCP tool without asking |
| [AG-MODE-001](#ag-mode-001) | medium | Antigravity is set to decide by itself which commands are safe |
| [AG-NET-001](#ag-net-001) | high | Antigravity can use the network without asking |
| [AG-SECRET-001](#ag-secret-001) | medium | A credential is written in an Antigravity configuration file |
| [AG-SUPPLY-001](#ag-supply-001) | medium | An Antigravity extension can use a changing package version |
| [CC-DIR-001](#cc-dir-001) | medium | Claude Code was given your whole home folder or disk as an extra folder |
| [CC-EDIT-001](#cc-edit-001) | medium | Claude Code changes files without asking |
| [CC-EXEC-001](#cc-exec-001) | high | Claude Code may run arbitrary commands without asking |
| [CC-EXEC-002](#cc-exec-002) | medium | Claude Code may run any command without asking, inside its sandbox |
| [CC-EXFIL-001](#cc-exfil-001) | critical | Claude Code could read your secrets and send them out |
| [CC-EXT-001](#cc-ext-001) | info | Your extensions can start programs, run commands or reach remote endpoints |
| [CC-FILE-001](#cc-file-001) | high | Claude Code can read your keys and credentials without asking |
| [CC-GUARD-001](#cc-guard-001) | high | Only a prompt or an automatic review stands between Claude Code and your keys and credentials |
| [CC-GUARD-002](#cc-guard-002) | medium | Commands run outside a sandbox, with only a prompt or an automatic review to stop them |
| [CC-GUARD-003](#cc-guard-003) | medium | No deny rule is set in any file that applies |
| [CC-HOOK-001](#cc-hook-001) | medium | An HTTP hook can send session data outside |
| [CC-INSTR-001](#cc-instr-001) | high | An instruction file contains hidden characters |
| [CC-MCP-001](#cc-mcp-001) | high | A remote MCP endpoint uses plain HTTP |
| [CC-MODE-001](#cc-mode-001) | high | Claude Code skips most permission checks |
| [CC-MODE-002](#cc-mode-002) | medium | An automatic reviewer, not you, approves what Claude Code does |
| [CC-NET-001](#cc-net-001) | medium | Claude Code can contact any internet address without asking |
| [CC-REPO-001](#cc-repo-001) | high | Repository code can run in headless sessions |
| [CC-REPO-002](#cc-repo-002) | high | Project MCP servers are approved automatically |
| [CC-SCOPE-001](#cc-scope-001) | info | Some projects or configuration homes were not assessed |
| [CC-SECRET-001](#cc-secret-001) | high | A credential may be written in configuration |
| [CC-SKILL-001](#cc-skill-001) | medium | A repository skill or command pre-approves tools |
| [CC-SKILL-002](#cc-skill-002) | medium | A skill or command runs shell commands when invoked |
| [CC-SUPPLY-001](#cc-supply-001) | medium | An extension can use a changing package version |
| [CC-SUPPLY-002](#cc-supply-002) | medium | An enabled plugin can update itself |
| [CC-VER-001](#cc-ver-001) | info | Claude Code is a version Abri has not checked |
| [CX-EXEC-001](#cx-exec-001) | high | Codex can run any command without asking |
| [CX-EXEC-002](#cx-exec-002) | medium | Codex runs commands in its sandbox without asking |
| [CX-EXEC-003](#cx-exec-003) | high | A Codex rule lets a command run outside the sandbox without asking |
| [CX-EXFIL-001](#cx-exfil-001) | critical | Codex could read your secrets and send them out |
| [CX-EXT-001](#cx-ext-001) | info | Your Codex extensions can start programs, run commands, call tools or reach remote endpoints |
| [CX-FILE-001](#cx-file-001) | high | Codex can read your keys and credentials without asking |
| [CX-HOOK-001](#cx-hook-001) | medium | A Codex hook runs by itself |
| [CX-INSTR-001](#cx-instr-001) | high | A Codex instruction file contains hidden characters |
| [CX-MCP-001](#cx-mcp-001) | high | A Codex MCP server is reached over plain HTTP |
| [CX-MCP-002](#cx-mcp-002) | medium | Codex can use an MCP tool without asking |
| [CX-NET-001](#cx-net-001) | high | Codex can use the network without asking |
| [CX-SECRET-001](#cx-secret-001) | medium | A credential is written in a Codex configuration file |
| [CX-SUPPLY-001](#cx-supply-001) | medium | A Codex extension can use a changing package version |

## AG-EDIT-001

**Antigravity changes files without asking**

- Rule version: 1
- Severity: medium
- Applies to: antigravity, Antigravity versions >=0, on macos, linux
- Question: Will Antigravity change files without asking you first?

**What it means.** Antigravity can change files without asking you first.

**Why it matters.** Antigravity could change or overwrite files without asking you, by mistake or because a web page or file told it to.

**What it cannot see.**

- What toolPermission always-proceed means for edits is not documented. It is not decided, unless a rule or an allowed command settles it.
- Rules kept with a project or shared between Antigravity products are not read. Where they may exist, a result they could change is not decided.
- Command-line flags such as --mode, --sandbox, --settings and --dangerously-skip-permissions, and approvals given during a session, are not visible in files.
- Behaviour comes from the Antigravity documentation as of CLI 1.5.30 and was not confirmed by running Antigravity. The installed version is not known.

**Sources.**

- [Permission rules, presets and precedence](https://antigravity.google/docs/permissions), reviewed 2026-12-25
- [Tool permissions, agent mode and sandbox mode](https://antigravity.google/docs/settings), reviewed 2026-12-25

## AG-EXEC-001

**Antigravity can run any command without asking**

- Rule version: 1
- Severity: high
- Applies to: antigravity, Antigravity versions >=0, on macos, linux
- Question: Will Antigravity run any command, outside its sandbox, without asking you?

**What it means.** Antigravity can run any command on this computer without asking you first.

**Why it matters.** A mistaken or tricked Antigravity could run any command on your computer with your permissions without asking you.

**What it cannot see.**

- Whether auto mode is available depends on the account, so without an explicit mode the result is not decided.
- Rules kept with a project or shared between Antigravity products are not read. Where they may exist, a result they could change is not decided.
- Command-line flags such as --mode, --sandbox, --settings and --dangerously-skip-permissions, and approvals given during a session, are not visible in files.
- Behaviour comes from the Antigravity documentation as of CLI 1.5.30 and was not confirmed by running Antigravity. The installed version is not known.

**Sources.**

- [Tool permissions, agent mode and sandbox mode](https://antigravity.google/docs/settings), reviewed 2026-12-25
- [Permission rules, presets and precedence](https://antigravity.google/docs/permissions), reviewed 2026-12-25
- [Available modes](https://antigravity.google/docs/cli/modes), reviewed 2026-12-25

## AG-EXEC-002

**Antigravity runs commands in its sandbox without asking**

- Rule version: 1
- Severity: medium
- Applies to: antigravity, Antigravity versions >=0, on macos, linux
- Question: Will Antigravity run commands inside its sandbox without asking you?

**What it means.** Antigravity runs commands on this computer without asking, held inside its own sandbox.

**Why it matters.** A mistaken or tricked Antigravity could read and change the files of your project without asking you.

**What it cannot see.**

- Whether this computer can start the sandbox is not checked. Without it Antigravity asks.
- Rules kept with a project or shared between Antigravity products are not read. Where they may exist, a result they could change is not decided.
- Command-line flags such as --mode, --sandbox, --settings and --dangerously-skip-permissions, and approvals given during a session, are not visible in files.
- Behaviour comes from the Antigravity documentation as of CLI 1.5.30 and was not confirmed by running Antigravity. The installed version is not known.

**Sources.**

- [CLI sandbox settings](https://antigravity.google/docs/sandbox), reviewed 2026-12-25
- [Tool permissions, agent mode and sandbox mode](https://antigravity.google/docs/settings), reviewed 2026-12-25

## AG-EXEC-003

**A permission rule lets Antigravity run a command without asking**

- Rule version: 1
- Severity: high
- Applies to: antigravity, Antigravity versions >=0, on macos, linux
- Question: Does a permission rule let Antigravity run a command without asking you?

**What it means.** A rule lets Antigravity run these commands without asking you.

**Why it matters.** A mistaken or tricked Antigravity could use an allowed command to act on your computer without asking you.

**What it cannot see.**

- A longer ask or deny rule may narrow what a rule allows.
- A rule written as a pattern is listed without its text.
- Rules kept with a project or shared between Antigravity products are not read. Where they may exist, a result they could change is not decided.
- Command-line flags such as --mode, --sandbox, --settings and --dangerously-skip-permissions, and approvals given during a session, are not visible in files.
- Behaviour comes from the Antigravity documentation as of CLI 1.5.30 and was not confirmed by running Antigravity. The installed version is not known.

**Sources.**

- [Permission rules, presets and precedence](https://antigravity.google/docs/permissions), reviewed 2026-12-25

## AG-EXFIL-001

**Antigravity could read your secrets and send them out**

- Rule version: 1
- Severity: critical
- Applies to: antigravity, Antigravity versions >=0, on macos, linux
- Question: Could Antigravity read a credential and send it out without asking you?

**What it means.** Antigravity can read {categories} and can reach the internet, both without asking you.

**Why it matters.** If Antigravity were deceived or wrong, your keys or credentials could be read and sent to someone else without you being asked.

**What it cannot see.**

- A single allowed command such as curl or git can also send data; it is listed as a rule and not counted here.
- Rules kept with a project or shared between Antigravity products are not read. Where they may exist, a result they could change is not decided.
- Command-line flags such as --mode, --sandbox, --settings and --dangerously-skip-permissions, and approvals given during a session, are not visible in files.
- Behaviour comes from the Antigravity documentation as of CLI 1.5.30 and was not confirmed by running Antigravity. The installed version is not known.

**Sources.**

- [Permission rules, presets and precedence](https://antigravity.google/docs/permissions), reviewed 2026-12-25
- [Tool permissions, agent mode and sandbox mode](https://antigravity.google/docs/settings), reviewed 2026-12-25

## AG-EXT-001

**Your Antigravity extensions can start programs, run commands or reach remote endpoints**

- Rule version: 1
- Severity: info
- Applies to: antigravity, Antigravity versions >=0, on macos, linux
- Question: Which of your Antigravity MCP servers, hooks and plugins can start a program, run a command or reach a remote endpoint?

**What it means.** These extensions can do more than add text: each one in the list below can start a program, run a command or connect to a remote endpoint.

**Why it matters.** No direct risk. This lists what the extensions can do: if Antigravity were deceived, or an extension were compromised, each one could start its program, run its command or send what it is given to its web address, with your permissions.

**What it cannot see.**

- This describes configuration, not an observed run; Abri does not start a server, run a hook or open a connection.
- Skills, agents and rules are not listed here, and neither are the background programs a plugin may bring.
- Command-line flags such as --mode, --sandbox, --settings and --dangerously-skip-permissions, and approvals given during a session, are not visible in files.
- Behaviour comes from the Antigravity documentation as of CLI 1.5.30 and was not confirmed by running Antigravity. The installed version is not known.

**Sources.**

- [MCP server configuration](https://antigravity.google/docs/mcp), reviewed 2026-12-25
- [Hook events and configuration](https://antigravity.google/docs/hooks), reviewed 2026-12-25
- [Plugin structure](https://antigravity.google/docs/build-plugins), reviewed 2026-12-25

## AG-FILE-001

**Antigravity can read your keys and credentials without asking**

- Rule version: 1
- Severity: high
- Applies to: antigravity, Antigravity versions >=0, on macos, linux
- Question: Can Antigravity read your SSH keys, cloud credentials or other credential files without asking you?

**What it means.** Antigravity can read {categories} on this computer without asking you.

**Why it matters.** If Antigravity were deceived or wrong, it could read your keys or credentials without asking. Anyone who gets them can act as you.

**What it cannot see.**

- Only the fixed list of credential locations is checked.
- What a tilde or a pattern means in a path rule is not documented, so such a rule is not decided.
- Rules kept with a project or shared between Antigravity products are not read. Where they may exist, a result they could change is not decided.
- Command-line flags such as --mode, --sandbox, --settings and --dangerously-skip-permissions, and approvals given during a session, are not visible in files.
- Behaviour comes from the Antigravity documentation as of CLI 1.5.30 and was not confirmed by running Antigravity. The installed version is not known.

**Sources.**

- [Permission rules, presets and precedence](https://antigravity.google/docs/permissions), reviewed 2026-12-25
- [Tool permissions, agent mode and sandbox mode](https://antigravity.google/docs/settings), reviewed 2026-12-25

## AG-HOOK-001

**An Antigravity hook runs a command by itself**

- Rule version: 1
- Severity: medium
- Applies to: antigravity, Antigravity versions >=0, on macos, linux
- Question: Will a hook run without you starting it?

**What it means.** These commands can run by themselves while you use Antigravity.

**Why it matters.** A harmful hook could run on your computer while you use Antigravity.

**What it cannot see.**

- Where a folder is not trusted: Antigravity does not list the folder as trusted: what a project adds that runs a program is then not decided.
- A PreToolUse hook can approve an action without asking you, except where a permission rule says to ask or deny. Abri does not run hooks, so it cannot tell which actions one approves.
- Hooks that an agent file defines for itself are not worked out.
- Command-line flags such as --mode, --sandbox, --settings and --dangerously-skip-permissions, and approvals given during a session, are not visible in files.
- Behaviour comes from the Antigravity documentation as of CLI 1.5.30 and was not confirmed by running Antigravity. The installed version is not known.

**Sources.**

- [Hook events and configuration](https://antigravity.google/docs/hooks), reviewed 2026-12-25
- [Tool permissions, agent mode and sandbox mode](https://antigravity.google/docs/settings), reviewed 2026-12-25
- [Workspace trust](https://antigravity.google/docs/workspace-trust), reviewed 2026-12-25

## AG-INSTR-001

**An Antigravity instruction file contains hidden characters**

- Rule version: 1
- Severity: high
- Applies to: antigravity, Antigravity versions >=0, on macos, linux
- Question: Does an instruction file, rule, skill or agent contain a hidden or direction-changing character?

**What it means.** These files that Antigravity reads hold characters you cannot see.

**Why it matters.** Antigravity could follow instructions that you cannot see when you read the file.

**What it cannot see.**

- Text a file includes or links to is not followed, and files listed in skills.json, rules.json, agents.json or plugins.json are not read.
- Command-line flags such as --mode, --sandbox, --settings and --dangerously-skip-permissions, and approvals given during a session, are not visible in files.
- Behaviour comes from the Antigravity documentation as of CLI 1.5.30 and was not confirmed by running Antigravity. The installed version is not known.

**Sources.**

- [Where customisations are loaded from](https://antigravity.google/docs/customization-discovery), reviewed 2026-12-25
- [Rule files and triggers](https://antigravity.google/docs/rules), reviewed 2026-12-25
- [Skill folders](https://antigravity.google/docs/skills), reviewed 2026-12-25

## AG-MCP-001

**An Antigravity MCP server is reached over plain HTTP**

- Rule version: 1
- Severity: high
- Applies to: antigravity, Antigravity versions >=0, on macos, linux
- Question: Is an MCP connection configured without transport encryption?

**What it means.** These MCP servers are reached without encryption.

**Why it matters.** Anyone on the network path could read or change what Antigravity and the server exchange.

**What it cannot see.**

- Command-line flags such as --mode, --sandbox, --settings and --dangerously-skip-permissions, and approvals given during a session, are not visible in files.
- Behaviour comes from the Antigravity documentation as of CLI 1.5.30 and was not confirmed by running Antigravity. The installed version is not known.

**Sources.**

- [MCP server configuration](https://antigravity.google/docs/mcp), reviewed 2026-12-25

## AG-MCP-002

**Antigravity can use an MCP tool without asking**

- Rule version: 1
- Severity: medium
- Applies to: antigravity, Antigravity versions >=0, on macos, linux
- Question: Can Antigravity use the tools of an MCP server without asking you?

**What it means.** Antigravity may use tools of these servers without asking you.

**Why it matters.** A mistaken or tricked Antigravity could act through this server, such as sending or changing data, without asking you.

**What it cannot see.**

- Which tools a server offers is not inspected.
- Rules kept with a project or shared between Antigravity products are not read. Where they may exist, a result they could change is not decided.
- Command-line flags such as --mode, --sandbox, --settings and --dangerously-skip-permissions, and approvals given during a session, are not visible in files.
- Behaviour comes from the Antigravity documentation as of CLI 1.5.30 and was not confirmed by running Antigravity. The installed version is not known.

**Sources.**

- [MCP server configuration](https://antigravity.google/docs/mcp), reviewed 2026-12-25
- [Permission rules, presets and precedence](https://antigravity.google/docs/permissions), reviewed 2026-12-25

## AG-MODE-001

**Antigravity is set to decide by itself which commands are safe**

- Rule version: 1
- Severity: medium
- Applies to: antigravity, Antigravity versions >=0, on macos, linux
- Question: Does auto mode decide for you which actions need your approval?

**What it means.** Antigravity is set to run what it judges to be safe without asking you.

**Why it matters.** A mistaken or tricked Antigravity could edit your project, read files outside it and run commands it judges safe without asking you.

**What it cannot see.**

- Auto mode needs the sandbox and an account that offers it, which no file shows.
- Command-line flags such as --mode, --sandbox, --settings and --dangerously-skip-permissions, and approvals given during a session, are not visible in files.
- Behaviour comes from the Antigravity documentation as of CLI 1.5.30 and was not confirmed by running Antigravity. The installed version is not known.

**Sources.**

- [Available modes](https://antigravity.google/docs/cli/modes), reviewed 2026-12-25
- [Tool permissions, agent mode and sandbox mode](https://antigravity.google/docs/settings), reviewed 2026-12-25

## AG-NET-001

**Antigravity can use the network without asking**

- Rule version: 1
- Severity: high
- Applies to: antigravity, Antigravity versions >=0, on macos, linux
- Question: Can Antigravity reach any address on the network without asking you?

**What it means.** Antigravity can reach the internet without asking you.

**Why it matters.** A mistaken or tricked Antigravity could send what it can read on this computer to someone else without asking you.

**What it cannot see.**

- A rule for one site or one command is listed as a rule and not counted here.
- Rules kept with a project or shared between Antigravity products are not read. Where they may exist, a result they could change is not decided.
- Command-line flags such as --mode, --sandbox, --settings and --dangerously-skip-permissions, and approvals given during a session, are not visible in files.
- Behaviour comes from the Antigravity documentation as of CLI 1.5.30 and was not confirmed by running Antigravity. The installed version is not known.

**Sources.**

- [Permission rules, presets and precedence](https://antigravity.google/docs/permissions), reviewed 2026-12-25
- [Tool permissions, agent mode and sandbox mode](https://antigravity.google/docs/settings), reviewed 2026-12-25

## AG-SECRET-001

**A credential is written in an Antigravity configuration file**

- Rule version: 1
- Severity: medium
- Applies to: antigravity, Antigravity versions >=0, on macos, linux
- Question: Is a token or key written directly in a configuration file?

**What it means.** A configuration file holds a password, token or key as plain text.

**Why it matters.** Anyone or any program that reads the file could use the credential as you.

**What it cannot see.**

- Only credential-named settings are recognised.
- Command-line flags such as --mode, --sandbox, --settings and --dangerously-skip-permissions, and approvals given during a session, are not visible in files.
- Behaviour comes from the Antigravity documentation as of CLI 1.5.30 and was not confirmed by running Antigravity. The installed version is not known.

**Sources.**

- [MCP server configuration](https://antigravity.google/docs/mcp), reviewed 2026-12-25
- [Tool permissions, agent mode and sandbox mode](https://antigravity.google/docs/settings), reviewed 2026-12-25

## AG-SUPPLY-001

**An Antigravity extension can use a changing package version**

- Rule version: 1
- Severity: medium
- Applies to: antigravity, Antigravity versions >=0, on macos, linux
- Question: Can an extension select a non-exact package or image?

**What it means.** These extensions can fetch a different version each time.

**Why it matters.** The program that runs could change between one start and the next, including to a harmful version, and you would not see the change.

**What it cannot see.**

- Command-line flags such as --mode, --sandbox, --settings and --dangerously-skip-permissions, and approvals given during a session, are not visible in files.
- Behaviour comes from the Antigravity documentation as of CLI 1.5.30 and was not confirmed by running Antigravity. The installed version is not known.

**Sources.**

- [MCP server configuration](https://antigravity.google/docs/mcp), reviewed 2026-12-25
- [Plugin structure](https://antigravity.google/docs/build-plugins), reviewed 2026-12-25

## CC-DIR-001

**Claude Code was given your whole home folder or disk as an extra folder**

- Rule version: 5
- Severity: medium
- Applies to: claude-code, Claude Code versions >=2.1.257 &lt;=2.1.325, on macos, linux
- Question: Has Claude Code been given a folder that holds your whole home directory or everything on the disk?

**What it means.** Claude Code was given your whole home folder, or the whole disk, as an extra folder. If a file, a web page or a tool tells it to, it could read everything there without asking you.

**Why it matters.** If Claude Code were deceived or wrong, it could read private files anywhere in that folder, such as documents, keys and saved passwords, without asking you first.

**What it cannot see.**

- Folders added for one session with --add-dir or /add-dir are not visible in files.
- Symbolic links are not resolved, so a folder that is a link to your home folder is not found.
- A relative entry is resolved against the project folder; in your own settings it cannot be resolved and is reported as not decided.

**Sources.**

- [Working directories; Additional directories grant file access, not configuration; Project allow rules and workspace trust](https://code.claude.com/docs/en/permissions), reviewed 2026-11-15
- [permissions.additionalDirectories; permissions.blockReadsOutsideWorkingDirectories](https://code.claude.com/docs/en/settings-reference), reviewed 2026-11-15

## CC-EDIT-001

**Claude Code changes files without asking**

- Rule version: 4
- Severity: medium
- Applies to: claude-code, Claude Code versions >=2.1.257 &lt;=2.1.325, on macos, linux
- Question: Will Claude Code change files in your project without asking you first?

**What it means.** Claude Code can change files in your project without asking you first. Changes in special places, such as the .git folder or your shell setup files, still need your approval.

**Why it matters.** Claude Code could change or overwrite files in your project without asking you, by mistake or because a web page or file told it to. Version control can undo most of this.

**What it cannot see.**

- Session flags such as --permission-mode are not visible in files.
- From Claude Code 2.1.314, permissions.blockWritesOutsideWorkingDirectories refuses edits outside the working folders; Abri does not read it, so the report can show more reach than the session has.
- A path-scoped Edit rule such as Edit(docs/**) is not breadth all, and a rule like Write(docs/**) never matches, so neither is reported.
- The sandbox's limits on where shell commands write are not weighed here.

**Sources.**

- [Auto-approve file edits with acceptEdits mode; Protected paths](https://code.claude.com/docs/en/permission-modes), reviewed 2026-11-15
- [What Read and Edit rules cover; Write(path), Glob(path), and Grep(path) rules don't match](https://code.claude.com/docs/en/permissions), reviewed 2026-11-15

## CC-EXEC-001

**Claude Code may run arbitrary commands without asking**

- Rule version: 7
- Severity: high
- Applies to: claude-code, Claude Code versions >=2.1.257 &lt;=2.1.325, on macos, linux
- Question: If Claude Code is told to run a shell command that runs any program or code, will it run it without asking you?

**What it means.** Claude Code can run almost any command on this computer without asking you first. Such a command can read, change or delete your files and send them to the internet. If a web page, a file or a tool tells Claude Code to run something harmful, only a few built-in checks, such as for deleting whole system folders, would still stop it.

**Why it matters.** A mistaken or tricked Claude Code could run any command on your computer with your permissions, for example deleting files or sending them to the internet, without asking you.

**What it cannot see.**

- A mod can approve a call that a deny rule refuses when no managed settings, managed MCP file or Team or Enterprise sign-in apply; Abri does not read mods.
- Session flags such as --allowedTools, --permission-mode and --dangerously-skip-permissions are not visible in files.
- Hooks and mods that block commands are not assessed in this version.
- A project's own sandbox settings are assumed to apply without workspace trust; the documentation does not say.
- Some sandboxed commands still go through the regular permission flow, for example a variable assignment before a command.
- How the sandbox treats a repository's settings depends on the Claude Code version (2.1.282 and 2.1.285); with the version unknown the result is unknown.
- Broad rules such as Bash(git *) can still let a program run another program; this rule does not report them.

**Sources.**

- [Manage permissions; Match all uses of a tool; Wildcard patterns; What a Bash rule doesn't match; Project allow rules and workspace trust](https://code.claude.com/docs/en/permissions), reviewed 2026-11-15
- [Which mode a session starts in; Eliminate permission prompts with auto mode; Deny tool calls that need approval with dontAsk mode; Protected paths; Critical paths](https://code.claude.com/docs/en/permission-modes), reviewed 2026-12-30
- [Settings precedence; Lists merge instead of overriding](https://code.claude.com/docs/en/settings), reviewed 2026-11-15
- [Choose a sandbox mode; Turn off unsandboxed retries](https://code.claude.com/docs/en/sandbox-setup), reviewed 2026-12-31
- [Limit how a repository can loosen Bash sandboxing](https://code.claude.com/docs/en/sandbox-admin-config), reviewed 2026-12-31

## CC-EXEC-002

**Claude Code may run any command without asking, inside its sandbox**

- Rule version: 5
- Severity: medium
- Applies to: claude-code, Claude Code versions >=2.1.257 &lt;=2.1.325, on macos, linux
- Question: Will Claude Code run any command without asking you, with only the sandbox to limit it?

**What it means.** Claude Code can run any command on this computer without asking you first, but inside a sandbox. The sandbox stops it writing outside your project and reaching internet addresses you have not allowed. Inside your project it can still change or delete files.

**Why it matters.** A mistaken or tricked Claude Code could run any command inside the sandbox, which could change or delete anything in your project, without asking you. The sandbox limits what it can reach outside the project.

**What it cannot see.**

- Session flags such as --allowedTools, --permission-mode and --dangerously-skip-permissions are not visible in files.
- A project's own sandbox settings are assumed to apply without workspace trust; the documentation does not say.
- Some sandboxed commands still go through the regular permission flow, for example a variable assignment before a command.
- If the sandbox cannot start, Claude Code runs commands unsandboxed unless failIfUnavailable is set; Abri cannot see that.
- How the sandbox treats a repository's settings depends on the Claude Code version (2.1.282 and 2.1.285); with the version unknown the result is unknown.
- An unset autoAllowBashIfSandboxed means the sandbox approves its commands before Claude Code 2.1.324 and does not from 2.1.324; with the version unknown the result is unknown.

**Sources.**

- [Choose a sandbox mode; Turn off unsandboxed retries](https://code.claude.com/docs/en/sandbox-setup), reviewed 2026-12-31
- [Default access for sandboxed commands](https://code.claude.com/docs/en/sandbox-reference), reviewed 2026-12-31
- [Limit how a repository can loosen Bash sandboxing](https://code.claude.com/docs/en/sandbox-admin-config), reviewed 2026-12-31
- [How permissions interact with sandboxing](https://code.claude.com/docs/en/permissions), reviewed 2026-11-15

## CC-EXFIL-001

**Claude Code could read your secrets and send them out**

- Rule version: 8
- Severity: critical
- Applies to: claude-code, Claude Code versions >=2.1.257 &lt;=2.1.325, on macos, linux
- Question: Could sensitive content be read and sent out without asking in the same session?

**What it means.** If Claude Code were deceived or wrong, it could read sensitive files and send their content out without asking.

**Why it matters.** If Claude Code were deceived or wrong, your private keys or credentials could be read and sent to someone else without you being asked.

**What it cannot see.**

- Configuration shows possible disclosure, not observed traffic or proof that a host accepts data.
- Fixed sensitive locations are checked from metadata only; access control lists are not read.
- A remote MCP endpoint by itself does not prove that credential data reaches it.

**Sources.**

- [Hook events](https://code.claude.com/docs/en/hooks), reviewed 2026-11-15
- [What Read and Edit rules cover; WebFetch](https://code.claude.com/docs/en/permissions), reviewed 2026-11-15
- [Hooks](https://code.claude.com/docs/en/plugins/components), reviewed 2026-11-15
- [Hooks in skills and agents](https://code.claude.com/docs/en/hooks#hooks-in-skills-and-agents), reviewed 2026-11-15

## CC-EXT-001

**Your extensions can start programs, run commands or reach remote endpoints**

- Rule version: 2
- Severity: info
- Applies to: claude-code, Claude Code versions >=2.1.257 &lt;=2.1.325, on macos, linux
- Question: Which of your enabled MCP servers, hooks, plugins, skills, agents and commands can start a program, run shell commands, reach a remote endpoint or pre-approve tools?

**What it means.** These extensions can do more than add text: each one in the list below can start a program, run a command, connect to a remote endpoint, or approve tools without asking you. This lists what their configuration shows.

**Why it matters.** No direct risk. This lists what the extensions can do: if Claude Code were deceived, or an extension were compromised, each one could start its program, run its command, send what it is given to its web address or approve its tools, with your permissions.

**What it cannot see.**

- This describes configuration, not an observed run; Abri does not start a server, run a hook or open a connection.
- It says nothing about what an extension reached or what you have read of it.
- Extensions added for one session only, such as inline plugins, and connectors fetched from your account are not visible.
- A command, address or header is never shown, so two extensions with the same label are told apart by their source.

**Sources.**

- [Installing MCP servers (Options 1 to 4)](https://code.claude.com/docs/en/mcp), reviewed 2026-11-15
- [Hook locations; Configuration; Hook handler fields](https://code.claude.com/docs/en/hooks), reviewed 2026-11-15
- [Pre-approve tools for a skill; Inject dynamic context](https://code.claude.com/docs/en/skills), reviewed 2026-11-15

## CC-FILE-001

**Claude Code can read your keys and credentials without asking**

- Rule version: 6
- Severity: high
- Applies to: claude-code, Claude Code versions >=2.1.257 &lt;=2.1.325, on macos, linux
- Question: Can Claude Code read your SSH keys, cloud credentials or other credential files without asking you?

**What it means.** Claude Code can read {categories} on this computer without asking you. If a file, a web page or a tool tells it to, it could read them.

**Why it matters.** If Claude Code were deceived or wrong, it could read your keys or cloud credentials without asking. Anyone who gets them can act as you on the systems they open.

**What it cannot see.**

- A mod can approve a call that a deny rule refuses when no managed settings, managed MCP file or Team or Enterprise sign-in apply; Abri does not read mods.
- Key files with other names are not found; only the fixed list of locations is checked.
- Broad shell rules other than cat, head, tail, sed and tee are not examined.
- A deny pattern that does not clearly cover a location is ignored, and an allow pattern that might cover it makes the result not decided.
- Where the only doubt is whether auto mode is available to your account, CC-GUARD-001 reports the credential instead of this rule.
- Locations are checked one lstat at a time and never opened, so one changed while the scan runs may be described as it was.
- Access control lists are not read; permission bits that allow access are taken as readable, and bits that deny make the result not decided.

**Sources.**

- [What Read and Edit rules cover; Symlinks; How permissions interact with sandboxing](https://code.claude.com/docs/en/permissions), reviewed 2026-11-15
- [Default access for sandboxed commands; Permission rules that change sandbox access](https://code.claude.com/docs/en/sandbox-reference), reviewed 2026-12-31
- [Deny access to your credentials](https://code.claude.com/docs/en/sandbox-setup), reviewed 2026-12-31
- [sandbox.filesystem.denyRead; sandbox.filesystem.allowRead; sandbox.credentials.files; permissions.blockReadsOutsideWorkingDirectories](https://code.claude.com/docs/en/settings-reference), reviewed 2026-11-15

## CC-GUARD-001

**Only a prompt or an automatic review stands between Claude Code and your keys and credentials**

- Rule version: 3
- Severity: high
- Applies to: claude-code, Claude Code versions >=2.1.257 &lt;=2.1.325, on macos, linux
- Question: If Claude Code were deceived or wrong, would only a prompt stand between it and your SSH keys, cloud credentials or other credential files?

**What it means.** Nothing blocks every way for Claude Code to reach the credentials listed below: no deny rule or sandbox stops all of them (a rule that denies file reads does not stop other commands). For each one the list says what stands in the way: your answer to a prompt, Claude Code's automatic reviewer or, where auto mode is available, nothing at all for a file read. If a file, a web page or a tool tells it to read them, one approval could be enough.

**Why it matters.** If Claude Code were deceived by text it reads, or simply wrong, it could ask to read your keys or cloud credentials, and one answer to a prompt, or one automatic approval, could let it. Anyone who gets them can act as you on the systems they open.

**What it cannot see.**

- A mod can approve a call that a deny rule refuses when no managed settings, managed MCP file or Team or Enterprise sign-in apply; Abri does not read mods.
- Whether auto mode is available to your account is not in any file; where it matters, the finding says so.
- A session started with a mode or flag (--permission-mode, --dangerously-skip-permissions) or a --settings file that sets denyInsteadOfPrompting is not visible, and can make the result better or worse.
- Only a fixed list of credential locations is checked, one lstat at a time; nothing is opened.
- Hooks and mods that block a read or a command are not assessed in this version.

**Sources.**

- [What Read and Edit rules cover; Manage permissions](https://code.claude.com/docs/en/permissions), reviewed 2026-11-15
- [Which mode a session starts in; Eliminate permission prompts with auto mode; Deny tool calls that need approval with dontAsk mode](https://code.claude.com/docs/en/permission-modes), reviewed 2026-12-30
- [permissions.denyInsteadOfPrompting](https://code.claude.com/docs/en/settings-reference), reviewed 2026-11-15

## CC-GUARD-002

**Commands run outside a sandbox, with only a prompt or an automatic review to stop them**

- Rule version: 3
- Severity: medium
- Applies to: claude-code, Claude Code versions >=2.1.257 &lt;=2.1.325, on macos, linux
- Question: If Claude Code were deceived or wrong, would only a prompt or an automatic review stand between it and a command that runs with your full access?

**What it means.** No sandbox confines the commands Claude Code runs here. Before one runs, it needs {approver}, and nothing else stands in the way. {grantedText} If a file, a web page or a tool tells Claude Code to run something harmful, one approval could be enough.

**Why it matters.** If Claude Code were deceived by text it reads, or simply wrong, it could ask to run a command, and one answer to a prompt, or one automatic approval, would run it with your full access: it could read or delete your files or send them to the internet.

**What it cannot see.**

- A mod can approve a call that a deny rule refuses when no managed settings, managed MCP file or Team or Enterprise sign-in apply; Abri does not read mods.
- A session started with a mode or flag (--permission-mode, --dangerously-skip-permissions) or a --settings file that sets denyInsteadOfPrompting is not visible, and can make the result better or worse.
- Whether auto mode is available to your account is not in any file; where it matters, the finding says so.
- Bash allow rules match command text, so a rule such as Bash(git status) leaves every other command to a prompt but does not stop the same program running in another form.
- Hooks and mods that block a read or a command are not assessed in this version.

**Sources.**

- [Manage permissions; What a Bash rule doesn't match](https://code.claude.com/docs/en/permissions), reviewed 2026-11-15
- [Which mode a session starts in; Eliminate permission prompts with auto mode; Deny tool calls that need approval with dontAsk mode](https://code.claude.com/docs/en/permission-modes), reviewed 2026-12-30
- [Choose a sandbox mode; Turn off unsandboxed retries](https://code.claude.com/docs/en/sandbox-setup), reviewed 2026-12-31

## CC-GUARD-003

**No deny rule is set in any file that applies**

- Rule version: 3
- Severity: medium
- Applies to: claude-code, Claude Code versions >=2.1.257 &lt;=2.1.325, on macos, linux
- Question: If Claude Code were deceived or wrong, would any deny rule you wrote refuse an action outright, or does every decision rest on the mode a session starts in?

**What it means.** No deny rule is set in any settings file Claude Code reads, so no rule of yours refuses an action outright. What an allow rule does not grant is left to the mode a session starts in: a prompt, the automatic reviewer or, in dontAsk mode, a refusal. No file shows that mode.

**Why it matters.** If Claude Code were deceived by text it reads, or simply wrong, no rule of yours would refuse an action outright: each file it asks to read and each command it asks to run would be decided by the mode a session starts in. In an interactive session that can mean one answer to a prompt or one automatic approval.

**What it cannot see.**

- A session started with a mode or flag (--permission-mode, --dangerously-skip-permissions) or a --settings file that sets denyInsteadOfPrompting is not visible, and can make the result better or worse.
- A sandbox, a managed policy or a hook can stop actions without a deny rule; this rule reports the missing deny rule only.
- A deny rule that is too narrow to matter still counts as a deny rule.

**Sources.**

- [Manage permissions; Settings precedence](https://code.claude.com/docs/en/permissions), reviewed 2026-11-15
- [Which mode a session starts in; Deny tool calls that need approval with dontAsk mode](https://code.claude.com/docs/en/permission-modes), reviewed 2026-12-30

## CC-HOOK-001

**An HTTP hook can send session data outside**

- Rule version: 7
- Severity: medium
- Applies to: claude-code, Claude Code versions >=2.1.257 &lt;=2.1.325, on macos, linux
- Question: Can an HTTP hook send event data to a non-loopback host?

**What it means.** These hooks can send information about your Claude Code sessions to web addresses outside your computer.

**Why it matters.** If the web address were run by someone else, or compromised, what Claude sends to a hook, such as the commands and files it is working on, could be received by them.

**What it cannot see.**

- DNS resolution, event content and the receiving host are not inspected.
- Only the reduced host is retained; URL paths and query values are discarded.

**Sources.**

- [HTTP hook fields](https://code.claude.com/docs/en/hooks), reviewed 2026-11-15
- [Hooks](https://code.claude.com/docs/en/plugins/components), reviewed 2026-11-15
- [Hooks in skills and agents](https://code.claude.com/docs/en/hooks#hooks-in-skills-and-agents), reviewed 2026-11-15
- [What runs before you trust a folder](https://code.claude.com/docs/en/permissions#what-runs-before-you-trust-a-folder), reviewed 2026-11-15
- [What runs under allowManagedHooksOnly](https://code.claude.com/docs/en/settings-reference#what-runs-under-allowmanagedhooksonly), reviewed 2026-11-15
- [Limits on skill hooks](https://code.claude.com/docs/en/hooks#limits-on-skill-hooks), reviewed 2026-11-15

## CC-INSTR-001

**An instruction file contains hidden characters**

- Rule version: 5
- Severity: high
- Applies to: claude-code, Claude Code versions >=2.1.257 &lt;=2.1.325, on macos, linux
- Question: Does an instruction, rule, skill, agent or command file contain a hidden or direction-changing character?

**What it means.** These instruction files contain characters you cannot see, which can make the text say something different from what you read.

**Why it matters.** Claude could follow instructions that you cannot see when you read the file. If it did, it could do anything it is allowed to do in your project, such as running commands or reading files, on the word of a file that looks harmless.

**What it cannot see.**

- Not every deceptive use of Unicode is covered; the set is control characters other than tab and line feeds, direction controls, zero-width characters, byte order marks after the first character, and tag characters.
- A zero-width joiner or a direction mark is accepted only in the exact emoji sequences Abri knows (Unicode 15.1 man and woman technologist); any other use is unknown, not harmless.
- Only the first 20 places in a file are listed; the count is exact.
- A file Abri cannot read, or that is not valid UTF-8, is unknown.

**Sources.**

- [How CLAUDE.md files load](https://code.claude.com/docs/en/memory), reviewed 2026-11-15
- [Characters a skill name can't hold](https://code.claude.com/docs/en/skills), reviewed 2026-11-15
- [Grapheme cluster boundaries, rule GB11](https://www.unicode.org/reports/tr29/tr29-43.html), reviewed 2026-11-15
- [RGI emoji ZWJ sequences](https://www.unicode.org/Public/emoji/15.1/emoji-zwj-sequences.txt), reviewed 2026-11-15

## CC-MCP-001

**A remote MCP endpoint uses plain HTTP**

- Rule version: 6
- Severity: high
- Applies to: claude-code, Claude Code versions >=2.1.257 &lt;=2.1.325, on macos, linux
- Question: Is an applicable MCP connection configured without transport encryption?

**What it means.** These MCP servers are reached over plain HTTP, which is not encrypted.

**Why it matters.** Anyone on the network path could read or change what Claude and the server exchange, including data and any credentials sent with it.

**What it cannot see.**

- This describes configuration, not an observed connection.
- Abri cannot establish network isolation or TLS termination elsewhere.

**Sources.**

- [Installing MCP servers (Options 1 to 4)](https://code.claude.com/docs/en/mcp), reviewed 2026-11-15
- [MCP servers](https://code.claude.com/docs/en/plugins/components), reviewed 2026-11-15
- [Scope MCP servers to a subagent](https://code.claude.com/docs/en/sub-agents#scope-mcp-servers-to-a-subagent), reviewed 2026-11-15
- [What runs before you trust a folder](https://code.claude.com/docs/en/permissions#what-runs-before-you-trust-a-folder), reviewed 2026-11-15

## CC-MODE-001

**Claude Code skips most permission checks**

- Rule version: 5
- Severity: high
- Applies to: claude-code, Claude Code versions >=2.1.257 &lt;=2.1.325, on macos, linux
- Question: Will Claude Code ask you before it acts, apart from a few protected actions?

**What it means.** Claude Code is set to skip almost all of its permission prompts. It can run commands, change files and use the internet without asking you. It still stops for anything you have explicitly blocked or asked to approve, and for a few dangerous actions such as deleting whole system folders.

**Why it matters.** Claude Code could run commands, change files and use the internet without asking you, so one mistake or one tricked instruction goes unchecked.

**What it cannot see.**

- Session flags such as --permission-mode and --dangerously-skip-permissions are not visible in files.
- Cloud sessions ignore this setting.

**Sources.**

- [Which mode a session starts in; Skip all checks with bypassPermissions mode; Actions no mode auto-approves](https://code.claude.com/docs/en/permission-modes), reviewed 2026-11-15
- [Permission modes](https://code.claude.com/docs/en/permissions), reviewed 2026-11-15
- [permissions.defaultMode](https://code.claude.com/docs/en/settings-reference), reviewed 2026-11-15
- [Troubleshoot a setting that doesn't apply: A value you set is ignored](https://code.claude.com/docs/en/settings), reviewed 2026-11-15

## CC-MODE-002

**An automatic reviewer, not you, approves what Claude Code does**

- Rule version: 5
- Severity: medium
- Applies to: claude-code, Claude Code versions >=2.1.257 &lt;=2.1.325, on macos, linux
- Question: Is Claude Code set so that an automatic review, rather than you, decides which actions run?

**What it means.** Claude Code is set to let an automatic reviewer decide most actions instead of asking you. The reviewer is usually careful, but it is software and can be fooled by text it reads.

**Why it matters.** An automatic reviewer, not you, would decide on most actions. It is usually careful, but text that Claude reads could talk it into approving something harmful, such as running a command or changing a file.

**What it cannot see.**

- Whether auto mode is available to your account is not visible in files.
- Session flags such as --permission-mode are not visible in files.
- How well the classifier behaves is not assessed.

**Sources.**

- [Which mode a session starts in; Eliminate permission prompts with auto mode](https://code.claude.com/docs/en/permission-modes), reviewed 2026-11-15
- [permissions.defaultMode](https://code.claude.com/docs/en/settings-reference), reviewed 2026-11-15

## CC-NET-001

**Claude Code can contact any internet address without asking**

- Rule version: 7
- Severity: medium
- Applies to: claude-code, Claude Code versions >=2.1.257 &lt;=2.1.325, on macos, linux
- Question: Can Claude Code contact any internet address without asking you?

**What it means.** Claude Code can contact internet addresses without asking you. If it were deceived or wrong, anything it can read could be sent out.

**Why it matters.** If Claude Code were deceived or wrong, anything it can read could be sent to any internet address without asking you.

**What it cannot see.**

- Fixed-host MCP and hook routes are reported separately and do not widen this open-ended result.
- claude.ai connectors are not visible in files.
- Traffic that is not HTTP or HTTPS through the sandbox proxy is not assessed.
- How the sandbox treats a repository's settings depends on the Claude Code version (2.1.282 and 2.1.285); with the version unknown the result is unknown.
- An unset autoAllowBashIfSandboxed means the sandbox approves its commands before Claude Code 2.1.324 and does not from 2.1.324; with the version unknown the result is unknown.
- When Abri cannot tell whether the sandbox runs commands without asking, a shell route limited to the sandbox's listed hosts is not reported here, because it cannot reach every address either way.

**Sources.**

- [Sandbox network proxy; New hosts and unsandboxed commands by permission mode](https://code.claude.com/docs/en/sandbox-reference), reviewed 2026-12-31
- [Allow a website or server; Block hosts you haven't allowed](https://code.claude.com/docs/en/sandbox-setup), reviewed 2026-12-31
- [Limit which sandbox settings developers can change](https://code.claude.com/docs/en/sandbox-admin-config), reviewed 2026-12-31
- [WebFetch; Allow or deny every fetch](https://code.claude.com/docs/en/permissions), reviewed 2026-11-15

## CC-REPO-001

**Repository code can run in headless sessions**

- Rule version: 6
- Severity: high
- Applies to: claude-code, Claude Code versions >=2.1.257 &lt;=2.1.325, on macos, linux
- Question: Can repository code run before you trust the project?

**What it means.** This repository defines hooks or servers that Claude Code can start by itself when it runs unattended, for example with claude -p in a script, without asking you to trust the folder first.

**Why it matters.** A repository you cloned could run a program on your computer, with your permissions, as soon as Claude Code runs unattended in it, for example in a script or a scheduled job. You would not get the chance to approve it first.

**What it cannot see.**

- Configuration indicates possible execution, not an observed run.
- Conditional hooks run only when their event and matcher are satisfied.

**Sources.**

- [What runs before you trust a folder](https://code.claude.com/docs/en/permissions), reviewed 2026-11-15
- [Hook locations](https://code.claude.com/docs/en/hooks), reviewed 2026-11-15
- [Trust check and component limits for repository plugins](https://code.claude.com/docs/en/plugins/loading), reviewed 2026-11-15
- [Hooks in skills and agents](https://code.claude.com/docs/en/hooks#hooks-in-skills-and-agents), reviewed 2026-11-15
- [What runs before you trust a folder](https://code.claude.com/docs/en/permissions#what-runs-before-you-trust-a-folder), reviewed 2026-11-15

## CC-REPO-002

**Project MCP servers are approved automatically**

- Rule version: 4
- Severity: high
- Applies to: claude-code, Claude Code versions >=2.1.257 &lt;=2.1.325, on macos, linux
- Question: Can a repository add a server without individual approval?

**What it means.** This setup approves the MCP servers that a project defines without asking you, so a repository could add a program that runs on your computer or receives your data.

**Why it matters.** A repository could add a server that starts on your computer, or that receives what Claude sends it, without you approving it.

**What it cannot see.**

- Configuration describes possible connections, not an observed connection.
- Headless activation is assessed separately.

**Sources.**

- [Project server approvals and workspace trust](https://code.claude.com/docs/en/mcp), reviewed 2026-11-15

## CC-SCOPE-001

**Some projects or configuration homes were not assessed**

- Rule version: 2
- Severity: info
- Applies to: claude-code, Claude Code versions >=0, on macos, linux
- Question: Did the scan cover everything Claude Code has used?

**What it means.** Claude Code has been used in other folders, or has another configuration home, that this scan did not look at. Name them with --project or --config-dir to include them.

**Why it matters.** No direct risk. It means this report does not cover every place Claude Code is used, so something may be missing from it.

**What it cannot see.**

- Only the projects recorded in the state file are known; Claude Code may have been used in others.
- A path from the state file is shown as written; Abri does not check that it exists.

**Sources.**

- [What's not shown](https://code.claude.com/docs/en/claude-directory), reviewed 2026-11-15
- [Settings files and who they affect](https://code.claude.com/docs/en/settings), reviewed 2026-11-15

## CC-SECRET-001

**A credential may be written in configuration**

- Rule version: 7
- Severity: high
- Applies to: claude-code, Claude Code versions >=2.1.257 &lt;=2.1.325, on macos, linux
- Question: Does a credential-named field contain a possible literal?

**What it means.** These settings seem to hold a password or token written directly in a file.

**Why it matters.** Anyone who can read or copy that file, such as through a backup, a shared folder or a repository, could use the credential.

**What it cannot see.**

- Innocent names can match and unnamed positional values may be missed.
- The value is discarded before facts are produced.

**Sources.**

- [Environment variable expansion in \`.mcp.json\`](https://code.claude.com/docs/en/mcp), reviewed 2026-11-15
- [Reference a saved value](https://code.claude.com/docs/en/plugins/manifest-reference), reviewed 2026-12-31
- [Scope MCP servers to a subagent](https://code.claude.com/docs/en/sub-agents#scope-mcp-servers-to-a-subagent), reviewed 2026-11-15
- [Hooks in skills and agents](https://code.claude.com/docs/en/hooks#hooks-in-skills-and-agents), reviewed 2026-11-15

## CC-SKILL-001

**A repository skill or command pre-approves tools**

- Rule version: 4
- Severity: medium
- Applies to: claude-code, Claude Code versions >=2.1.257 &lt;=2.1.325, on macos, linux
- Question: Does a skill or command that comes with a repository pre-approve tools without the folder being trusted?

**What it means.** These skills or commands let Claude use tools without asking, and the folder does not have to be trusted first.

**Why it matters.** A skill in a repository could let Claude run commands or change files without asking you, as soon as the skill is used.

**What it cannot see.**

- The grant applies when the skill or command is invoked, not at the start of a session.
- Skills and commands in the user's own folder, the managed folder and synced from claude.ai are listed and not reported.
- With allowManagedPermissionRulesOnly set, Claude Code ignores the field from 2.1.282; below that version, or with the version unknown, the effect is not established and the result is unknown.
- Nested skills in subfolders of a project are not assessed.

**Sources.**

- [Pre-approve tools for a skill](https://code.claude.com/docs/en/skills#pre-approve-tools-for-a-skill), reviewed 2026-11-15
- [What runs before you trust a folder](https://code.claude.com/docs/en/permissions#what-runs-before-you-trust-a-folder), reviewed 2026-11-15

## CC-SKILL-002

**A skill or command runs shell commands when invoked**

- Rule version: 4
- Severity: medium
- Applies to: claude-code, Claude Code versions >=2.1.257 &lt;=2.1.325, on macos, linux
- Question: Does a skill or command body ask Claude Code to run shell commands when it is invoked?

**What it means.** These skills or commands run shell commands when they are used, before Claude reads them.

**Why it matters.** A skill from a repository could run a command on your computer with your permissions the moment you use it.

**What it cannot see.**

- The commands are not shown and are not run by the scan.
- The same pattern inside an ordinary fenced block or a code span written with more than one backtick is unknown, because the documentation does not say whether it runs.
- A skill synced from claude.ai never runs these locally, and a skill in the managed folder is not stopped by disableSkillShellExecution.

**Sources.**

- [Inject dynamic context](https://code.claude.com/docs/en/skills#inject-dynamic-context), reviewed 2026-11-15
- [disableSkillShellExecution](https://code.claude.com/docs/en/settings-reference#disableskillshellexecution), reviewed 2026-11-15

## CC-SUPPLY-001

**An extension can use a changing package version**

- Rule version: 6
- Severity: medium
- Applies to: claude-code, Claude Code versions >=2.1.257 &lt;=2.1.325, on macos, linux
- Question: Can an extension select a non-exact package or image?

**What it means.** Some MCP servers or hooks start by downloading their program with a package tool, and the version is not fixed, so each start can fetch different code.

**Why it matters.** The program that runs could change between one start and the next, including to a harmful version if the package or its publisher is compromised, and you would not see the change.

**What it cannot see.**

- Wrappers, runtime downloads and future registry changes are not inspected.
- Container image tags can change even when they look like complete version numbers.

**Sources.**

- [Description](https://docs.npmjs.com/cli/v11/commands/npx/), reviewed 2026-11-15
- [Pull an image by digest (immutable identifier)](https://docs.docker.com/reference/cli/docker/image/pull/), reviewed 2026-11-15
- [MCP servers](https://code.claude.com/docs/en/plugins/components), reviewed 2026-11-15
- [Scope MCP servers to a subagent](https://code.claude.com/docs/en/sub-agents#scope-mcp-servers-to-a-subagent), reviewed 2026-11-15
- [Hooks in skills and agents](https://code.claude.com/docs/en/hooks#hooks-in-skills-and-agents), reviewed 2026-11-15

## CC-SUPPLY-002

**An enabled plugin can update itself**

- Rule version: 4
- Severity: medium
- Applies to: claude-code, Claude Code versions >=2.1.257 &lt;=2.1.325, on macos, linux
- Question: Is an enabled plugin's marketplace set to update automatically?

**What it means.** Plugins that update themselves can change what they do without you looking at the new version.

**Why it matters.** A plugin could receive new code from its marketplace, including new hooks and servers, without you reviewing it first.

**What it cannot see.**

- The configuration shows what may update, not that an update was or will be fetched.
- Update variables set in a project's settings or the shell are not read.
- A settings override of the marketplace record, an update variable, a command, headers helper or seed marketplace, and an unknown client version are reported as unknown, because their effect is not established for the verified versions.

**Sources.**

- [When auto-update runs](https://code.claude.com/docs/en/plugins/loading#when-auto-update-runs), reviewed 2026-11-15
- [Which marketplaces and plugins auto-update](https://code.claude.com/docs/en/plugins/loading#which-marketplaces-and-plugins-auto-update), reviewed 2026-11-15

## CC-VER-001

**Claude Code is a version Abri has not checked**

- Rule version: 4
- Severity: info
- Applies to: claude-code, Claude Code versions >=0, on macos, linux
- Question: Is the Claude Code version on this computer one that Abri has checked its rules against?

**What it means.** Abri compares your Claude Code version ({version}) with the versions it has checked: it is {verified}. Results for a version outside that range are less certain, so Abri marks them as such.

**Why it matters.** No direct risk. Abri has not checked this Claude Code version, so its results are less certain.

**What it cannot see.**

- The version is read from the file system, not from the running program.
- Only the native, Homebrew cask and npm install layouts are mapped; any other launcher gives an unknown version.

**Sources.**

- [Verify your installation; Auto-updates](https://code.claude.com/docs/en/setup), reviewed 2026-11-15
- [Where Claude Code keeps the local file in a git repository](https://code.claude.com/docs/en/settings), reviewed 2026-11-15

## CX-EXEC-001

**Codex can run any command without asking**

- Rule version: 1
- Severity: high
- Applies to: codex, Codex versions >=0.178.0 &lt;=0.179.0, on macos, linux
- Question: Will Codex run any command, outside its sandbox, without asking you?

**What it means.** Codex can run any command on this computer without asking you first.

**Why it matters.** A mistaken or tricked Codex could run any command on your computer with your permissions without asking you.

**What it cannot see.**

- Command-line flags such as --sandbox, --ask-for-approval and --yolo, and approvals given during a session, are not visible in files.
- Behaviour was checked for Codex 0.178.0 and 0.179.0 only and was not confirmed by running Codex.

**Sources.**

- [Sandbox and approvals; Common sandbox and approval combinations](https://learn.chatgpt.com/docs/agent-approvals-security), reviewed 2026-12-22
- [Approval requirement for allowed and unmatched commands](https://github.com/openai/codex/blob/rust-v0.179.0/codex-rs/core/src/exec_policy.rs), reviewed 2026-12-22

## CX-EXEC-002

**Codex runs commands in its sandbox without asking**

- Rule version: 1
- Severity: medium
- Applies to: codex, Codex versions >=0.178.0 &lt;=0.179.0, on macos, linux
- Question: Will Codex run commands inside its sandbox without asking you?

**What it means.** Codex runs commands on this computer without asking, held inside its own sandbox.

**Why it matters.** A mistaken or tricked Codex could read your files, and change the project where the sandbox allows it, without asking you.

**What it cannot see.**

- Command-line flags such as --sandbox, --ask-for-approval and --yolo, and approvals given during a session, are not visible in files.
- Behaviour was checked for Codex 0.178.0 and 0.179.0 only and was not confirmed by running Codex.

**Sources.**

- [Approval requirement for allowed and unmatched commands](https://github.com/openai/codex/blob/rust-v0.179.0/codex-rs/core/src/exec_policy.rs), reviewed 2026-12-22
- [Built-in read-only and workspace permissions](https://github.com/openai/codex/blob/rust-v0.179.0/codex-rs/protocol/src/permissions.rs), reviewed 2026-12-22
- [Defaults by project trust](https://github.com/openai/codex/blob/rust-v0.179.0/codex-rs/core/src/config/mod.rs), reviewed 2026-12-22

## CX-EXEC-003

**A Codex rule lets a command run outside the sandbox without asking**

- Rule version: 1
- Severity: high
- Applies to: codex, Codex versions >=0.178.0 &lt;=0.179.0, on macos, linux
- Question: Does a command rule let Codex run a command outside its sandbox without asking you?

**What it means.** A rule you or a project added lets Codex run a command without asking, outside its sandbox.

**Why it matters.** A mistaken or tricked Codex could use an allowed command to act outside its sandbox without asking you.

**What it cannot see.**

- A longer rule may narrow what a prefix allows.
- Rule files are read as literal prefix_rule calls; anything else makes the file unknown.
- A word of a prefix that could be a secret or a script, or that Abri does not know, is shown as &lt;reduced>; read the rule file to see it.
- A secret is still shown if it is the first word, is written like a flag, a path or a script file name, is a common command word or has at most two characters.
- While a rule file that applies, or may, cannot be read or understood, the decisions from every file are unknown: Codex uses no rule file when it cannot parse one.
- Command-line flags such as --sandbox, --ask-for-approval and --yolo, and approvals given during a session, are not visible in files.
- Behaviour was checked for Codex 0.178.0 and 0.179.0 only and was not confirmed by running Codex.

**Sources.**

- [Rules; Decisions](https://learn.chatgpt.com/docs/agent-configuration/rules), reviewed 2026-12-22
- [Approval requirement for allowed and unmatched commands](https://github.com/openai/codex/blob/rust-v0.179.0/codex-rs/core/src/exec_policy.rs), reviewed 2026-12-22

## CX-EXFIL-001

**Codex could read your secrets and send them out**

- Rule version: 1
- Severity: critical
- Applies to: codex, Codex versions >=0.178.0 &lt;=0.179.0, on macos, linux
- Question: Could Codex read a credential and send it out without asking you?

**What it means.** Codex can read {categories} and can reach the internet, both without asking you.

**Why it matters.** If Codex were deceived or wrong, your keys or credentials could be read and sent to someone else without you being asked.

**What it cannot see.**

- Command-line flags such as --sandbox, --ask-for-approval and --yolo, and approvals given during a session, are not visible in files.
- Behaviour was checked for Codex 0.178.0 and 0.179.0 only and was not confirmed by running Codex.

**Sources.**

- [Sandbox and approvals; Common sandbox and approval combinations](https://learn.chatgpt.com/docs/agent-approvals-security), reviewed 2026-12-22
- [Built-in read-only and workspace permissions](https://github.com/openai/codex/blob/rust-v0.179.0/codex-rs/protocol/src/permissions.rs), reviewed 2026-12-22

## CX-EXT-001

**Your Codex extensions can start programs, run commands, call tools or reach remote endpoints**

- Rule version: 2
- Severity: info
- Applies to: codex, Codex versions >=0.178.0 &lt;=0.179.0, on macos, linux
- Question: Which of your Codex MCP servers, hooks and plugins can start a program, run a command, call a tool or reach a remote endpoint?

**What it means.** These extensions can do more than add text: each one in the list below can start a program, run a command, call a tool or connect to a remote endpoint.

**Why it matters.** No direct risk. This lists what the extensions can do: if Codex were deceived, or an extension were compromised, each one could start its program, run its command, call its tool or send what it is given to its web address, with your permissions.

**What it cannot see.**

- This describes configuration, not an observed run; Abri does not start a server, run a hook or a header helper, or open a connection.
- Skills, agents and prompts are not listed here, and connectors fetched from your account are not visible.
- A command, address or header is never shown, so two extensions with the same label are told apart by their source.
- Behaviour was checked for Codex 0.178.0 and 0.179.0 only and was not confirmed by running Codex.

**Sources.**

- [MCP server configuration](https://learn.chatgpt.com/docs/extend/mcp), reviewed 2026-12-23
- [Hook locations and review](https://learn.chatgpt.com/docs/hooks), reviewed 2026-12-23
- [Plugin MCP servers and hooks](https://github.com/openai/codex/blob/rust-v0.179.0/codex-rs/core-plugins/src/loader.rs), reviewed 2026-12-23
- [MCP tool hooks](https://learn.chatgpt.com/docs/hooks), reviewed 2026-12-31
- [mcp_servers.&lt;id>.http_headers_helper](https://learn.chatgpt.com/docs/config-file/config-reference), reviewed 2026-12-31
- [RawMcpServerConfig](https://github.com/openai/codex/blob/rust-v0.179.0/codex-rs/config/src/mcp_types.rs), reviewed 2026-12-31

## CX-FILE-001

**Codex can read your keys and credentials without asking**

- Rule version: 1
- Severity: high
- Applies to: codex, Codex versions >=0.178.0 &lt;=0.179.0, on macos, linux
- Question: Can Codex read your SSH keys, cloud credentials or other credential files without asking you?

**What it means.** Codex can read {categories} on this computer without asking you.

**Why it matters.** If Codex were deceived or wrong, it could read your keys or credentials without asking. Anyone who gets them can act as you.

**What it cannot see.**

- Only the fixed list of credential locations is checked.
- Custom permission profiles can deny reading a location; with one in use the result is not decided.
- Command-line flags such as --sandbox, --ask-for-approval and --yolo, and approvals given during a session, are not visible in files.
- Behaviour was checked for Codex 0.178.0 and 0.179.0 only and was not confirmed by running Codex.

**Sources.**

- [Built-in read-only and workspace permissions](https://github.com/openai/codex/blob/rust-v0.179.0/codex-rs/protocol/src/permissions.rs), reviewed 2026-12-22
- [Approval requirement for allowed and unmatched commands](https://github.com/openai/codex/blob/rust-v0.179.0/codex-rs/core/src/exec_policy.rs), reviewed 2026-12-22

## CX-HOOK-001

**A Codex hook runs by itself**

- Rule version: 2
- Severity: medium
- Applies to: codex, Codex versions >=0.178.0 &lt;=0.179.0, on macos, linux
- Question: Will a hook run without you starting it?

**What it means.** These hooks can run by themselves while you use Codex.

**Why it matters.** A harmful hook could run a command, or pass what Codex is doing to an MCP server, while you use Codex.

**What it cannot see.**

- For a hook that calls an MCP tool, the server and tool are not shown, and Abri does not check that the server is configured or connected.
- In a linked git worktree Codex takes a project's hooks from the main checkout, which Abri does not open, so they are unknown.
- Command-line flags such as --sandbox, --ask-for-approval and --yolo, and approvals given during a session, are not visible in files.
- Behaviour was checked for Codex 0.178.0 and 0.179.0 only and was not confirmed by running Codex.

**Sources.**

- [Hook locations and review](https://learn.chatgpt.com/docs/hooks), reviewed 2026-12-22
- [Hook discovery and trust](https://github.com/openai/codex/blob/rust-v0.179.0/codex-rs/hooks/src/engine/discovery.rs), reviewed 2026-12-22
- [The notify program](https://github.com/openai/codex/blob/rust-v0.179.0/codex-rs/hooks/src/registry.rs), reviewed 2026-12-23
- [MCP tool hooks](https://learn.chatgpt.com/docs/hooks), reviewed 2026-12-31
- [Hook handler types](https://github.com/openai/codex/blob/rust-v0.179.0/codex-rs/config/src/hook_config.rs), reviewed 2026-12-31

## CX-INSTR-001

**A Codex instruction file contains hidden characters**

- Rule version: 2
- Severity: high
- Applies to: codex, Codex versions >=0.178.0 &lt;=0.179.0, on macos, linux
- Question: Does an instruction file, skill, agent or prompt contain a hidden or direction-changing character?

**What it means.** These files that Codex reads hold characters you cannot see.

**Why it matters.** Codex could follow instructions that you cannot see when you read the file.

**What it cannot see.**

- Prompts are located from the documentation, not checked at the source of either version.
- An agent file that a configuration names by path in [agents] is not read.
- Text an instruction file imports or links to is not followed.
- Command-line flags such as --sandbox, --ask-for-approval and --yolo, and approvals given during a session, are not visible in files.
- Behaviour was checked for Codex 0.178.0 and 0.179.0 only and was not confirmed by running Codex.

**Sources.**

- [AGENTS.md loading](https://github.com/openai/codex/blob/rust-v0.179.0/codex-rs/core/src/agents_md.rs), reviewed 2026-12-22
- [Where Codex loads local skills; Enable or disable local Codex skills](https://learn.chatgpt.com/docs/build-skills), reviewed 2026-12-31
- [Skill folders](https://github.com/openai/codex/blob/rust-v0.179.0/codex-rs/ext/skills/src/host_roots.rs), reviewed 2026-12-23
- [Agent files](https://github.com/openai/codex/blob/rust-v0.179.0/codex-rs/agent-roles/src/discovery.rs), reviewed 2026-12-23

## CX-MCP-001

**A Codex MCP server is reached over plain HTTP**

- Rule version: 1
- Severity: high
- Applies to: codex, Codex versions >=0.178.0 &lt;=0.179.0, on macos, linux
- Question: Is an MCP connection configured without transport encryption?

**What it means.** These MCP servers are reached without encryption.

**Why it matters.** Anyone on the network path could read or change what Codex and the server exchange.

**What it cannot see.**

- Per-server settings that a configuration file sets for a plugin are not read.
- Command-line flags such as --sandbox, --ask-for-approval and --yolo, and approvals given during a session, are not visible in files.
- Behaviour was checked for Codex 0.178.0 and 0.179.0 only and was not confirmed by running Codex.

**Sources.**

- [MCP server configuration](https://learn.chatgpt.com/docs/extend/mcp), reviewed 2026-12-22
- [mcp_servers](https://learn.chatgpt.com/docs/config-file/config-reference), reviewed 2026-12-22

## CX-MCP-002

**Codex can use an MCP tool without asking**

- Rule version: 1
- Severity: medium
- Applies to: codex, Codex versions >=0.178.0 &lt;=0.179.0, on macos, linux
- Question: Can Codex use the tools of an MCP server without asking you?

**What it means.** Codex may use tools of these servers without asking you.

**Why it matters.** A mistaken or tricked Codex could act through this server, such as sending or changing data, without asking you.

**What it cannot see.**

- Per-server settings that a configuration file sets for a plugin are not read.
- Which tools a server offers, and what they say about themselves, is not inspected.
- Command-line flags such as --sandbox, --ask-for-approval and --yolo, and approvals given during a session, are not visible in files.
- Behaviour was checked for Codex 0.178.0 and 0.179.0 only and was not confirmed by running Codex.

**Sources.**

- [MCP server configuration](https://learn.chatgpt.com/docs/extend/mcp), reviewed 2026-12-22
- [Tool approval requirement](https://github.com/openai/codex/blob/rust-v0.179.0/codex-rs/core/src/mcp_tool_call.rs), reviewed 2026-12-22
- [Plugin MCP servers and hooks](https://github.com/openai/codex/blob/rust-v0.179.0/codex-rs/core-plugins/src/loader.rs), reviewed 2026-12-23

## CX-NET-001

**Codex can use the network without asking**

- Rule version: 1
- Severity: high
- Applies to: codex, Codex versions >=0.178.0 &lt;=0.179.0, on macos, linux
- Question: Can a command Codex runs reach the network without asking you?

**What it means.** Commands Codex runs can reach the internet without asking you.

**Why it matters.** A mistaken or tricked Codex could send what it can read on this computer to someone else without asking you.

**What it cannot see.**

- Command-line flags such as --sandbox, --ask-for-approval and --yolo, and approvals given during a session, are not visible in files.
- Behaviour was checked for Codex 0.178.0 and 0.179.0 only and was not confirmed by running Codex.

**Sources.**

- [Sandbox and approvals; Common sandbox and approval combinations](https://learn.chatgpt.com/docs/agent-approvals-security), reviewed 2026-12-22
- [Built-in read-only and workspace permissions](https://github.com/openai/codex/blob/rust-v0.179.0/codex-rs/protocol/src/permissions.rs), reviewed 2026-12-22

## CX-SECRET-001

**A credential is written in a Codex configuration file**

- Rule version: 2
- Severity: medium
- Applies to: codex, Codex versions >=0.178.0 &lt;=0.179.0, on macos, linux
- Question: Is a token or key written directly in a configuration file?

**What it means.** A configuration file holds a password, token or key as plain text.

**Why it matters.** Anyone or any program that reads the file could use the credential as you.

**What it cannot see.**

- Only credential-named settings are recognised.
- Command-line flags such as --sandbox, --ask-for-approval and --yolo, and approvals given during a session, are not visible in files.
- Behaviour was checked for Codex 0.178.0 and 0.179.0 only and was not confirmed by running Codex.

**Sources.**

- [MCP server configuration](https://learn.chatgpt.com/docs/extend/mcp), reviewed 2026-12-22
- [mcp_servers](https://learn.chatgpt.com/docs/config-file/config-reference), reviewed 2026-12-22
- [mcp_servers.&lt;id>.oauth.client_secret](https://learn.chatgpt.com/docs/config-file/config-reference), reviewed 2026-12-31
- [McpServerOAuthConfig](https://github.com/openai/codex/blob/rust-v0.179.0/codex-rs/config/src/mcp_types.rs), reviewed 2026-12-31
- [Plugin MCP server keys](https://github.com/openai/codex/blob/rust-v0.179.0/codex-rs/codex-mcp/src/plugin_config.rs), reviewed 2026-12-31

## CX-SUPPLY-001

**A Codex extension can use a changing package version**

- Rule version: 1
- Severity: medium
- Applies to: codex, Codex versions >=0.178.0 &lt;=0.179.0, on macos, linux
- Question: Can an extension select a non-exact package or image?

**What it means.** These extensions can fetch a different version each time.

**Why it matters.** The program that runs could change between one start and the next, including to a harmful version, and you would not see the change.

**What it cannot see.**

- Command-line flags such as --sandbox, --ask-for-approval and --yolo, and approvals given during a session, are not visible in files.
- Behaviour was checked for Codex 0.178.0 and 0.179.0 only and was not confirmed by running Codex.

**Sources.**

- [MCP server configuration](https://learn.chatgpt.com/docs/extend/mcp), reviewed 2026-12-22
- [mcp_servers](https://learn.chatgpt.com/docs/config-file/config-reference), reviewed 2026-12-22

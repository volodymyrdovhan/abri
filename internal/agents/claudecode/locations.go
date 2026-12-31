// Package claudecode holds Claude Code's location table (data, per operating system) and the
// collected-configuration types its collector and interpreter share. It names no OS path.
package claudecode

import "github.com/volodymyrdovhan/abri/internal/platform"

// Agent is the agent name used in contexts and findings.
const Agent = "claude-code"

// Location is a path relative to a platform anchor, slash-separated.
type Location struct {
	Anchor platform.Anchor
	Path   string
}

// Table is one operating system's row of the location table (research R1).
type Table struct {
	OS          platform.OS
	Enabled     bool
	ManagedDir  Location
	PolicyStore platform.PolicyStore
	DefaultHome Location
	// StateFile is the default home's state file; any other home keeps it inside the home as
	// HomeStateFile (the Claude Code documentation names the second form, research P114).
	StateFile Location
	// LauncherDirs are searched for the claude launcher, in order, when the request supplies no
	// search path (spec FR-209).
	LauncherDirs []Location
	// CredentialFile is the sign-in credential file inside a configuration home, checked from
	// metadata like every credential location; "" where the system keeps it elsewhere.
	CredentialFile string
	// HostSandbox says the sandbox needs programs or kernel features of the system that files do
	// not show, so a configured sandbox is not taken as one that works.
	HostSandbox bool
}

// Files inside a configuration home, a project or the managed directory, slash-separated and
// the same on every operating system.
const (
	UserSettingsFile    = "settings.json"
	RemoteSettingsFile  = "remote-settings.json"
	ProjectClaudeDir    = ".claude"
	ProjectSharedFile   = ".claude/settings.json"
	ProjectLocalFile    = ".claude/settings.local.json"
	ProjectMCPFile      = ".mcp.json"
	ManagedSettingsFile = "managed-settings.json"
	ManagedMCPFile      = "managed-mcp.json"
	ManagedDropInDir    = "managed-settings.d"
	// PluginDir is the plugin root inside a configuration home; the two record files sit directly
	// inside it (research R9, S47).
	PluginDir             = "plugins"
	InstalledPluginsFile  = "installed_plugins.json"
	KnownMarketplacesFile = "known_marketplaces.json"
	// PluginCacheDirVariable moves the plugin root; Abri never opens what it names.
	PluginCacheDirVariable = "CLAUDE_CODE_PLUGIN_CACHE_DIR"
	// Default plugin component locations inside one installed plugin (research R9).
	PluginManifestFile = ".claude-plugin/plugin.json"
	PluginHooksFile    = "hooks/hooks.json"
	PluginMCPFile      = ".mcp.json"
	PluginLSPFile      = ".lsp.json"
	PluginMonitorsFile = "monitors/monitors.json"
	PluginSkillsDir    = "skills"
	PluginAgentsDir    = "agents"
	PluginCommandsDir  = "commands"
	// Instruction files. A memory file sits in a project directory, a parent of it, or a
	// configuration home; the project forms below sit under the project's ProjectClaudeDir.
	MemoryFile        = "CLAUDE.md"
	LocalMemoryFile   = "CLAUDE.local.md"
	AgentsFile        = "AGENTS.md"
	DotMemoryFile     = ".claude/CLAUDE.md"
	DotAgentsFile     = ".claude/AGENTS.md"
	InstructionRules  = "rules"
	InstructionSkills = "skills"
	InstructionAgents = "agents"
	InstructionCmds   = "commands"
	SkillFile         = "SKILL.md"
	// SyncedSkillsDir holds skills downloaded from claude.ai, inside the skills directory.
	SyncedSkillsDir = "synced"
	// Settings keys read for instructions (research C72, C75, C78).
	// ExternalIncludesApprovedKey is the per-project state key that records approval of imports of
	// files outside the project (research R14). It is the only approval key Abri reads.
	ExternalIncludesApprovedKey = "hasClaudeMdExternalIncludesApproved"
	DisableSkillShellKey        = "disableSkillShellExecution"
	ClaudeMdKey                 = "claudeMd"
	ClaudeMdExcludesKey         = "claudeMdExcludes"
	PluginConfigsKey            = "pluginConfigs"
	// AgentsMDPluginID is the built-in plugin that reads AGENTS.md; AgentsMDLegacyPluginID its ID
	// before 2.1.285. InstructionFilesOption is the option naming which files load.
	AgentsMDPluginID       = "cc-plugin-agents-md@builtin"
	AgentsMDLegacyPluginID = "agents-md@builtin"
	InstructionFilesOption = "instructionFiles"
	// HomeStateFile is the state file's name inside a configuration home.
	HomeStateFile = ".claude.json"
	// LauncherName is the program name searched for on the search path.
	LauncherName = "claude"
	// NativeVersionsDir is where the native installer keeps versions, relative to the install
	// owner's home: a launcher link into <this>/<version> names the version (spec FR-209).
	NativeVersionsDir = ".local/share/claude/versions"
	// LauncherBinDir is the folder of an install prefix that holds the launcher link of a Homebrew
	// cask or of a global npm install.
	LauncherBinDir = "bin"
	// CaskVersionsDir is where the Homebrew cask keeps versions, relative to the install prefix: a
	// link to <this>/<version>/<LauncherName> names the version.
	CaskVersionsDir = "Caskroom/claude-code"
	// NPMPackage is the npm package of Claude Code, and NPMPackageDir its folder in a global
	// install, relative to the prefix. The version is in the folder's package.json.
	NPMPackage    = "@anthropic-ai/claude-code"
	NPMPackageDir = "lib/node_modules/" + NPMPackage
	// NPMLauncherTarget is the file of the package that the launcher link points at.
	NPMLauncherTarget = "bin/claude.exe"
)

// SearchPathLabel names the program search path as a source, for a version that no launcher on it
// supplies.
const SearchPathLabel = "the program search path"

// ConfigDirVariable is the environment variable that moves the configuration home.
const ConfigDirVariable = "CLAUDE_CONFIG_DIR"

// Locations is the table. Only enabled rows are used; the others are recorded from the
// documentation for the phases that enable them.
var Locations = []Table{
	{
		OS:          platform.MacOS,
		Enabled:     true,
		ManagedDir:  Location{Anchor: platform.AnchorSystemConfig, Path: "ClaudeCode"},
		PolicyStore: platform.PolicyStore{Kind: platform.PolicyProfileDomain, Name: "com.anthropic.claudecode"},
		DefaultHome: Location{Anchor: platform.AnchorHome, Path: ".claude"},
		StateFile:   Location{Anchor: platform.AnchorHome, Path: ".claude.json"},
		LauncherDirs: []Location{
			{Anchor: platform.AnchorHome, Path: ".local/bin"},
			{Anchor: platform.AnchorRoot, Path: "opt/homebrew/bin"},
			{Anchor: platform.AnchorRoot, Path: "usr/local/bin"},
		},
	},
	{
		OS:          platform.Linux,
		ManagedDir:  Location{Anchor: platform.AnchorSystemConfig, Path: "claude-code"},
		DefaultHome: Location{Anchor: platform.AnchorHome, Path: ".claude"},
	},
	{
		OS:          platform.Windows,
		ManagedDir:  Location{Anchor: platform.AnchorProgramFiles, Path: "ClaudeCode"},
		PolicyStore: platform.PolicyStore{Kind: platform.PolicyRegistryKey, Name: `HKLM\SOFTWARE\Policies\ClaudeCode`},
		DefaultHome: Location{Anchor: platform.AnchorHome, Path: ".claude"},
	},
}

// For returns the enabled row for an operating system.
func For(os platform.OS) (Table, bool) {
	for _, t := range Locations {
		if t.OS == os && t.Enabled {
			return t, true
		}
	}
	return Table{}, false
}

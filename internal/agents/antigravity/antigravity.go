// Package antigravity holds the Antigravity CLI's location table (data, per operating system) and the
// collected-configuration types its collector and interpreter share. It names no OS path outside
// the table. The "research" references are to the private research notes of this support.
package antigravity

import (
	"github.com/volodymyrdovhan/abri/internal/agents/hidden"
	"github.com/volodymyrdovhan/abri/internal/facts"
	"github.com/volodymyrdovhan/abri/internal/platform"
)

// Location is a path relative to a platform anchor, slash-separated.
type Location struct {
	Anchor platform.Anchor
	Path   string
}

// Table is one operating system's row of the location table (research G1, G22, G33).
type Table struct {
	OS          platform.OS
	DefaultHome Location
	// UserSkills is the skill folder shared with other tools.
	UserSkills   Location
	LauncherDirs []Location
	// HostSandbox says the terminal sandbox depends on kernel features of the system that files do
	// not show. Without them a sandboxed command asks instead.
	HostSandbox bool
	// Credentials are credential locations of this system beyond the rule pack's list.
	Credentials []facts.SensitiveLocation
}

var tables = map[platform.OS]Table{
	platform.MacOS: {
		OS:           platform.MacOS,
		DefaultHome:  Location{platform.AnchorHome, ".gemini"},
		UserSkills:   Location{platform.AnchorHome, ".agents/skills"},
		LauncherDirs: []Location{{platform.AnchorHome, ".local/bin"}},
	},
}

// For returns the row of an operating system.
func For(os platform.OS) (Table, bool) {
	t, ok := tables[os]
	return t, ok
}

// Names inside a .gemini folder, slash-separated, the same on every operating system.
const (
	// CLIDir holds the CLI's settings and SharedDir the customisations every Antigravity product
	// uses.
	CLIDir    = "antigravity-cli"
	SharedDir = "config"

	SettingsFile = CLIDir + "/settings.json"
	ConfigFile   = SharedDir + "/config.json"
	// ProjectsDir holds one file of settings and rules for each project; the one a session runs in by
	// default is default-cli-project.json.
	ProjectsDir = SharedDir + "/projects"

	LauncherName = "agy"
)

// Settings are the keys Abri reads from settings.json, reduced at the parse boundary. A nil pointer
// is a key the file does not set.
type Settings struct {
	Mode         *string
	Permission   *string
	Sandbox      *bool
	NonWorkspace *bool
	Rules        []Rule
	// Trusted are the folders the user trusted, as written.
	Trusted  []string
	Programs []Program
	// Literals names the settings that hold a credential as written, never its value.
	Literals []string
}

// Rule decisions, from the least strict.
const (
	DecisionAllow = "allow"
	DecisionAsk   = "ask"
	DecisionDeny  = "deny"
)

// Actions of a permission rule.
const (
	ActionRead        = "read_file"
	ActionWrite       = "write_file"
	ActionReadURL     = "read_url"
	ActionExecuteURL  = "execute_url"
	ActionCommand     = "command"
	ActionUnsandboxed = "unsandboxed"
	ActionMCP         = "mcp"
)

// Rule is one action(target) permission rule.
type Rule struct {
	Action, Decision string
	// All says the target is every one, and Regex that it is a pattern, whose text is not kept.
	All, Regex bool
	// Words are the reduced words of a command; Target is the path, host or server/tool of any other
	// action.
	Words  []string
	Target string
	// Prints says whether a command rule lets a program that prints files run.
	Prints Printing
}

// Printing says which files the programs a command rule takes in can print.
type Printing int

// Printing values. PrintsSome is for a rule that names a file, which others may follow, and for one
// whose program could not be told.
const (
	PrintsNothing Printing = iota
	PrintsSome
	PrintsAny
)

// Program is a command the settings run by themselves: the status line or the title.
type Program struct {
	Key                           string
	Command                       string
	Enabled                       bool
	Literals                      []string
	Runner, RunnerResult, Package string
}

// Document is the settings file of one home.
type Document struct {
	Source   facts.Source
	Settings Settings
}

// Readable says whether the settings are what the file says: it was read, or does not exist.
func (d Document) Readable() bool { return d.Source.State != facts.StateUnknown }

// Config is the shared config.json: which plugins are on, and whether it may hold permission rules,
// whose layout is not documented (research G18).
type Config struct {
	Source  facts.Source
	Plugins map[string]bool
	Rules   bool
}

// Server is one MCP server entry.
type Server struct {
	Name string
	// Command is the reduced command word; Host and Scheme are all that is kept of a URL.
	Command, Scheme, Host         string
	Disabled, Loopback, Invalid   bool
	Literals                      []string
	Runner, RunnerResult, Package string
	// Use, EnvNames and WorkingDirectory serve the latest version check alone.
	Use              *facts.PackageUse
	EnvNames         []string
	WorkingDirectory bool
}

// EventPreToolUse is the hook event before a tool call, whose handler may approve it.
const EventPreToolUse = "PreToolUse"

// Hook is one hook handler. Name is the group's, Index its position in the group's event.
type Hook struct {
	Name, Event, Command          string
	Index                         int
	Disabled, Invalid             bool
	Literals                      []string
	Runner, RunnerResult, Package string
	// Use serves the latest version check alone.
	Use *facts.PackageUse
}

// ServerFile and HookFile are one file each.
type (
	ServerFile struct {
		Source  facts.Source
		Servers []Server
	}
	HookFile struct {
		Source facts.Source
		Hooks  []Hook
	}
)

// Folder is a customisation folder: the shared one of a home, an .agents folder of a project, or a
// plugin (research G22, G31). A file that does not exist has a source without an identifier.
type Folder struct {
	Servers      ServerFile
	Hooks        HookFile
	Plugins      []Plugin
	Instructions []Instruction
	// Elsewhere are the files that load customisations from places Abri does not follow, and the
	// places that could not be searched (research G26).
	Elsewhere []facts.Source
}

// Plugin is one folder of a plugins folder.
type Plugin struct {
	// Name is the folder's, which the settings use, and Title the manifest's, which names its servers.
	Name, Title, Version string
	// Source is the plugin's folder: unknown means that what it adds could not be told.
	Source   facts.Source
	Disabled bool
	Folder   Folder
}

// Kinds of instruction file.
const (
	KindGuidance = "instructions"
	KindRule     = "rule"
	KindSkill    = "skill"
	KindAgent    = "agent"
	// KindManifest is a file that names customisations elsewhere.
	KindManifest = "manifest"
)

// Loading says when Antigravity takes an instruction file.
type Loading string

// Loading states. LoadsUnclear is for one version of a package among several.
const (
	LoadsAlways  Loading = "yes"
	LoadsMatched Loading = "conditional"
	LoadsNever   Loading = "no"
	LoadsUnclear Loading = "unknown"
)

// Instruction is one file of text Antigravity may be told. Its content is never kept, only what is
// hidden in it.
type Instruction struct {
	Source  facts.Source
	Kind    string
	Loads   Loading
	Found   []hidden.Occurrence
	Classes []hidden.ClassCount
	// Servers and Hooks say that an agent file brings its own.
	Servers, Hooks bool
	Identity       *facts.Identity
}

// Trust is whether the user trusted a project's folder.
type Trust string

// Trust states. TrustNone is a folder the settings do not list.
const (
	TrustTrusted Trust = "trusted"
	TrustNone    Trust = "none"
	TrustUnknown Trust = "unknown"
)

// Project is one named project as one home sees it.
type Project struct {
	// Canonical is the absolute path, Path how it is displayed.
	Canonical, Path string
	Trust           Trust
	TrustReason     facts.Reason
	// Folders are its customisation folders, from the repository root down.
	Folders []Folder
}

// Home is one assessed .gemini folder.
type Home struct {
	Canonical, Path string
	// NotOwned says another user owns the home, so nothing in it was read.
	NotOwned bool
	Settings Document
	Config   Config
	// ProjectFiles is where projects keep settings and rules of their own: the one file, or the folder
	// of several. Their rules' layout is not documented, so a file is only checked for holding none: the
	// state is present when none may, unknown when one may, and not found when there is no file.
	ProjectFiles facts.Source
	Shared       Folder
	Projects     []Project
	// Unassessed are the trusted folders that were not named, as displayed.
	Unassessed []string
}

// Credential is one credential location category, from metadata only.
type Credential struct {
	Category, Label string
	// Project is the display path of the project it belongs to, "" for the user's home.
	Project string
	Places  []Place
}

// Place is one location of a category and whether it exists.
type Place struct {
	Path   string
	Exists facts.State
}

// Collected is everything the collector read.
type Collected struct {
	// Present says the CLI was detected: a folder of its own, the shared folder, or its launcher.
	Present     facts.State
	Homes       []Home
	Credentials []Credential
	Sources     []facts.Source
}

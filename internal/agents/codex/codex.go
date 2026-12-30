// Package codex holds Codex CLI's location table (data, per operating system) and the
// collected-configuration types its collector and interpreter share. It names no OS path outside
// the table.
package codex

import (
	"github.com/volodymyrdovhan/abri/internal/agents/reduce"
	"github.com/volodymyrdovhan/abri/internal/facts"
	"github.com/volodymyrdovhan/abri/internal/platform"
)

// Location is a path relative to a platform anchor, slash-separated.
type Location struct {
	Anchor platform.Anchor
	Path   string
}

// Table is one operating system's row of the location table (research X1, X2, X26, X29).
type Table struct {
	OS          platform.OS
	DefaultHome Location
	// SystemDir holds the system configuration, the managed defaults and the requirements.
	SystemDir Location
	// SystemDirShown is how SystemDir is displayed.
	SystemDirShown string
	PolicyStore    platform.PolicyStore
	LauncherDirs   []Location
	// HostSandbox says the sandbox needs programs or kernel features of the system that files do
	// not show, and what runs without them is not documented.
	HostSandbox bool
	// Credentials are credential locations of this system beyond the rule pack's list.
	Credentials []facts.SensitiveLocation
}

var tables = map[platform.OS]Table{
	platform.MacOS: {
		OS:          platform.MacOS,
		DefaultHome: Location{platform.AnchorHome, ".codex"},
		// /etc is a link to /private/etc on macOS, and a link is never followed to a root.
		SystemDir:      Location{platform.AnchorRoot, "private/etc/codex"},
		SystemDirShown: "/etc/codex",
		PolicyStore:    platform.PolicyStore{Kind: platform.PolicyProfileDomain, Name: "com.openai.codex"},
		LauncherDirs:   []Location{{platform.AnchorHome, ".local/bin"}},
	},
}

// For returns the row of an operating system.
func For(os platform.OS) (Table, bool) {
	t, ok := tables[os]
	return t, ok
}

// Names inside a Codex home, a project or the system folder, the same on every operating system.
const (
	HomeVariable = "CODEX_HOME"
	ProjectDir   = ".codex"

	ConfigFile       = "config.toml"
	ManagedFile      = "managed_config.toml"
	RequirementsFile = "requirements.toml"
	ProfileSuffix    = ".config.toml"
	RulesDir         = "rules"
	RulesSuffix      = ".rules"
	// AuthFile is only ever checked from metadata.
	AuthFile = "auth.json"

	LauncherName = "codex"
	// StandaloneDir is the standalone installer's folder inside a home (research X26).
	StandaloneDir = "packages/standalone"
	// NPMPackage is the npm package a global install links into.
	NPMPackage = "@openai/codex"
)

// Settings are the keys Abri reads from one TOML file, reduced at the parse boundary. A nil
// pointer is a key the file does not set.
type Settings struct {
	Approval           *string
	Reviewer           *string
	SandboxMode        *string
	DefaultPermissions *string
	NetworkAccess      *bool
	WebSearch          *string
	// WritableRoots is nil when not set.
	WritableRoots []string
	// Permissions says the file defines named permission profiles.
	Permissions bool
	// Projects maps a path of the projects table to its trust level, "" for an entry without one.
	Projects map[string]string
	// RootMarkers is nil when not set.
	RootMarkers []string
	// FallbackNames are other instruction file names looked for in a project folder.
	FallbackNames []string
	Skills        []SkillToggle
	// BundledSkills is skills.bundled.enabled.
	BundledSkills *bool
}

// Document is one configuration file: where it is, whether it could be read, and what it says.
type Document struct {
	Source     facts.Source
	Settings   Settings
	Extensions Extensions
}

// Readable says whether the settings are what the file says: it was read, or does not exist.
func (d Document) Readable() bool { return d.Source.State != facts.StateUnknown }

// Requirements is what a requirements file constrains. A nil list is unconstrained.
type Requirements struct {
	Source    facts.Source
	Approvals []string
	Sandboxes []string
	Reviewers []string
	// Profiles says permission profiles are constrained, which Abri does not resolve.
	Profiles bool
	// Rules says the file adds command rules, which Abri does not read.
	Rules bool
	// Servers says the file restricts MCP servers, Hooks that it adds hooks of its own and
	// ManagedHooksOnly that only those run.
	Servers, Hooks, ManagedHooksOnly bool
}

// RuleFile is one command rule file.
type RuleFile struct {
	Source facts.Source
	Rules  []Rule
}

// Reduced stands for a word of a rule prefix that may be a secret or a script, and is not kept.
const Reduced = reduce.Reduced

// Rule is one prefix_rule with its alternatives expanded and its words reduced.
type Rule struct {
	Prefix   []string
	Decision string
}

// Rule decisions, from the least strict.
const (
	DecisionAllow     = "allow"
	DecisionPrompt    = "prompt"
	DecisionForbidden = "forbidden"
	DecisionUnknown   = "unknown"
)

// Trust is a project's persisted trust.
type Trust string

// Trust states.
const (
	TrustTrusted   Trust = "trusted"
	TrustUntrusted Trust = "untrusted"
	TrustNone      Trust = "none"
	TrustUnknown   Trust = "unknown"
)

// Project is one named project as one home, and one profile of it, sees it.
type Project struct {
	Path string
	// Trust is the trust of the named folder, which decides the default approval and sandbox and
	// whether instruction files are read. Each folder's configuration has a trust of its own.
	Trust Trust
	// TrustReason says why the trust is unknown.
	TrustReason facts.Reason
	// Folders are the folders with configuration, from the project root down.
	Folders []Folder
	// Instructions are the instruction files, skills and agents of the project's folders.
	Instructions []Instruction
}

// Folder is one folder from a project's root down to the project. Codex loads its configuration,
// command rules and hooks only when the folder is trusted.
type Folder struct {
	Trust       Trust
	TrustReason facts.Reason
	Config      Document
	Rules       []RuleFile
	HookFiles   []HookFile
	// GitFile is the .git file of a checkout that may be a linked worktree, for a folder in one with
	// configuration. Codex then takes the folder's hooks from the main checkout, which Abri does not
	// open (ADR 0015). It is empty anywhere else.
	GitFile facts.Source
}

// Home is one assessed Codex home.
type Home struct {
	// Canonical identifies the home; Path is how it is displayed.
	Canonical, Path string
	// NotOwned says another user owns the home, so nothing in it was read.
	NotOwned  bool
	User      Document
	Profiles  []Profile
	Rules     []RuleFile
	Projects  []Project
	HookFiles []HookFile
	// Plugins are the installed plugins that any configuration file of the scan names.
	Plugins      []Plugin
	Instructions []Instruction
	// Unassessed are the projects the trust tables list that were not named.
	Unassessed []TrustEntry
}

// TrustEntry is one path of a trust table, as displayed, and the source that lists it.
type TrustEntry struct{ Path, Source string }

// Profile is one profile file, an alternative to the default configuration.
type Profile struct {
	Name     string
	Document Document
	// Projects are the named projects under this profile, which may set trust and root markers.
	Projects []Project
}

// Credential is one credential location category, from metadata only.
type Credential struct {
	Category, Label string
	// Project is the display path of the project it belongs to, "" for the user's home.
	Project string
	Exists  facts.State
}

// Collected is everything the collector read.
type Collected struct {
	// Present says Codex was detected: a file Abri reads in a home, or its launcher.
	Present facts.State
	Homes   []Home
	System  Document
	Managed Document
	// Requirements is the system requirements file.
	Requirements Requirements
	SystemRules  []RuleFile
	SystemHooks  []HookFile
	// Profile is the managed preference: present means its content, which Abri does not read, may
	// override settings.
	Profile facts.State
	// Instructions are the skills that do not belong to a home or a project.
	Instructions []Instruction
	Credentials  []Credential
	Sources      []facts.Source
}

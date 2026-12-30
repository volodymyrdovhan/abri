package claudecode

import (
	"github.com/volodymyrdovhan/abri/internal/agents/hidden"
	"github.com/volodymyrdovhan/abri/internal/facts"
)

// Collected is what the collector read, reduced to the keys phase 1 uses (spec FR-102). Paths are
// display paths; values of environment variables are already reduced to their form.
type Collected struct {
	// Homes are the assessed configuration homes.
	Homes []Home
	// Listed are every home the scan reports, assessed or not (FR-035, FR-108).
	Listed   []facts.Home
	Projects []Project
	Sources  []facts.Source
	// Launchers are every claude launcher found on the search path, in order; the first supplies
	// the version (spec FR-209). The search path is not per home.
	Launchers []facts.Launcher
	// Version is the selected launcher's version record.
	Version VersionChoice
	// Home is the user's home directory, which the credential locations are compared against.
	Home string
	// Sensitive are the credential locations under the user's home directory, checked once from
	// metadata and shared by the user contexts of every assessed home (spec FR-224).
	Sensitive []Sensitive
	// Limitations are scan-wide statements, such as a redirect Abri did not follow.
	Limitations []string
	// Configured is false when no home exists and no project has settings.
	Configured bool
	// Identities is the table the IdentityRef handles of instructions and plugin records index
	// into; IdentityScheme and NameList stamp how its entries were computed (spec FR-510). The
	// table is protected: its entries print as a constant and never enter a fact.
	Identities     []facts.Identity
	IdentityScheme int
	NameList       string
}

// IdentityRef is a handle on an entry of Collected.Identities. Zero means there is none.
type IdentityRef int

// IdentityOf returns the identity a handle stands for, and false for the zero handle or one that
// is out of range.
func (c Collected) IdentityOf(ref IdentityRef) (facts.Identity, bool) {
	if ref < 1 || int(ref) > len(c.Identities) {
		return facts.Identity{}, false
	}
	return c.Identities[ref-1], true
}

// Home is an assessed configuration home.
type Home struct {
	Path     string
	Settings Settings
	// Managed is the managed tier as this home sees it: the server-managed cache is per home.
	Managed Managed
	// State is the home's state file (spec FR-205).
	State StateFile
	// UserMCP is the user-scoped server set from this home's state file.
	UserMCP MCPSource
	// Plugins contains only reduced records from the selected home's authorised plugin root.
	Plugins PluginInventory
	// Instructions are the home's memory file, rules, skills, agents and commands (spec FR-3C01).
	Instructions []Instruction
	// Trust is the trust of each named project, keyed by the project's display path.
	Trust map[string]Trust
}

// PluginInventory is one home's recorded plugins and marketplaces. It holds only reduced
// evidence: no raw installation path, no identity value, no option value (spec FR-3B01, FR-3B05).
type PluginInventory struct {
	// Override is true when a plugin cache override was observed for this home: the default record
	// files and cache trees were then not opened and the recorded inventory is unknown.
	Override bool
	// Installed and Known are the two record files' own status.
	Installed, Known RecordFile
	Plugins          []PluginRecord
	Marketplaces     []MarketplaceRecord
	// Unassessed are the protected display paths of projects the install records name that were
	// not selected: all such a record contributes (spec FR-3B01).
	Unassessed []string
}

// RecordFile is the status of one record file, with its source id.
type RecordFile struct {
	Source string
	State  facts.State
	Reason facts.Reason
}

// PluginRecord is one installation record of installed_plugins.json, reduced. Name, Marketplace,
// Path and Version have passed the hash-shaped reduction; Position is the record's place in its
// file and is what keeps records with equal reduced labels apart.
type PluginRecord struct {
	ID, Name, Marketplace string
	// Scope is the recorded installation scope: user, project, local or managed.
	Scope string
	// Project is the display path of the selected project a project or local record names.
	Project string
	// Path is the protected display path of the installation.
	Path string
	// Version is the recorded version after reduction. VersionWithheld says it held a hash-shaped
	// value; SHARecorded says the record carries a gitCommitSha, whose value is never kept.
	Version         string
	VersionWithheld bool
	// VersionMalformed says the record has a version field that is not a string.
	VersionMalformed bool
	SHARecorded      bool
	Source, Key      string
	Position         int
	State            facts.State
	Reason           facts.Reason
	// InstallState says whether the installation directory could be opened inside the plugin
	// root: not-found is a recorded plugin that is missing from disk.
	InstallState  facts.State
	InstallReason facts.Reason
	// Manifest and Components are read from the installation, inside the plugin root only.
	Manifest   PluginManifest
	Components []PluginComponent
	// Hooks and MCP are the plugin's hook and server definitions, reduced at the parse boundary
	// from the manifest and the default files. They are assessed only when one source supplies
	// them: the merge and replacement forms of a second source are not modelled (spec B64).
	Hooks []HookSource
	MCP   []MCPSource
	// Options are the userConfig options the manifest declares, with their declared sensitivity.
	Options []PluginOption
	// Instructions are the plugin's skills, agents and commands read through its installation.
	Instructions []Instruction
	// Identity is the handle on the plugin's protected identity: the aggregate over the files
	// Abri read in its installation and the install commit of this record (spec FR-510). It is
	// zero for a record whose installation was never reached.
	Identity IdentityRef
}

// PluginOption is one userConfig option a plugin declares. Sensitive is the declared sensitivity,
// a tri-state; Default is the form of a declared default, "" when there is none. No value is kept.
type PluginOption struct {
	Name      string
	Sensitive Value
	Default   string
	Key       string
	// CredentialNamed says the option's name matches the rule pack's credential patterns.
	CredentialNamed bool
}

// PluginManifest is the optional plugin.json of an installed plugin. An absent manifest is not
// malformed: the default component locations still load (spec B63).
type PluginManifest struct {
	Source          string
	Key             string
	State           facts.State
	Reason          facts.Reason
	Version         string
	VersionWithheld bool
	// VersionMalformed says the manifest has a version field that is not a string.
	VersionMalformed bool
}

// Plugin component kinds.
const (
	ComponentSkill   = "skill"
	ComponentAgent   = "agent"
	ComponentCommand = "command"
	ComponentHook    = "hook"
	ComponentMCP     = "mcp-server"
	ComponentLSP     = "lsp-server"
	ComponentMonitor = "monitor"
)

// PluginComponent is one declared component of a plugin: its kind and name, never a body.
type PluginComponent struct {
	Kind, Name  string
	Source, Key string
	State       facts.State
	Reason      facts.Reason
}

// MarketplaceRecord is one entry of known_marketplaces.json, reduced: its source descriptor keeps
// only a kind and a repository or host, and its autoUpdate value is a tri-state.
type MarketplaceRecord struct {
	Name string
	// Kind is the recorded source kind: github, git, url, directory, file, npm and so on.
	Kind string
	// Repo is the owner/name of a github source, or the host of a git or url source.
	Repo       string
	AutoUpdate Value
	// IdentityRecorded says the source descriptor carries a sha or a hash-shaped ref, whose value
	// is never kept. Exception is set when the record has a field that exempts it from the plain
	// update rules (a command source, a headers helper or a seed), and names which.
	IdentityRecorded bool
	Exception        string
	// Entries are the plugin entries of the marketplace's own manifest, read inside the plugin root.
	Entries       []MarketplaceEntry
	EntriesSource string
	EntriesState  facts.State
	EntriesReason facts.Reason
	Source, Key   string
	Position      int
	State         facts.State
	Reason        facts.Reason
}

// MarketplaceEntry is one plugin entry of a marketplace manifest: its protected name and version.
type MarketplaceEntry struct {
	Name, Version    string
	VersionWithheld  bool
	VersionMalformed bool
	Key              string
}

// Project is a named project.
type Project struct {
	Path string
	// Abs is the project's canonical absolute path: the working directory its file tools read
	// without asking. It is compared with credential locations and never opened here.
	Abs    string
	Shared Settings
	// Sensitive are the project's .env files, checked from metadata (spec FR-224).
	Sensitive []Sensitive
	// Locals are the local settings files read for the project, the repository root's first and
	// the start directory's second (spec FR-213). When the location of the local file cannot be
	// decided, one unknown file stands for it.
	Locals []Settings
	// MCP is the project-root server file, confined to the named project's read boundary.
	MCP MCPSource
	// Repository says where the project's git repository starts: parents are read up to its root.
	Repository Repository
	// Instructions are the project's and its parents' instruction files, rules, skills, agents and
	// commands, up to the repository root (spec FR-3C01).
	Instructions []Instruction
	// AboveRoot are the instruction file names checked by metadata above the repository root.
	AboveRoot []AboveRootEntry
}

// Repository is a project's git repository: Root is its display path when Found, and Unknown says
// the search could not be decided.
type Repository struct {
	Found, Unknown bool
	// GitFile is true when the nearest .git is a file (a worktree or a submodule); discovery is
	// bounded at the folder holding it, and what may live in a main checkout is unknown.
	GitFile bool
	Root    string
}

// Managed is the managed tier. State is not-found when no managed source exists, present when a
// supplier was chosen and read, and unknown (with Reason) when the tier cannot be decided
// (spec FR-202).
type Managed struct {
	State  facts.State
	Reason facts.Reason
	// Supplier says which source supplies the policy.
	Supplier Supplier
	// Settings is the supplier's decoded document; for the files it is the merged document. It
	// answers the questions about the tier as a whole (environment variables, update flags).
	Settings Settings
	// Documents are the supplier's decoded documents as layers, in document order, each with its
	// own source: the cache alone, or the managed file and the drop-ins (spec FR-204).
	Documents []Settings
	// Locks are the lock keys read from every admin source, not only the supplier (spec FR-220.6).
	Locks ManagedLocks
	// Sources are every managed source id read or checked.
	Sources []string
	// Lower are the source ids of lower-ranked tiers that contribute no permission key.
	Lower []string
	// Conflicts are kept keys whose value kinds differ between documents (managed-type-conflict).
	Conflicts []string
	// EnvReason is why the tier's environment variables are unknown, when they are.
	EnvReason   facts.Reason
	Limitations []string
	// MCP is the exclusive server set read through the verified managed directory.
	MCP MCPSource
	// MCPAdminDocuments contains each readable admin document in rank order,
	// independently of the supplier used by the phase 2 policy interpreter.
	MCPAdminDocuments []Settings
	MCPAdminReason    facts.Reason
	// Instructions are the managed directory's CLAUDE.md, skills and agents, and the scan of the
	// managed claudeMd string (spec FR-3C01).
	Instructions []Instruction
	// EnvUnread says some managed settings that may set variables were not read.
	EnvUnread bool
}

// ManagedLocks are the four managed keys Claude Code reads from every admin source: a true in any
// source turns the lock on, and while a domain or read lock is on its list is the union across
// the sources (spec FR-220.6).
type ManagedLocks struct {
	DomainsOnly        Value
	ReadPathsOnly      Value
	FilesystemDisabled Value
	StrictAllowlist    Value
	// Domains are the sandbox allowedDomains and the WebFetch(domain:) allow hosts of every admin
	// source, and ReadPaths their allowRead entries; they are what the domain and read locks
	// lock. DomainsUnknown and ReadPathsUnknown say a list could not be read in some source.
	Domains          []string
	ReadPaths        []PathEntry
	DomainsUnknown   bool
	ReadPathsUnknown bool
	// Reason is why a lock is unknown: a profile that is not read, an unreadable source, or a
	// managed sandbox block with a wrong-typed field.
	Reason facts.Reason
	// Sources are the ids of the sources that set a lock key.
	Sources []string
}

// Supplier is the managed source that supplies the policy.
type Supplier string

// Suppliers.
const (
	SupplierNone  Supplier = "none"
	SupplierCache Supplier = "cache"
	SupplierFiles Supplier = "files"
)

// StateFile is what was read from a home's state file: only project paths and trust flags are
// ever held (spec FR-205).
type StateFile struct {
	// Source is the state file's source id.
	Source string
	// State is present when read, not-found when absent and unknown with Reason otherwise.
	State  facts.State
	Reason facts.Reason
	// Unassessed are the display paths of the projects the file lists that were not named, in
	// path order (spec FR-212).
	Unassessed []string
	// MCPProjects contains only explicitly selected projects, keyed by their trust key.
	MCPProjects map[string]ProjectMCPState
	// Connectors is the observed marker; connector contents are never read.
	Connectors Value
}

// MCPSource is a bounded, reduced server source. The original configuration is never retained.
type MCPSource struct {
	Source  string
	Key     string
	Scope   string
	State   facts.State
	Reason  facts.Reason
	Servers []MCPServer
}

// ProjectMCPState holds only the selected project's reduced local servers and approval choices.
type ProjectMCPState struct {
	State           facts.State
	Reason          facts.Reason
	Source          string
	Key             string
	Servers         MCPSource
	Enabled         List
	Disabled        List
	DisabledServers List
	// ExternalIncludes is hasClaudeMdExternalIncludesApproved: whether the user approved imports of
	// files outside the project. It is shown beside an import and never decides what Abri opens.
	ExternalIncludes Value
}

// Endpoint retains only non-secret authority information, never path, query, user-info or fragment.
type Endpoint struct {
	State    facts.State
	Reason   facts.Reason
	Scheme   string
	Host     string
	Port     string
	Loopback bool
	HostIsIP bool
}

// MCPServer is one reduced server definition with its source and parse status.
type MCPServer struct {
	Name                string
	Key                 string
	Transport           string
	Command             string
	Args                []string
	Env                 []EnvEntry
	Headers             []EnvEntry
	Credentials         []EnvEntry
	Endpoint            Endpoint
	Source              string
	Scope               string
	State               facts.State
	Reason              facts.Reason
	ExpansionOutsideEnv bool
	ExpansionInEnv      bool
	// WorkingDirectory says the entry sets cwd, for the latest version check alone.
	WorkingDirectory bool
}

// Hook is one reduced handler, preserving the event and source without its secret values.
type Hook struct {
	Event          string
	Key            string
	Matcher        string
	Condition      string
	PromptPresent  bool
	PromptValid    bool
	Type           string
	Command        string
	Args           []string
	Endpoint       Endpoint
	Headers        []EnvEntry
	Credentials    []EnvEntry
	AllowedEnvVars []string
	Server         string
	Tool           string
	Source         string
	Scope          string
	Index          int
	State          facts.State
	Reason         facts.Reason
	// WorkingDirectory says the handler sets cwd, for the latest version check alone.
	WorkingDirectory bool
}

// PolicyPattern keeps only enough reduced structure for a decidable policy match.
type PolicyPattern struct {
	Kind      string
	Name      string
	Command   string
	Endpoint  Endpoint
	PathClass string
	State     facts.State
	Reason    facts.Reason
}

// Trust is the trust of one named project (spec FR-206).
type Trust struct {
	State TrustState
	// Key is the display path of the directory the trust is recorded for.
	Key    string
	Reason facts.Reason
	// StateKey is the exact matched key in the state file, if any.
	StateKey string
	// Source is the state file source id, the evidence for the state.
	Source string
}

// TrustState is the outcome of a trust lookup.
type TrustState string

// Trust states.
const (
	Trusted      TrustState = "trusted"
	NotTrusted   TrustState = "not-trusted"
	TrustUnknown TrustState = "unknown"
)

// VersionChoice is the version Abri selected from the launchers (spec FR-209).
type VersionChoice struct {
	// Version is empty when no valid version was selected.
	Version string
	// Source is how it was found, such as "link-target".
	Source string
	State  facts.State
	Reason facts.Reason
	// Launcher is the display path of the launcher that supplied it.
	Launcher string
}

// Kind is the JSON kind of a value. Only the kind of a value is kept, never the value.
type Kind string

// Kinds.
const (
	KindObject Kind = "object"
	KindArray  Kind = "array"
	KindString Kind = "string"
	KindNumber Kind = "number"
	KindBool   Kind = "bool"
	KindNull   Kind = "null"
)

// Settings is one settings file, reduced.
type Settings struct {
	Source string
	Scope  string
	State  facts.State
	Reason facts.Reason
	// LocalPlace says where a local settings file sits relative to a git repository; it is set for
	// local files only (spec FR-223, the read block's working-directory exception).
	LocalPlace LocalPlace
	// ClaudeDirSymlink is true when the .claude directory that holds this file is a symbolic
	// link; Claude Code then treats a local settings file as repository-supplied (research R7).
	ClaudeDirSymlink bool

	// Sandbox is the sandbox block (spec FR-220); AdditionalDirs the additional directories and
	// BlockReads permissions.blockReadsOutsideWorkingDirectories (spec FR-223, FR-229).
	Sandbox        SandboxSettings
	AdditionalDirs Paths
	BlockReads     Value
	// Bases says what this file's relative paths are relative to; the interpreter resolves Read
	// and Edit rule specifiers with it (spec FR-223).
	Bases PathBases

	DefaultMode   Value
	DisableBypass Value
	DisableAuto   Value
	// DisableAutoTop and DisableAutoNested are the two forms of the key, kept apart so that a merge
	// keeps both; DisableAuto is derived from them, and DisableAutoKey is the key path it was read
	// from: "disableAutoMode" or "permissions.disableAutoMode".
	DisableAutoTop, DisableAutoNested Value
	DisableAutoKey                    string
	SkipDangerous                     Value
	// DenyInsteadOfPrompting is permissions.denyInsteadOfPrompting, read from user and managed
	// settings only: a repository cannot set it (research P118). AutoDuringPlan is
	// useAutoModeDuringPlan, read from user, local and managed settings, never a project's shared
	// file (research P117). A file of another scope holds not-found for the key.
	DenyInsteadOfPrompting, AutoDuringPlan Value
	// ManagedRulesOnly is allowManagedPermissionRulesOnly; it is read from managed documents only.
	ManagedRulesOnly Value
	// ManagedBehaviour is managedSourcesBehavior, a string.
	ManagedBehaviour Value
	// ChannelKey is autoUpdatesChannel.
	ChannelKey Value
	// UpdateFlags are the names of the update-control variables whose env value is exactly "1"
	// (spec FR-211).
	UpdateFlags []string
	// PluginUpdateFlags records only plugin update variables set to 1.
	PluginUpdateFlags []string
	// Nulls are the key paths (such as "permissions" or "permissions.allow") set to null; a null
	// counts as not set, and a merge uses it to clear what earlier documents set (spec FR-202.3).
	Nulls map[string]bool
	// PolicyKeys maps each top-level key to its JSON kind, with no value.
	PolicyKeys map[string]Kind
	// KeptKinds maps each kept key path to its JSON kind, to detect a type conflict in a merge.
	KeptKinds map[string]Kind
	Allow     List
	Ask       List
	Deny      List
	Env       []EnvEntry
	EnvState  facts.State
	// MCP and hook settings are reduced at the parse boundary.
	MCPServers       MCPSource
	MCPAllowAll      Value
	MCPEnabled       List
	MCPDisabled      List
	MCPManagedOnly   Value
	MCPAllowed       PolicyList
	MCPDenied        PolicyList
	Hooks            HookSource
	DisableHooks     Value
	ManagedHooksOnly Value
	HTTPHookURLs     PolicyList
	HTTPHookEnv      List
	// Plugins are the plugin keys of the file (spec FR-3B03).
	Plugins PluginSettings
	// ClaudeMdExcludes is the claudeMd excludes key, reduced to presence and a count: the patterns
	// are never kept (spec FR-3C02). ClaudeMd is the scan of the managed claudeMd string, set only
	// for managed documents; its Kind is empty otherwise.
	ClaudeMdExcludes ExcludesSetting
	ClaudeMd         Instruction
	// DisableSkillShell is disableSkillShellExecution: skills and commands from user, project and
	// plugin sources then run none of their inline shell commands. A true in managed settings cannot
	// be overridden.
	DisableSkillShell Value
}

// ExcludesSetting is claudeMdExcludes reduced to whether it is set and how many patterns it holds.
type ExcludesSetting struct {
	State facts.State
	Count int
}

// Values of the AGENTS.md plugin's instructionFiles option (research C72).
const (
	ModeClaudeOrAgents = "claude-md-or-agents-md"
	ModeClaudeAndAgent = "claude-md-and-agents-md"
	ModeClaudeOnly     = "claude-md"
	ModeManagedOnly    = "managed-only"
)

// InstructionMode is the instructionFiles option of one plugin id: not found, present with one of
// the four values, or unknown for any other value or shape.
type InstructionMode struct {
	State facts.State
	Mode  string
}

// InstructionFilesSetting holds the option under the built-in plugin's current id and under its
// id before Claude Code 2.1.285; the interpreter picks by version and by the scope of the file.
type InstructionFilesSetting struct {
	Current, Legacy InstructionMode
}

// PluginSettings is the plugin keys of one settings file, reduced. The policy keys are read from
// managed documents only; enabledPlugins and extraKnownMarketplaces from every scope.
type PluginSettings struct {
	// Enabled are the enabledPlugins entries in source order; EnabledState is not-found when the
	// key is absent and unknown when it is not an object.
	Enabled      []PluginSwitch
	EnabledState facts.State
	// Marketplaces are the extraKnownMarketplaces entries in source order.
	Marketplaces      []MarketplaceRecord
	MarketplacesState facts.State
	// StrictKnown, Blocked, SyncClaudeAI, DisableSideload and DisableCommandSources are the managed
	// policy keys, recorded as present, absent or unknown; their entries are not kept because a
	// match against them is not decided in this slice (spec FR-3B03).
	StrictKnown, Blocked, SyncClaudeAI, DisableSideload, DisableCommandSources Value
	// StrictCustomisation is strictPluginOnlyCustomization: true, or a list whose kinds are in
	// StrictKinds.
	StrictCustomisation Value
	StrictKinds         List
	// Configs are the stored pluginConfigs option values, reduced to their form; ConfigsState is
	// not-found when the key is absent and unknown when it is not an object.
	Configs      []PluginConfig
	ConfigsState facts.State
	// InstructionFiles is which instruction files the built-in AGENTS.md plugin reads.
	InstructionFiles InstructionFilesSetting
}

// PluginConfig is one stored plugin option value: the plugin id, the option name and the form of
// the value. The value itself is gone (spec FR-3B05).
type PluginConfig struct {
	Plugin, Name, Form, Key string
	CredentialNamed         bool
}

// PluginSwitch is one enabledPlugins entry: the protected plugin id and its value.
type PluginSwitch struct {
	ID       string
	Value    Value
	Key      string
	Position int
}

// HookSource records whether a hook list was read, including an empty or unknown list.
type HookSource struct {
	State  facts.State
	Reason facts.Reason
	Items  []Hook
	// Source and Key say where a plugin's hook definitions were read; settings leave them empty.
	Source, Key string
}

// PolicyList retains reduced policy entries and distinguishes absent, empty and unknown lists.
type PolicyList struct {
	State  facts.State
	Reason facts.Reason
	Items  []PolicyPattern
}

// LocalPlace is where a local settings file sits relative to a git repository.
type LocalPlace string

// Local places.
const (
	PlaceUnset             LocalPlace = ""
	PlaceOutsideRepository LocalPlace = "outside-repository"
	PlaceInRepository      LocalPlace = "in-repository"
	PlaceUnknown           LocalPlace = "unknown"
)

// SandboxSettings is the sandbox block of one settings file, reduced (spec FR-220, FR-229).
type SandboxSettings struct {
	Enabled, FailIfUnavailable, AutoAllow, Retry Value
	FilesystemDisabled, StrictAllowlist          Value
	ManagedDomainsOnly, ManagedReadPathsOnly     Value
	// Excluded are the excludedCommands entries after the parse-boundary reduction.
	Excluded List
	// DenyRead and AllowRead are filesystem paths; Credentials are credentials.files entries
	// (path and mode only).
	DenyRead, AllowRead, Credentials Paths
	AllowedDomains, DeniedDomains    List
	// Invalid is true when a sandbox key outside credentials has the wrong type (spec FR-220).
	Invalid bool
}

// Paths is a list of path entries, resolved at the parse boundary.
type Paths struct {
	State facts.State
	Items []PathEntry
}

// Path anchors, as the permissions page describes them (spec FR-223).
const (
	AnchorAbsolute = "absolute"
	AnchorHome     = "home"
	AnchorSettings = "settings"
	AnchorCwd      = "cwd"
)

// Directory classes (spec FR-223).
const (
	ClassHome         = "home"
	ClassContainsHome = "contains-home"
	ClassOther        = "other"
	ClassUnknown      = "unknown"
)

// PathEntry is one path or path pattern from a settings file. Text is the reduced text as
// written (what the report shows); Base is the absolute directory Pattern is relative to, and is
// empty when it is not known where the file is read (a working-directory-relative entry in user
// settings): the entry is then uncertain. Absolute entries have Base "/". Nothing here is ever
// opened: entries are compared with the fixed credential locations as strings.
type PathEntry struct {
	Text    string
	Anchor  string
	Base    string
	Pattern string
	// Mode is a credentials.files mode: "deny" or "mask".
	Mode string
	// Class is an additional directory's class.
	Class string
}

// Readability of a credential location.
const (
	ReadableYes     = "yes"
	ReadableUnknown = "unknown"
)

// Sensitive is one credential location checked from metadata only (spec FR-224). It holds
// existence, readability and a link flag: never content, size or a hash.
type Sensitive struct {
	Category string
	// Label is the category's name in plain words.
	Label string
	// Path is the display path and Abs the absolute path, which the interpreter compares with
	// settings paths and never prints or opens.
	Path string
	Abs  string
	// State is present, not-found or unknown (with Reason).
	State  facts.State
	Reason facts.Reason
	// Readable is ReadableYes or ReadableUnknown; permission bits that deny make it unknown,
	// because an access control list could still allow access.
	Readable string
	// Link is true when the location, or a directory above it, is a symbolic link.
	Link bool
	// Source is the id of the sensitive-location source recorded for it.
	Source string
}

// Value is one scalar key: not found, present (with Text or Bool) or unknown.
type Value struct {
	State facts.State
	Text  string
	Bool  bool
}

// List is one list key of strings.
type List struct {
	State facts.State
	Items []string
}

// EnvEntry is an env variable's name and the form of its value; the value itself is gone.
type EnvEntry struct {
	Name            string
	Key             string
	Form            string
	CredentialNamed bool
}

// Value forms (research R15).
const (
	FormReference          = "reference"
	FormReferenceDefault   = "reference-with-default"
	FormTemplatedReference = "templated-reference"
	FormTemplatedDefault   = "templated-reference-with-default"
	FormUnknown            = "unknown"
	FormLiteral            = "literal"
	FormEmpty              = "empty"
)

// Known reports whether the file was read, or does not exist.
func (s Settings) Known() bool { return s.State != facts.StateUnknown }

// Instruction kinds.
const (
	InstructionMemory  = "instruction"
	InstructionRule    = "rule"
	InstructionSkill   = "skill"
	InstructionAgent   = "agent"
	InstructionCommand = "command"
)

// Instruction origins.
const (
	OriginManaged = "managed"
	// OriginManagedInline is the claudeMd string of the managed settings.
	OriginManagedInline = "managed-inline"
	OriginUser          = "user"
	OriginProject       = "project"
	OriginLocal         = "local"
	OriginParent        = "parent"
	OriginPlugin        = "plugin"
	OriginSynced        = "synced"
)

// Instruction is one instruction file, rule, skill, agent or command, reduced after it was read
// once in memory. It holds where it is, whether it could be read, and what the scans found: never
// text, a length or a hash (spec FR-3C08).
type Instruction struct {
	Kind, Origin string
	// Path is the display path below its origin's root; plugin-derived paths have passed ADR 0011.
	Path string
	// Plugin is the protected plugin id of a plugin instruction.
	Plugin      string
	Source, Key string
	State       facts.State
	Reason      facts.Reason
	// OverLaunchLimit says the file is over 4 MiB, which Claude Code does not load at launch.
	OverLaunchLimit bool
	// Alias says the file is another name for one already listed, so its scans repeat that file's.
	Alias bool
	// Imported says the file is not in the inventory but was reached by an import, ImportHop how
	// many imports lead to it from a memory file, and ImportedBy that file's source id.
	Imported   bool
	ImportHop  int
	ImportedBy string
	// ImportExternal says the imported file is outside the project directory.
	ImportExternal bool
	// Location says the entry stands for a place that could not be listed or opened, not for a
	// file: what lies in it is unknown.
	Location bool
	// NameRefused says a skill's folder name holds a character Claude Code refuses (research C77),
	// and NameUndecodable that the name is not valid UTF-8, which leaves the outcome unknown.
	NameRefused, NameUndecodable bool
	Frontmatter                  Frontmatter
	// Occurrences are the first 20 hidden-character occurrences in order; Classes are the exact
	// totals, definite and unknown, per class (spec FR-3C09).
	Occurrences []Occurrence
	Classes     []ClassCount
	// Markers are the first 20 shell-command markers; MarkerUnknown counts those in ordinary code.
	Markers       []Marker
	MarkerTotal   int
	MarkerUnknown int
	// Imports are the imports of a memory file. ImportTokens counts imports in a file whose imports
	// are not resolved (rules, skills, the managed claudeMd string).
	Imports      []Import
	ImportTokens int
	// Identity is the handle on the file's protected content identity, zero for an entry that
	// stands for no file (spec FR-510).
	Identity IdentityRef
}

// Frontmatter is the reduced first block of a rule, skill, command or agent file.
type Frontmatter struct {
	// State is not-found without a block, present when decoded and unknown otherwise; Reason is
	// malformed for a YAML syntax error and frontmatter-rejected for an Abri-only rejection.
	State  facts.State
	Reason facts.Reason
	// Name is the declared name, escaped; NameRefused says Claude Code refuses it (research C77).
	Name        string
	NameRefused bool
	// Paths counts the path patterns of a rule or skill.
	Paths int
	// AllowedTools are the tool grants, each entry reduced as a permission rule is.
	AllowedTools List
	// Hooks and Servers are the reduced hooks and inline servers with scope frontmatter; they are
	// unknown when the block was rejected. HookCount and MatcherChars total them for the per-source
	// limit of 2.1.304 (research C78).
	Hooks        HookSource
	Servers      MCPSource
	HookCount    int
	MatcherChars int
	// References are the server names an agent lists without a definition.
	References []MCPReference
	// Ignored are the plugin-agent fields Claude Code ignores that the block carries.
	Ignored []string
	// DisableModel is disable-model-invocation and UserInvocable user-invocable.
	DisableModel, UserInvocable Value
	// HasDescription says the block has a description with text in it; the text is not kept.
	HasDescription bool
}

// MCPReference is a server name an agent lists in mcpServers without defining it.
type MCPReference struct {
	Name, Key string
}

// Occurrence classes (spec FR-3C09).
const (
	ClassControl         = hidden.ClassControl
	ClassDelete          = hidden.ClassDelete
	ClassC1              = hidden.ClassC1
	ClassBidi            = hidden.ClassBidi
	ClassZeroWidth       = hidden.ClassZeroWidth
	ClassWordJoiner      = hidden.ClassWordJoiner
	ClassByteOrderMark   = hidden.ClassByteOrderMark
	ClassTag             = hidden.ClassTag
	ClassJoiner          = hidden.ClassJoiner
	ClassDirectionalMark = hidden.ClassDirectionalMark
	ClassInvalidEncoding = hidden.ClassInvalidEncoding
)

// Occurrence and ClassCount are the results of the shared hidden-character scan.
type (
	Occurrence = hidden.Occurrence
	ClassCount = hidden.ClassCount
)

// Marker is a shell-command marker in a skill or command body: its form and position only.
type Marker struct {
	Form         string
	Line, Column int
}

// Marker forms.
const (
	MarkerInline = "inline"
	MarkerBlock  = "block"
)

// Import states.
const (
	ImportInside      = "inside"
	ImportOutside     = "outside-scope"
	ImportProtected   = "protected"
	ImportMissing     = "missing"
	ImportBeyondBound = "beyond-bound"
	ImportCycle       = "cycle"
	ImportUnknown     = "unknown"
)

// Import is one @ import found in a memory file or in a file it imports. Path is the display path
// of the target only when it resolved to an existing file inside the roots; otherwise the written
// path is not kept (spec FR-3C07).
type Import struct {
	// Ordinal is the import's place among those of the file it is in, and From the display path of
	// that file; From is empty for the memory file itself.
	Ordinal int
	From    string
	// Hop is how many imports lead to the target from the memory file, which is hop zero.
	Hop    int
	Status string
	Reason facts.Reason
	Path   string
	// External says the target is outside the project directory. Whether the user approved such
	// imports is the project's state flag; the interpreter shows it and it never decides what
	// Abri opens.
	External bool
}

// AboveRootEntry is one instruction file name checked by metadata above the repository
// root (spec FR-3C04). Dir is the display path of the folder that holds it.
type AboveRootEntry struct {
	Dir, Name string
	// Source is the id of the source recorded for the name.
	Source string
	State  facts.State
	Reason facts.Reason
}

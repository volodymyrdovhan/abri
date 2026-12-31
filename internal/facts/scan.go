// Package facts holds Abri's data contracts: the scan, its sources, execution contexts, facts and
// findings (docs/spec/v0.1-0-passive-claude-code-scanner/data-model.md). It does no I/O.
package facts

import "time"

// ScanSchema identifies the scan contract version.
const ScanSchema = "urn:abri:schema:scan:2"

// Scan is the top-level object every output carries.
type Scan struct {
	Schema      string    `json:"schema"`
	Tool        Tool      `json:"tool"`
	RulePack    RulePack  `json:"rulePack"`
	ScannedAt   time.Time `json:"scannedAt"`
	Platform    Platform  `json:"platform"`
	Agents      []Agent   `json:"agents"`
	Scope       Scope     `json:"scope"`
	Limitations []string  `json:"limitations"`
	Sources     []Source  `json:"sources"`
	Contexts    []Context `json:"contexts"`
	Facts       []Fact    `json:"facts"`
	Findings    []Finding `json:"findings"`
	// Configured is false when no Claude Code configuration was found at all.
	Configured bool `json:"configured"`
	// Partial is true when part of the scan could not be assessed (exit status 3).
	Partial bool `json:"partial"`
	// Notices are the fixed statements every report carries, so a JSON report received alone still
	// says what it describes and that it is sensitive.
	Notices Notices `json:"notices"`
	// Rules is the rule pack's catalogue with the documentation each rule cites, so the HTML
	// report is a function of the scan alone.
	Rules []RuleInfo `json:"rules"`
	// Changes is what changed since the last scan of the same homes and projects (spec FR-512).
	// The scanner always fills it: `not-compared` until the tracker has looked for a baseline.
	Changes ChangeReport `json:"changes"`
}

// Notices are the two statements of the output specification's common header.
type Notices struct {
	Assessment string `json:"assessment"`
	Sensitive  string `json:"sensitive"`
}

// Fixed notice texts (spec FR-402, epic FR-009 and NFR-008).
const (
	NoticeAssessment = "Abri reads configuration files. It does not run Claude Code or watch what it does, so these results describe what the configuration allows."
	NoticeSensitive  = "This report describes your computer's setup, including file locations and tool names. Do not share it without removing what you would not show a stranger."
)

// RuleInfo is one rule of the pack as a report shows it.
type RuleInfo struct {
	ID      string     `json:"id"`
	Version int        `json:"version"`
	Title   string     `json:"title"`
	Sources []RuleLink `json:"sources"`
}

// RuleLink is a documentation page a rule cites, with the section and the date it was reviewed.
type RuleLink struct {
	URL      string `json:"url"`
	Section  string `json:"section"`
	Reviewed string `json:"reviewed"`
}

// ContentIdentity says whether Abri holds an identity of an inventory entry's content. Reports
// carry the state only, never a hash or a commit (spec FR-411).
type ContentIdentity string

// Content identity states.
const (
	// ContentIdentityObserved: an identity was computed and is kept in the snapshot.
	ContentIdentityObserved ContentIdentity = "observed"
	// ContentIdentityNone: the kind has none, so a change without a version change cannot be seen.
	ContentIdentityNone ContentIdentity = "none"
	// ContentIdentityUnknown: one could not be computed safely; the reason is its own attribute.
	ContentIdentityUnknown ContentIdentity = "unknown"
)

// ContentIdentityStates lists every content identity state, for the schema's enum and its test.
func ContentIdentityStates() []string {
	return []string{
		string(ContentIdentityObserved), string(ContentIdentityNone), string(ContentIdentityUnknown),
	}
}

// Tool names the scanner and its version.
type Tool struct {
	Name    string `json:"name"`
	Version string `json:"version"`
}

// RulePack stamps the rule pack used.
type RulePack struct {
	Version   string `json:"version"`
	RuleCount int    `json:"ruleCount"`
}

// Platform describes the operating system scanned.
type Platform struct {
	OS      string `json:"os"`
	Version string `json:"version"`
}

// Agent is one registered agent found by the scan.
type Agent struct {
	Name string `json:"name"`
	// Version is the version of the install the agent would run, or "unknown".
	Version  string `json:"version"`
	Verified string `json:"verified"`
	State    State  `json:"state"`
	Reason   Reason `json:"reason,omitempty"`
	// VersionSource says how the version was found, such as "link-target"; VersionReason says why
	// it is unknown.
	VersionSource string `json:"versionSource,omitempty"`
	VersionReason Reason `json:"versionReason,omitempty"`
	// Launchers are every launcher found on the search path, in order; the first supplies the
	// version (spec FR-209, FR-210).
	Launchers []Launcher `json:"launchers,omitempty"`
	// ContentIdentity is the state of the install's content identity (spec FR-411).
	ContentIdentity ContentIdentity `json:"contentIdentity"`
}

// Launcher is one program file found on the search path and what Abri could tell of its version
// from its own path and link text alone.
type Launcher struct {
	// Path is the display path of the launcher.
	Path string `json:"path"`
	// Kind names a mapped install layout ("native", "homebrew-cask" or "npm"), "unmapped" otherwise.
	Kind string `json:"kind"`
	// Version is the version the layout names, or "unknown".
	Version string `json:"version"`
	// Source is how the version was found, such as "link-target"; empty when unknown.
	Source   string        `json:"source,omitempty"`
	Evidence EvidenceState `json:"evidence"`
	State    State         `json:"state"`
	Reason   Reason        `json:"reason,omitempty"`
}

// Launcher kinds.
const (
	LauncherNative   = "native"
	LauncherUnmapped = "unmapped"
	LauncherHomebrew = "homebrew-cask"
	LauncherNPM      = "npm"
)

// Scope is what was asked for and what was resolved.
type Scope struct {
	ConfigHomes []Home   `json:"configHomes"`
	Projects    []string `json:"projects"`
}

// Home is a configuration home, assessed or only listed.
type Home struct {
	// Agent names the home's agent; empty is Claude Code.
	Agent    string `json:"agent,omitempty"`
	Path     string `json:"path"`
	Assessed bool   `json:"assessed"`
	// Note says why a home is listed without being assessed.
	Note HomeNote `json:"note,omitempty"`
	// Managed says where an assessed home's managed policy comes from (spec FR-202).
	Managed *ManagedPolicy `json:"managed,omitempty"`
}

// ManagedPolicy is the managed tier as one home sees it.
type ManagedPolicy struct {
	// State is not-found when no managed source exists, present when the policy was decided and
	// unknown (with Reason) when it could not be.
	State  State  `json:"state"`
	Reason Reason `json:"reason,omitempty"`
	// Supplier is "cache", "files" or "none".
	Supplier string `json:"supplier"`
	// Sources are the display paths of the sources that exist; Lower are those ranked below the
	// supplier, which contribute no permission key.
	Sources []string `json:"sources"`
	Lower   []string `json:"lower"`
}

// HomeNote explains a listed home.
type HomeNote string

// Home notes.
const (
	HomeNotSelected     HomeNote = "not-selected"
	HomeNamedInSettings HomeNote = "named-in-settings"
	HomeNotFound        HomeNote = "not-found"
	HomeNotOwned        HomeNote = "not-owned"
)

// AgentResult is what one agent contributes to a scan.
type AgentResult struct {
	// State says whether the agent was detected; empty means present.
	State State
	// Version is the version of the selected launcher, or "" when unknown; VersionSource and
	// VersionReason say how it was found or why it was not.
	Version       string
	VersionSource string
	VersionReason Reason
	Launchers     []Launcher
	Sources       []Source
	Contexts      []Context
	Facts         []Fact
	Homes         []Home
	Projects      []string
	// Scope is the canonical homes and named projects the scan assessed, each sorted and without
	// repeats: what the snapshot's scope key is made of, from the same resolution as the scan
	// itself (spec FR-502, FR-613).
	Scope AgentScope
	// Identities are the protected content identities the agent computed, keyed by the identifier
	// of the fact each belongs to, and IdentityScheme and NameList stamp how they were computed
	// (spec FR-510). They are never part of the scan.
	Identities     Identities
	IdentityScheme int
	NameList       string
	// Packages are the launch commands that name a package runner, for the latest version check
	// alone. They are never part of the scan.
	Packages    []PackageUse
	Limitations []string
	Configured  bool
}

// AgentScope is the canonical configuration homes and named projects of one agent's scan.
type AgentScope struct {
	Homes, Projects []string
}

// ScanRequest is what the scan asks of an agent.
type ScanRequest struct {
	ConfigDirs []string
	Projects   []string
	// Env holds the environment variables an agent may read; nothing else is passed.
	Env map[string]string
	// PluginCacheOverride is true when the supplied environment contains the variable.
	PluginCacheOverride bool
	Data                PackData
	// Now is the scan time; every fact's collectedAt equals it.
	Now time.Time
}

// PackData is the rule pack's data that agents and rules consume as plain values.
type PackData struct {
	Launchers            []string
	PackageRunners       []string
	CredentialNames      []string
	FeatureFlagVariables []string
	// UpdateVariables are the env variables that turn automatic updates off (spec FR-211).
	UpdateVariables []string
	// PluginUpdateVariables are independent of agent updater controls.
	PluginUpdateVariables []string
	// SensitiveLocations are the credential locations checked from metadata (spec FR-224).
	SensitiveLocations []SensitiveLocation
	// FileReaders are the Bash programs that read files and that Read deny rules cover (FR-225).
	FileReaders []string
	// ChangeDirections is what adding, removing or changing a fact means for the change report
	// (spec FR-518).
	ChangeDirections ChangeDirections
}

// SensitiveLocation is one credential location the platform checks from metadata only.
type SensitiveLocation struct {
	// Category groups locations, such as "ssh" or "aws"; Label is the plain-words name the report
	// uses for it.
	Category string
	Label    string
	// Anchor is "home" or "project".
	Anchor string
	// Path is slash-separated and relative to the anchor.
	Path string
	// Kind is "file" or "dir".
	Kind string
}

package codex

import "github.com/volodymyrdovhan/abri/internal/facts"

// Extensions are the MCP servers, hooks and plugin settings of one file, reduced at the parse
// boundary (research X19 to X21).
type Extensions struct {
	Servers []Server
	Hooks   []Hook
	// HooksFeature is features.hooks; nil when not set.
	HooksFeature *bool
	Plugins      []PluginEntry
	Marketplaces []Marketplace
	// Notify is the program run after each turn, when the file sets notify.
	Notify *Notify
	// Literals are credentials written outside servers and hooks.
	Literals []Literal
	// EnvNames are the names of shell_environment_policy.set, for the latest version check alone.
	EnvNames []string
}

// Notify is the notify program, reduced. An empty command turns it off.
type Notify struct {
	Command                       string
	Literals                      []string
	Runner, RunnerResult, Package string
}

// Literal names the settings of one table that hold a credential as written, never its value.
type Literal struct {
	Owner    string
	Settings []string
}

// Server is one MCP server entry. An empty string or nil pointer is a key the entry does not set.
type Server struct {
	Name string
	// Command is the reduced command word; Host and Scheme are all that is kept of a URL.
	Command, Scheme, Host string
	Enabled               *bool
	Approval              string
	// ApprovedTools counts the tools set to run without asking.
	ApprovedTools int
	// Literals names the settings that hold a credential as written, never its value.
	Literals []string
	// Runner says the command starts a package or image runner.
	Runner, RunnerResult, Package string
	// HasCommand and HasArgs say the entry sets the key, well formed or not: together they decide
	// what a runner starts.
	HasCommand, HasArgs, HasURL bool
	// Loopback says the URL points at this computer.
	Loopback bool
	Invalid  bool
	// HeadersHelper says the entry runs a local command to make its HTTP headers.
	HeadersHelper bool
	// Use, EnvNames, WorkingDirectory and ArgWords serve the latest version check alone: ArgWords
	// are the arguments of an entry that sets no command.
	Use              *facts.PackageUse
	EnvNames         []string
	WorkingDirectory bool
	ArgWords         []string
}

// Hook is one hook handler.
type Hook struct {
	Event, Type, Command          string
	Group, Index                  int
	Literals                      []string
	Runner, RunnerResult, Package string
	Invalid                       bool
	// Skipped says Codex loads the entry's file but never runs this handler.
	Skipped bool
	// Use serves the latest version check alone.
	Use *facts.PackageUse
}

// HookFile is a hooks.json file.
type HookFile struct {
	Source facts.Source
	Hooks  []Hook
}

// PluginEntry is one [plugins."name@marketplace"] table.
type PluginEntry struct {
	ID      string
	Enabled *bool
}

// Marketplace is one [marketplaces.<name>] table.
type Marketplace struct{ Name, SourceType string }

// Plugin is an installed plugin that a configuration file names.
type Plugin struct {
	ID string
	// Source is the plugin's folder: not found means it is not installed and adds nothing,
	// unreadable or unsupported means what it adds is unknown.
	Source  facts.Source
	Version string
	// ServerSource is the file the servers come from; unknown means they could not be told.
	ServerSource facts.Source
	Servers      []Server
	HookFiles    []HookFile
	Instructions []Instruction
}

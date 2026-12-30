package facts

// Context is the unit a rule is evaluated in. Facts of different contexts are never combined.
type Context struct {
	ID         string `json:"id"`
	Agent      string `json:"agent"`
	ConfigHome string `json:"configHome"`
	// Project is the display path of the named project, or empty for the user-only contexts.
	Project string  `json:"project,omitempty"`
	Session Session `json:"session"`
	// Profile is the profile file a Codex context assesses as an alternative configuration.
	Profile string `json:"profile,omitempty"`
	// Trusted is "true", "false" or "unknown" for project contexts, empty otherwise; a Codex
	// project without a trust entry is "none".
	Trusted string `json:"trusted,omitempty"`
	// TrustReason says why the trust of an interactive project context is unknown.
	TrustReason Reason `json:"trustReason,omitempty"`
}

// CodexHomeScope labels a Codex home among the homes of a scope key, so that a scope with a
// Codex home other than the default differs from the scope without.
const CodexHomeScope = "codex:"

// AntigravityHomeScope does the same for an Antigravity home.
const AntigravityHomeScope = "antigravity:"

// Agents Abri knows, as contexts and applies.client name them.
const (
	AgentClaudeCode  = "claude-code"
	AgentCodex       = "codex"
	AgentAntigravity = "antigravity"
)

// AgentName is an agent's name in plain words; an agent Abri does not know keeps its identifier.
func AgentName(agent string) string {
	switch agent {
	case AgentClaudeCode:
		return "Claude Code"
	case AgentCodex:
		return "Codex"
	case AgentAntigravity:
		return "Antigravity"
	default:
		return agent
	}
}

// Session is the kind of Claude Code session a context describes.
type Session string

// Sessions.
const (
	SessionInteractive Session = "interactive"
	SessionHeadless    Session = "headless"
)

// Describe says in plain words which account or project and which kind of session a context
// covers.
func (c Context) Describe() string {
	return c.Who() + ", " + c.Session.Describe()
}

// Who names the account or project a context covers.
func (c Context) Who() string {
	who := "your account"
	if c.Project != "" {
		who = "project " + c.Project
	}
	// Claude Code's contexts are not prefixed; any other agent is named (spec v0.1-8 FR-013).
	if c.Agent != "" && c.Agent != AgentClaudeCode {
		who = AgentName(c.Agent) + ", " + who
	}
	if c.Profile != "" {
		who += " with profile " + c.Profile
	}
	return who
}

// Describe names a kind of session in plain words.
func (s Session) Describe() string {
	if s == SessionHeadless {
		return "claude -p runs"
	}
	return "interactive sessions"
}

// ContextID builds the epic's context id: <agent>/<home-id>/user/<session> or
// <agent>/<home-id>/<project-id>/<session>.
func ContextID(agent, homePath, projectPath string, session Session) string {
	scope := "user"
	if projectPath != "" {
		scope = ShortID(projectPath)
	}
	return agent + "/" + ShortID(homePath) + "/" + scope + "/" + string(session)
}

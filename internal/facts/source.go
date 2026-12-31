package facts

// State is the state of an input or a result (FR-014).
type State string

// Input states.
const (
	StatePresent  State = "present"
	StateNotFound State = "not-found"
	StateUnknown  State = "unknown"
)

// Reason explains an unknown state.
type Reason string

// Reasons. The first group is about inputs, the second about interpretation.
const (
	ReasonUnreadable         Reason = "unreadable"
	ReasonMalformed          Reason = "malformed"
	ReasonOverLimit          Reason = "over-limit"
	ReasonOutsideScope       Reason = "outside-scope"
	ReasonSymlinkLoop        Reason = "symlink-loop"
	ReasonUnsupported        Reason = "unsupported"
	ReasonHostnameUnresolved Reason = "hostname-unresolved"

	ReasonStateFileNotFound Reason = "state-file-not-found"
	ReasonUnparseable       Reason = "unparseable"

	ReasonManagedProfile           Reason = "managed-profile-not-interpreted"
	ReasonManagedMerge             Reason = "managed-merge-not-modelled"
	ReasonManagedBehaviourInvalid  Reason = "managed-behaviour-invalid"
	ReasonManagedTypeConflict      Reason = "managed-type-conflict"
	ReasonManagedCacheUnrecognised Reason = "managed-cache-unrecognised"
	ReasonRepositoryRootUnknown    Reason = "repository-root-unknown"
	ReasonTrustNotPersisted        Reason = "trust-not-persisted"
	ReasonTrustKeyAmbiguous        Reason = "trust-key-ambiguous"
	ReasonNoLauncherFound          Reason = "no-launcher-found"
	ReasonLauncherUnmapped         Reason = "launcher-unmapped"
	ReasonUpdateModeUnmapped       Reason = "update-mode-unmapped"
	ReasonLocalTrackingUnknown     Reason = "local-file-tracking-unknown"
	ReasonAutoAvailability         Reason = "auto-availability-unknown"
	ReasonPlanAllowRules           Reason = "plan-mode-allow-rules-undocumented"
	ReasonUnresolvableDirectory    Reason = "unresolvable-directory"
	ReasonSensitiveLinkNotFollowed Reason = "sensitive-link-not-followed"
	ReasonACLNotRead               Reason = "acl-not-read"
	ReasonRetryUnderReadBlock      Reason = "retry-under-read-block"
	ReasonPlanBypassUnknown        Reason = "plan-bypass-availability-unknown"
	ReasonVersionUnknown           Reason = "version-unknown"
	ReasonVersionOutsideRange      Reason = "version-outside-range"
	ReasonRuleEvaluation           Reason = "rule-evaluation-failed"
	ReasonAgentFailed              Reason = "agent-failed"
	ReasonPluginCacheOverride      Reason = "plugin-cache-override"
	ReasonPluginNotInstalled       Reason = "plugin-not-installed"
	ReasonPluginPolicyUnproven     Reason = "plugin-policy-unproven"
	ReasonIdentityWithheld         Reason = "identity-withheld"
	ReasonEndpointUnproven         Reason = "endpoint-comparison-unproven"
	ReasonVersionNotFixed          Reason = "version-not-fixed"
	ReasonVersionNotRecorded       Reason = "version-not-recorded"
	ReasonStoreLayoutUnverified    Reason = "store-layout-unverified"
	ReasonUpdateUnproven           Reason = "plugin-update-unproven"
	ReasonOriginUnknown            Reason = "marketplace-origin-unknown"
	ReasonFrontmatterRejected      Reason = "frontmatter-rejected"
	ReasonInvalidEncoding          Reason = "invalid-encoding"
	ReasonProtectedTarget          Reason = "protected-target"
	ReasonChangedAfterCheck        Reason = "changed-after-check"
	ReasonHookLimit                Reason = "hook-limit"
	ReasonMayBeExcluded            Reason = "may-be-excluded"
	ReasonReferenceUnmatched       Reason = "reference-unmatched"
	ReasonNameRefused              Reason = "name-refused"
	ReasonAgentSkipped             Reason = "agent-skipped"
	ReasonSessionDependent         Reason = "session-dependent"
	ReasonLaunchLimit              Reason = "launch-limit-unproven"
	ReasonNoDocumentedBasis        Reason = "no-documented-basis"
	ReasonAccountDependent         Reason = "account-dependent"
	ReasonApplicabilityUnknown     Reason = "applicability-unknown"
	ReasonContextUnrecognised      Reason = "context-unrecognised"
	ReasonApprovalRequired         Reason = "approval-required"
	ReasonToolAnnotations          Reason = "tool-annotations-unknown"
	ReasonLockEffectUnproven       Reason = "lock-effect-unproven"
	ReasonMarkerInCode             Reason = "marker-in-code"
	ReasonHardLinked               Reason = "hard-linked"
	// ReasonGitfileMainCheckout marks what may live in the main checkout of a git worktree, which
	// Abri does not open (spec FR-415).
	ReasonGitfileMainCheckout Reason = "gitfile-main-checkout"
	// ReasonSandboxApprovalUnknown marks a result that depends on whether the sandbox runs its
	// commands without a prompt, which Abri could not decide (phase 6c FR-6C01).
	ReasonSandboxApprovalUnknown Reason = "sandbox-approval-unknown"
	// ReasonSandboxUnverified marks a result that depends on a sandbox whose start needs programs
	// or kernel features of the system, which files do not show.
	ReasonSandboxUnverified Reason = "sandbox-unverified"
)

// Source is one file Abri tried to read, or checked from metadata.
type Source struct {
	ID string `json:"id"`
	// Path is the display path, relative to ~ when under the home directory (FR-021).
	Path   string `json:"path"`
	Scope  string `json:"scope"`
	Role   string `json:"role"`
	State  State  `json:"state"`
	Reason Reason `json:"reason,omitempty"`
}

// Source scopes.
const (
	ScopeManaged       = "managed"
	ScopeManagedMDM    = "managed-mdm"
	ScopeManagedRemote = "managed-remote"
	ScopeUser          = "user"
	// ScopeSystem is a machine-wide configuration file and ScopeProfile a Codex profile file.
	ScopeSystem       = "system"
	ScopeProfile      = "profile"
	ScopeProject      = "project"
	ScopeProjectLocal = "project-local"
	// ScopePlugin is a hook or server an installed plugin provides, whatever scope it is installed in.
	ScopePlugin = "plugin"
	// ScopeFrontmatter is a hook or server declared in the frontmatter of a skill, command or agent.
	ScopeFrontmatter = "frontmatter"
	// ScopeInstall is the installed program, such as a launcher found on the search path.
	ScopeInstall = "install"
	// ScopeLocal is a plugin installed for one project and kept out of version control; it appears
	// only in the scope attribute of plugin facts, never as a source's scope.
	ScopeLocal = "local"
)

// Plain-words scope labels that sandbox and directory facts carry in their scope attribute.
const (
	ScopeLabelManaged       = "managed settings"
	ScopeLabelManagedRemote = "server-managed settings"
	ScopeLabelManagedMDM    = "the managed configuration profile"
	ScopeLabelProject       = "project settings"
	ScopeLabelProjectLocal  = "local project settings"
	ScopeLabelUser          = "user settings"
)

// Scopes lists every value the scope attribute of a fact can hold, for the schema's enum and its
// test: the source scopes, the plugin installation scopes, the plain-words labels and the empty
// scope of a plugin that settings declare but no record installs.
func Scopes() []string {
	return []string{
		ScopeManaged, ScopeManagedMDM, ScopeManagedRemote, ScopeUser, ScopeSystem, ScopeProfile, ScopeProject, ScopeProjectLocal,
		ScopePlugin, ScopeFrontmatter, ScopeInstall, ScopeLocal, "",
		ScopeLabelManaged, ScopeLabelManagedRemote, ScopeLabelManagedMDM, ScopeLabelProject,
		ScopeLabelProjectLocal, ScopeLabelUser,
	}
}

// Source roles.
const (
	RoleSettings = "settings"
	RoleHome     = "config-home"
	// RoleState is the agent's state file, of which only project paths and trust flags are read.
	RoleState = "state-file"
	// RoleLauncher is a program on the search path, checked from metadata and its link text.
	RoleLauncher = "launcher"
	// RoleInstruction is an instruction file, rule, skill, agent or command, read once in memory.
	RoleInstruction = "instruction"
	// RoleSensitive is a credential location, checked from metadata only (never opened).
	RoleSensitive = "sensitive-location"
)

package facts

import "time"

// Fact is one normalised observation or derived capability in one context.
type Fact struct {
	ID       string         `json:"id"`
	Kind     string         `json:"kind"`
	Context  string         `json:"context"`
	Subject  string         `json:"subject"`
	Attrs    map[string]any `json:"attrs"`
	Evidence Evidence       `json:"evidence"`
}

// Fact kinds.
const (
	KindPermissionMode    = "permission.mode"
	KindCapabilityShell   = "capability.shell"
	KindCredentialLiteral = "credential.literal" //nolint:gosec // G101: a fact kind name, not a credential
	// KindAgentVersion is the installed agent's version record, once per assessed home.
	KindAgentVersion = "agent.version"
	// KindProjectUnassessed is a project the agent's state file lists that was not named.
	KindProjectUnassessed = "project.unassessed"
	// KindConfigHomeUnassessed is a configuration home that exists but was not selected.
	KindConfigHomeUnassessed = "config-home.unassessed"
	// KindSandbox is a context's resolved sandbox: its state and the keys that decide it.
	KindSandbox = "sandbox"
	// KindCapabilityNetwork is what a context may send over the network without asking.
	KindCapabilityNetwork = "capability.network"
	// KindCapabilityFileRead is the widest area the file tools read without asking.
	KindCapabilityFileRead = "capability.file-read"
	// KindCapabilityFileEdit is whether file edits run without asking.
	KindCapabilityFileEdit = "capability.file-edit"
	// KindDirectoryAdditional is one additional directory entry and whether it applies.
	KindDirectoryAdditional = "directory.additional"
	// KindResourceSensitive is one category of credential locations and whether it is reachable.
	KindResourceSensitive = "resource.sensitive"
	// Extension facts are reduced, per-context records; they never contain raw secrets.
	KindMCPServer       = "extension.mcp-server"
	KindHook            = "extension.hook"
	KindRepositoryEntry = "extension.repository-entry"
	KindPackageRunner   = "extension.package-runner"
	KindExtensionRoute  = "capability.extension-route"
	// KindPlugin is one recorded or settings-declared plugin in a context; KindMarketplace one
	// recorded or settings-declared marketplace (spec FR-3B01).
	KindPlugin      = "extension.plugin"
	KindMarketplace = "extension.marketplace"
	// KindComponentVersion is the version record of one plugin, marketplace, server or declared
	// component; KindPluginUpdate is one plugin's effective automatic update mode (spec FR-3B06, 07).
	KindComponentVersion = "extension.component-version"
	KindPluginUpdate     = "extension.plugin-update"
	KindExfilPath        = "capability.exfil-path"
	// KindInstruction is one instruction file, rule, skill, agent or command in a context, and
	// KindInstructionImport one import found in an instruction file (spec FR-3C01, FR-3C07). They
	// hold locations and counts, never text.
	KindInstruction       = "instruction.file"
	KindInstructionImport = "instruction.import"
	// KindInstructionHidden is the result of the hidden-character check of one instruction file,
	// separate from the file itself so that its unknown reason is its own (spec FR-3C10).
	KindInstructionHidden = "instruction.hidden"
	// KindMCPReference is a server an agent names in its frontmatter without defining it, and what
	// it resolves to in a context (spec FR-3C06).
	KindMCPReference = "extension.mcp-reference"
	// KindInstructionTools is the tool grant in the frontmatter of one skill or command: what
	// allowed-tools pre-approves, and whether it applies without the folder being trusted (spec
	// FR-3C11).
	KindInstructionTools = "instruction.tools"
	// KindInstructionShell is the shell commands a skill or command asks Claude Code to run when it
	// is invoked, found as markers in its body (spec FR-3C12).
	KindInstructionShell = "instruction.shell"
	// KindGuardrails is what stands between the agent and a command in one context, and the
	// sources whose absence decides it: the possible results of the commands no allow rule grants,
	// and how many deny rules apply (spec FR-6B02, FR-6B05). Only the guardrail rules cite it, so
	// the shipped rules' sources stay as they were.
	KindGuardrails = "guardrail.state"
	// KindDenyRules is how many permissions.deny rules apply in one context and whether every
	// applying file was assessed, with the sources that lack the key (spec FR-6B12). Only CC-GUARD-003
	// cites it.
	KindDenyRules = "guardrail.deny"
	// KindExtensionCapability is what one enabled extension's configuration shows it can do: start a
	// program, reach a remote endpoint, run a command, send a web request, bring hooks or servers,
	// pre-approve tools or run shell commands. It is derived from the extension facts of the context,
	// so one rule can list the extensions of every kind (spec FR-6B08).
	KindExtensionCapability = "extension.capability"
	// KindCommandRule is one Codex command rule prefix with its decision and the strictest
	// decision among the rules that cover it (spec v0.1-8 FR-009).
	KindCommandRule = "command.rule"
)

// Kinds lists every fact kind the code emits, for the schema's enum and its test.
func Kinds() []string {
	return []string{
		KindPermissionMode, KindCapabilityShell, KindCredentialLiteral, KindAgentVersion,
		KindProjectUnassessed, KindConfigHomeUnassessed, KindSandbox, KindCapabilityNetwork,
		KindCapabilityFileRead, KindCapabilityFileEdit, KindDirectoryAdditional, KindResourceSensitive,
		KindMCPServer, KindHook, KindRepositoryEntry, KindPackageRunner, KindExtensionRoute,
		KindPlugin, KindMarketplace, KindComponentVersion, KindPluginUpdate, KindExfilPath,
		KindInstruction, KindInstructionImport, KindInstructionHidden, KindMCPReference,
		KindInstructionTools, KindInstructionShell, KindGuardrails, KindDenyRules, KindExtensionCapability,
		KindCommandRule,
	}
}

// Evidence is the envelope every fact carries (FR-027).
type Evidence struct {
	State       EvidenceState `json:"state"`
	Sources     []SourceRef   `json:"sources"`
	Method      string        `json:"method"`
	CollectedAt time.Time     `json:"collectedAt"`
	Limitations []string      `json:"limitations"`
}

// SourceRef points at a source and the key in it.
type SourceRef struct {
	Source string `json:"source"`
	Key    string `json:"key"`
	// Decides marks the source that takes effect when scopes conflict (FR-008).
	Decides bool `json:"decides,omitempty"`
	// Absent says the finding rests on the key's absence in this source: the key is not set, its
	// list is empty, or the source file does not exist (spec FR-6B05). Empty for a key that is there.
	Absent Absence `json:"absent,omitempty"`
}

// Absence says how a key is missing from a source.
type Absence string

// Absences.
const (
	AbsentNotSet   Absence = "not-set"
	AbsentEmpty    Absence = "empty"
	AbsentNotFound Absence = "not-found"
)

// EvidenceState says how sure Abri is.
type EvidenceState string

// Evidence states, strongest first.
const (
	EvidenceObserved   EvidenceState = "observed"
	EvidenceTested     EvidenceState = "tested"
	EvidenceConfigured EvidenceState = "configured"
	EvidenceInferred   EvidenceState = "inferred"
	EvidenceUnknown    EvidenceState = "unknown"
)

// Collection methods.
const (
	MethodFileParse    = "file-parse"
	MethodFileMetadata = "file-metadata"
	MethodDerived      = "derived"
)

// Weaker returns the weaker of two evidence states.
func Weaker(a, b EvidenceState) EvidenceState {
	if evidenceRank(b) < evidenceRank(a) {
		return b
	}
	return a
}

func evidenceRank(s EvidenceState) int {
	switch s {
	case EvidenceObserved:
		return 4
	case EvidenceTested:
		return 3
	case EvidenceConfigured:
		return 2
	case EvidenceInferred:
		return 1
	case EvidenceUnknown:
		return 0
	default:
		return 0
	}
}

// NewFact builds a fact with its stable id.
func NewFact(kind, context, subject string, attrs map[string]any, ev Evidence) Fact {
	return Fact{
		ID:       ShortID(kind, context, subject),
		Kind:     kind,
		Context:  context,
		Subject:  subject,
		Attrs:    attrs,
		Evidence: ev,
	}
}

// Distinguished returns the fact with an identifier that also depends on the parts given, for
// facts that share a kind, a context and a subject but differ in something that is part of what
// they are, such as the scope a server of the same name is configured in.
func (f Fact) Distinguished(parts ...string) Fact {
	f.ID = ShortID(append([]string{f.Kind, f.Context, f.Subject}, parts...)...)
	return f
}

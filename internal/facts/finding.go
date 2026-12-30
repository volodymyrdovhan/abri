package facts

// Finding is what a rule concluded in one context.
type Finding struct {
	ID    string  `json:"id"`
	Rule  RuleRef `json:"rule"`
	Title string  `json:"title"`
	// Category is the rule's category, such as "execution" or "coverage".
	Category    string          `json:"category,omitempty"`
	Context     string          `json:"context"`
	Outcome     Outcome         `json:"outcome"`
	Reason      Reason          `json:"reason,omitempty"`
	Severity    Severity        `json:"severity"`
	Evidence    EvidenceState   `json:"evidence"`
	Consequence string          `json:"consequence"`
	Subjects    []string        `json:"subjects"`
	Explain     Explain         `json:"explain"`
	Limitations []string        `json:"limitations"`
	Sources     []FindingSource `json:"sources"`
	// Impact says in plain words what could happen if the configuration is misused or deceived: a
	// possibility, never something that happened (spec FR-618).
	Impact string `json:"impact"`
	// Items are the facts a grouped finding is about, one each, in subject order; it is empty for a
	// rule that does not report per fact (spec FR-616).
	Items []FindingItem `json:"items"`
}

// FindingItem is one fact of a grouped finding. Its ID is built from the rule, the context and the
// subject, so it names the same fact from one scan to the next and the change report compares by it
// (spec FR-616, FR-619).
type FindingItem struct {
	ID      string `json:"id"`
	Subject string `json:"subject"`
	// Label names the item in plain words, such as a hook's event, position and matcher; Detail is
	// the per-item phrase of the technical and expert levels. Neither holds a command, a URL or a
	// header (spec FR-617).
	Label   string          `json:"label"`
	Detail  string          `json:"detail"`
	Sources []FindingSource `json:"sources"`
}

// RuleRef names a rule and its version.
type RuleRef struct {
	ID      string `json:"id"`
	Version int    `json:"version"`
}

// Outcome is a finding or an unknown: the rule could not decide.
type Outcome string

// Outcomes.
const (
	OutcomeFinding Outcome = "finding"
	OutcomeUnknown Outcome = "unknown"
)

// Severity of a finding.
type Severity string

// Severities, lowest first.
const (
	SeverityInfo     Severity = "info"
	SeverityLow      Severity = "low"
	SeverityMedium   Severity = "medium"
	SeverityHigh     Severity = "high"
	SeverityCritical Severity = "critical"
)

// Explain holds the three explanation levels.
type Explain struct {
	Simple    string `json:"simple"`
	Technical string `json:"technical"`
	Expert    string `json:"expert"`
}

// FindingSource is a file and key involved in a finding.
type FindingSource struct {
	Path    string `json:"path"`
	Key     string `json:"key"`
	Scope   string `json:"scope"`
	Decides bool   `json:"decides,omitempty"`
	// Absent says the finding rests on the key's absence in this source (spec FR-6B05).
	Absent Absence `json:"absent,omitempty"`
}

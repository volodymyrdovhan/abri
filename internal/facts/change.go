package facts

import "time"

// ChangeReport is what changed between two scans of the same homes and projects, or the reason
// it cannot be said (spec FR-512). It holds report values only: never a content hash or an
// install commit, which exist in the owner-only snapshots alone (spec FR-510).
type ChangeReport struct {
	// Comparable says whether the two scans were compared; Reason and Side explain `no` and
	// `not-compared`.
	Comparable Comparable       `json:"comparable"`
	Reason     ComparisonReason `json:"reason,omitempty"`
	Side       ChangeSide       `json:"side,omitempty"`
	// From and To are the scan times of the two snapshots, where they exist.
	From time.Time `json:"from,omitzero"`
	To   time.Time `json:"to,omitzero"`
	// Changes, NotCompared and Findings are filled only when Comparable is `yes`.
	Changes     []Change       `json:"changes"`
	NotCompared []NotCompared  `json:"notCompared"`
	Findings    FindingChanges `json:"findings"`
	// VersionNote names the Abri or rule pack versions that differ between the two scans, because
	// some differences may come from them.
	VersionNote *VersionNote `json:"versionNote,omitempty"`
	// Limitations are the standing statements about what cannot be seen; Integrity is the fixed
	// note that any program running as the user can alter snapshots (epic FR-031).
	Limitations []string `json:"limitations"`
	Integrity   string   `json:"integrity"`
}

// Comparable is the state of a comparison.
type Comparable string

// Comparable states.
const (
	// ComparableYes: two complete snapshots were compared.
	ComparableYes Comparable = "yes"
	// ComparableFirstScan: there is no baseline in the scope (a scan), or only one snapshot (diff).
	ComparableFirstScan Comparable = "first-scan"
	// ComparableNoSnapshots: `diff` found no snapshot in the scope.
	ComparableNoSnapshots Comparable = "no-snapshots"
	// ComparableNo: a snapshot exists but cannot be compared; Reason says why.
	ComparableNo Comparable = "no"
	// ComparableNotCompared: this scan was not compared; Reason says why.
	ComparableNotCompared Comparable = "not-compared"
)

// NewChangeReport is the change report of a scan that was not compared, or that has nothing to
// compare with: it holds the state, the reason and side where there are any, and no changes. The
// lists are empty, never null, so every format shows the same shape.
func NewChangeReport(state Comparable, reason ComparisonReason, side ChangeSide) ChangeReport {
	return ChangeReport{
		Comparable: state, Reason: reason, Side: side,
		Changes:     []Change{},
		NotCompared: []NotCompared{},
		Findings:    FindingChanges{New: []FindingRef{}, Resolved: []FindingRef{}, Changed: []FindingChange{}},
		Limitations: []string{},
	}
}

// ComparableStates lists every comparable state, for the schema's enum and its test.
func ComparableStates() []string {
	return []string{
		string(ComparableYes), string(ComparableFirstScan), string(ComparableNoSnapshots),
		string(ComparableNo), string(ComparableNotCompared),
	}
}

// ComparisonReason says why a comparison did not happen. The first group is the ways a stored
// snapshot can be unusable (spec FR-506); the second is the ways a scan is not compared.
type ComparisonReason string

// Comparison reasons.
const (
	ComparisonNotRegular         ComparisonReason = "not-regular"
	ComparisonNotOwned           ComparisonReason = "not-owned"
	ComparisonOversized          ComparisonReason = "oversized"
	ComparisonUnreadable         ComparisonReason = "unreadable"
	ComparisonCorrupt            ComparisonReason = "corrupt"
	ComparisonPartial            ComparisonReason = "partial"
	ComparisonIncompatibleSchema ComparisonReason = "incompatible-schema"
	ComparisonDifferentScope     ComparisonReason = "different-scope"

	ComparisonNoSnapshot            ComparisonReason = "no-snapshot"
	ComparisonScanIncomplete        ComparisonReason = "scan-incomplete"
	ComparisonStateDirectoryRefused ComparisonReason = "state-directory-refused"
)

// ComparisonReasons lists every comparison reason, for the schema's enum and its test.
func ComparisonReasons() []string {
	return []string{
		string(ComparisonNotRegular), string(ComparisonNotOwned), string(ComparisonOversized),
		string(ComparisonUnreadable), string(ComparisonCorrupt), string(ComparisonPartial),
		string(ComparisonIncompatibleSchema), string(ComparisonDifferentScope),
		string(ComparisonNoSnapshot), string(ComparisonScanIncomplete),
		string(ComparisonStateDirectoryRefused),
	}
}

// ChangeSide says which of the two snapshots of a `diff` failed its checks.
type ChangeSide string

// Change sides.
const (
	SideFrom ChangeSide = "from"
	SideTo   ChangeSide = "to"
)

// ChangeSides lists every side, for the schema's enum and its test.
func ChangeSides() []string { return []string{string(SideFrom), string(SideTo)} }

// Change is one added, removed or changed fact (spec FR-507).
type Change struct {
	FactID  string `json:"factId"`
	Kind    string `json:"kind"`
	Context string `json:"context"`
	// ContextLabel says in plain words which account or project and which session the change is in.
	ContextLabel string `json:"contextLabel"`
	Subject      string `json:"subject"`
	// Name is the plain name the reports show for the entry: the fact's name, path or event, or
	// the kind label where it has none (spec FR-610). It is empty in a phase 5 report.
	Name string `json:"name,omitempty"`
	// Sources are where the fact came from, in the scan that still holds it.
	Sources []FindingSource `json:"sources"`
	Change  ChangeKind      `json:"change"`
	// Direction and DirectionReason say whether the change widened or narrowed what the agent can
	// do, and why Abri says so (spec FR-508).
	Direction       Direction `json:"direction"`
	DirectionReason string    `json:"directionReason"`
	// Attributes are the attributes that changed, as the reports show their values.
	Attributes []AttributeChange `json:"attributes"`
	// ContentChanged is true when the content identity changed; the identity itself is not here.
	ContentChanged bool           `json:"contentChanged"`
	Version        *VersionChange `json:"version,omitempty"`
}

// ChangeKind is what happened to a fact.
type ChangeKind string

// Change kinds.
const (
	ChangeKindAdded   ChangeKind = "added"
	ChangeKindRemoved ChangeKind = "removed"
	ChangeKindChanged ChangeKind = "changed"
)

// ChangeKinds lists every change kind, for the schema's enum and its test.
func ChangeKinds() []string {
	return []string{string(ChangeKindAdded), string(ChangeKindRemoved), string(ChangeKindChanged)}
}

// Direction says whether a change widened or narrowed what the agent can do.
type Direction string

// Directions.
const (
	DirectionWidened  Direction = "widened"
	DirectionNarrowed Direction = "narrowed"
	DirectionNeutral  Direction = "neutral"
	DirectionUnknown  Direction = "unknown"
)

// Directions lists every direction, for the schema's enum and its test.
func Directions() []string {
	return []string{
		string(DirectionWidened), string(DirectionNarrowed), string(DirectionNeutral), string(DirectionUnknown),
	}
}

// Reasons Abri gives for a direction that is not decided by the table's ordering.
const (
	ExplainNotClassified = "not classified"
	ExplainMixed         = "mixed"
	ExplainContent       = "content changed"
	ExplainVersion       = "version changed"
	ExplainOrderOnly     = "order only"
	ExplainOrderChanged  = "order changed"
	ExplainNeutral       = "no security meaning"
	ExplainOutsideOrder  = "value not in the rule pack's ordering"
	ExplainEvidence      = "how sure Abri is changed"
)

// AttributeChange is one attribute of a changed fact with its value before and after, as the
// reports show it.
type AttributeChange struct {
	Name   string `json:"name"`
	Before string `json:"before"`
	After  string `json:"after"`
}

// VersionChange classifies a change of an installed component's version (spec FR-509).
type VersionChange struct {
	Class  VersionClass `json:"class"`
	From   string       `json:"from"`
	To     string       `json:"to"`
	Reason string       `json:"reason,omitempty"`
}

// VersionClass is the kind of version change.
type VersionClass string

// Version classes.
const (
	VersionClassUpgraded            VersionClass = "upgraded"
	VersionClassDowngraded          VersionClass = "downgraded"
	VersionClassChangedOrderUnknown VersionClass = "changed-order-unknown"
	VersionClassSameVersionNew      VersionClass = "same-version-new-content"
	VersionClassBecameUnknown       VersionClass = "became-unknown"
	VersionClassBecameKnown         VersionClass = "became-known"
)

// VersionClasses lists every version class, for the schema's enum and its test.
func VersionClasses() []string {
	return []string{
		string(VersionClassUpgraded), string(VersionClassDowngraded),
		string(VersionClassChangedOrderUnknown), string(VersionClassSameVersionNew),
		string(VersionClassBecameUnknown), string(VersionClassBecameKnown),
	}
}

// Reasons for a changed version whose order is unknown.
const (
	// VersionReasonEqualPrecedence: the strings differ but the precedence does not, such as two
	// builds of one version.
	VersionReasonEqualPrecedence = "equal-precedence"
	// VersionReasonNotComparable: a known version does not parse as comparable.
	VersionReasonNotComparable = "not-comparable"
)

// NotCompared is a component whose content identity was not compared, with the reason. It is
// never a change (spec FR-512).
type NotCompared struct {
	FactID  string            `json:"factId"`
	Kind    string            `json:"kind"`
	Subject string            `json:"subject"`
	Reason  NotComparedReason `json:"reason"`
}

// NotComparedReason says why a component's content identity was not compared.
type NotComparedReason string

// Not-compared reasons.
const (
	NotComparedSchemeChanged       NotComparedReason = "identity-scheme-changed"
	NotComparedNamesChanged        NotComparedReason = "credential-names-changed"
	NotComparedIdentityUnavailable NotComparedReason = "identity-unavailable"
	// NotComparedAgent: the two scans did not assess the same homes of an agent.
	NotComparedAgent NotComparedReason = "agent-not-assessed"
)

// NotComparedReasons lists every not-compared reason, for the schema's enum and its test.
func NotComparedReasons() []string {
	return []string{
		string(NotComparedSchemeChanged), string(NotComparedNamesChanged), string(NotComparedIdentityUnavailable),
		string(NotComparedAgent),
	}
}

// FindingChanges lists the items of the findings that are new, resolved or changed since the last
// scan. A grouped finding is compared by its items; a finding of a rule that does not report per
// fact is one item (spec FR-619). Unchanged counts items.
type FindingChanges struct {
	New       []FindingRef    `json:"new"`
	Resolved  []FindingRef    `json:"resolved"`
	Changed   []FindingChange `json:"changed"`
	Unchanged int             `json:"unchanged"`
}

// FindingRef names a finding, or an item of a grouped finding, without its explanations: its ID is
// the item's and its Subjects hold the item's label (spec FR-619).
type FindingRef struct {
	ID       string   `json:"id"`
	Rule     RuleRef  `json:"rule"`
	Title    string   `json:"title"`
	Outcome  Outcome  `json:"outcome"`
	Severity Severity `json:"severity"`
	Subjects []string `json:"subjects"`
}

// FindingChange is a finding present in both scans whose outcome or severity changed.
type FindingChange struct {
	FindingRef
	WasOutcome  Outcome  `json:"wasOutcome"`
	WasSeverity Severity `json:"wasSeverity"`
}

// VersionNote names the versions that differ between the two scans.
type VersionNote struct {
	Tool     *VersionPair `json:"tool,omitempty"`
	RulePack *VersionPair `json:"rulePack,omitempty"`
	// Installed is set by `diff` when the Abri or rule pack installed now differs from the one that
	// made the later scan: the comparison was recomputed with the installed rule pack's table, so
	// its directions may differ from the ones the scan reported. From is the later scan's version
	// and To the installed one.
	Installed *InstalledVersions `json:"installed,omitempty"`
}

// InstalledVersions are the versions installed now, against the later scan's.
type InstalledVersions struct {
	Tool     *VersionPair `json:"tool,omitempty"`
	RulePack *VersionPair `json:"rulePack,omitempty"`
}

// VersionPair is a version in the earlier scan and in the later one.
type VersionPair struct {
	From string `json:"from"`
	To   string `json:"to"`
}

// Standing statements every change report carries (spec FR-509, FR-510, epic FR-031).
const (
	ChangeIntegrityNote         = "Any program running as you can alter the saved snapshots, so this comparison shows what the saved scan said, not proof of what the files held."
	LimitationNoContentIdentity = "A change to Claude Code or to an MCP server that keeps the same version cannot be seen, because Abri does not read their files."
	LimitationReducedValues     = "A change only to a value that Abri reduces before comparing, such as a credential, cannot be seen. Someone who holds a saved snapshot may be able to guess short or common file contents from it."
)

// ChangeDirections is the rule pack's table of what a change means (spec FR-518). Kinds are fact
// kinds; a kind or attribute the table does not list is classified unknown.
type ChangeDirections struct {
	Kinds map[string]KindDirections
}

// KindDirections says what adding or removing a fact of one kind means, and how each of its
// attributes is read when it changes.
type KindDirections struct {
	Added      Direction
	Removed    Direction
	Attributes map[string]AttributeDirection
}

// AttributeDirection reads one attribute. Order lists its values from narrower to wider; Neutral
// marks an attribute without security meaning; Ordered marks a list whose element order matters.
type AttributeDirection struct {
	Order   []string
	Neutral bool
	Ordered bool
}

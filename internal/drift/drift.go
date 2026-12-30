// Package drift compares two scans of the same homes and projects and says what changed, whether
// it widened or narrowed what the agent can do, and why (spec FR-507 to FR-509, FR-512). It is
// pure: it reads two snapshots as values and the rule pack's direction table, and does no I/O.
package drift

import (
	"cmp"
	"slices"
	"strings"

	"github.com/volodymyrdovhan/abri/internal/facts"
)

// Side is one of the two scans being compared, with the protected identities that were saved
// beside it and the identity scheme and credential-name list they were computed under.
type Side struct {
	Scan       facts.Scan
	Identities facts.Identities
	Scheme     int
	NameList   string
}

// view indexes one side for lookup.
type view struct {
	Side
	facts    map[string][]facts.Fact
	sources  map[string]facts.Source
	contexts map[string]facts.Context
}

func newView(s Side) view {
	v := view{
		Side:     s,
		facts:    make(map[string][]facts.Fact, len(s.Scan.Facts)),
		sources:  make(map[string]facts.Source, len(s.Scan.Sources)),
		contexts: make(map[string]facts.Context, len(s.Scan.Contexts)),
	}
	for _, f := range s.Scan.Facts {
		v.facts[f.ID] = append(v.facts[f.ID], f)
	}
	for _, src := range s.Scan.Sources {
		v.sources[src.ID] = src
	}
	for _, c := range s.Scan.Contexts {
		v.contexts[c.ID] = c
	}
	return v
}

// nth is the n-th fact of a scan that has this identifier. Identifiers are unique in what the
// scanner produces, but a scan read back from a file may repeat one; matching the repeats in the
// order they appear keeps a rescan of the same configuration free of changes.
func (v view) nth(id string, n int) (facts.Fact, bool) {
	same := v.facts[id]
	if n >= len(same) {
		return facts.Fact{}, false
	}
	return same[n], true
}

// label says in plain words which account or project and session a context covers.
func (v view) label(context string) string {
	if c, ok := v.contexts[context]; ok {
		return c.Describe()
	}
	return context
}

// sourcesOf lists where a fact came from, with the display path of each source.
func (v view) sourcesOf(f facts.Fact) []facts.FindingSource {
	out := make([]facts.FindingSource, 0, len(f.Evidence.Sources))
	for _, ref := range f.Evidence.Sources {
		if src, ok := v.sources[ref.Source]; ok {
			out = append(out, facts.FindingSource{Path: src.Path, Key: ref.Key, Scope: src.Scope, Decides: ref.Decides})
		}
	}
	return out
}

// Compare says what changed from one scan to the next under the rule pack's direction table. The
// report it returns is always comparable `yes`; the caller decides whether a comparison happens.
func Compare(from, to Side, table facts.ChangeDirections) facts.ChangeReport {
	from, to, skipped := comparableAgents(from, to)
	// A saved scan may come from an Abri that kept more than this one does.
	from.Scan, to.Scan = protect(from.Scan), protect(to.Scan)
	r := facts.ChangeReport{
		Comparable:  facts.ComparableYes,
		From:        from.Scan.ScannedAt,
		To:          to.Scan.ScannedAt,
		Changes:     []facts.Change{},
		NotCompared: []facts.NotCompared{},
		Findings: facts.FindingChanges{
			New: []facts.FindingRef{}, Resolved: []facts.FindingRef{}, Changed: []facts.FindingChange{},
		},
		VersionNote: versionNote(from.Scan, to.Scan),
		Limitations: []string{facts.LimitationNoContentIdentity, facts.LimitationReducedValues},
		Integrity:   facts.ChangeIntegrityNote,
	}
	c := comparer{from: newView(from), to: newView(to), table: table}
	seen := map[string]int{}
	for _, f := range to.Scan.Facts {
		old, ok := c.from.nth(f.ID, seen[f.ID])
		seen[f.ID]++
		if !ok {
			r.Changes = append(r.Changes, c.presence(c.to, f, facts.ChangeKindAdded))
			continue
		}
		change, changed, notCompared := c.compare(old, f)
		if changed {
			r.Changes = append(r.Changes, change)
		}
		r.NotCompared = append(r.NotCompared, notCompared...)
	}
	seen = map[string]int{}
	for _, f := range from.Scan.Facts {
		_, ok := c.to.nth(f.ID, seen[f.ID])
		seen[f.ID]++
		if !ok {
			r.Changes = append(r.Changes, c.presence(c.from, f, facts.ChangeKindRemoved))
		}
	}
	r.Findings = compareFindings(from.Scan.Findings, to.Scan.Findings)
	sortChanges(r.Changes)
	r.NotCompared = append(r.NotCompared, skipped...)
	sortNotCompared(r.NotCompared)
	return r
}

type comparer struct {
	from, to view
	table    facts.ChangeDirections
}

// presence is the change of a fact that only one scan holds.
func (c comparer) presence(v view, f facts.Fact, kind facts.ChangeKind) facts.Change {
	d := presence(c.table, f.Kind, kind)
	return facts.Change{
		FactID: f.ID, Kind: f.Kind, Context: f.Context, ContextLabel: v.label(f.Context), Subject: f.Subject,
		Name: nameOf(f), Sources: v.sourcesOf(f), Change: kind, Direction: d.direction, DirectionReason: d.reason,
		Attributes: []facts.AttributeChange{},
	}
}

// nameOf is the plain name of a fact for the change lists: its string `name`, else its `path`,
// else its `event`, else empty, which the reports fill with the kind label (spec FR-610).
func nameOf(f facts.Fact) string {
	for _, attr := range []string{"name", "path", "event"} {
		if s, ok := f.Attrs[attr].(string); ok && s != "" {
			return s
		}
	}
	return ""
}

// compare compares one fact present in both scans. It reports whether anything changed and the
// components whose content identity could not be compared.
func (c comparer) compare(a, b facts.Fact) (facts.Change, bool, []facts.NotCompared) {
	rules := c.table.Kinds[b.Kind].Attributes
	versionKind := isVersionKind(b.Kind)
	attrs := []facts.AttributeChange{}
	var verdicts []verdict
	for _, name := range attributeNames(a.Attrs, b.Attrs) {
		// The identity attributes are compared through the protected identities, and a version
		// record's version through its version class.
		if name == "contentIdentity" || name == "contentIdentityReason" || (versionKind && name == "version") {
			continue
		}
		// A version record gains or loses its ecosystem with its version, which the class says.
		if versionKind && name == "ecosystem" && (a.Attrs[name] == nil || b.Attrs[name] == nil) {
			continue
		}
		x, y := normalise(a.Attrs[name]), normalise(b.Attrs[name])
		before, after := text(x), text(y)
		if before == after {
			continue
		}
		if (name == "command" || name == "extension") && (shown(before) != before || shown(after) != after) {
			// Whether a withheld command changed cannot be told, unless both end in one name. A
			// withheld label only repeats the command.
			if name == "command" && !sameProgram(before, after) {
				attrs = append(attrs, facts.AttributeChange{Name: name, Before: shown(before), After: shown(after)})
				verdicts = append(verdicts, verdict{facts.DirectionUnknown, facts.ExplainNotClassified})
			}
			continue
		}
		attrs = append(attrs, facts.AttributeChange{Name: name, Before: before, After: after})
		rule, listed := rules[name]
		verdicts = append(verdicts, attributeVerdict(attribute{name, before, after, sameElements(x, y)}, rule, listed))
	}
	if a.Evidence.State != b.Evidence.State {
		attrs = append(attrs, facts.AttributeChange{Name: "evidence", Before: string(a.Evidence.State), After: string(b.Evidence.State)})
		verdicts = append(verdicts, verdict{facts.DirectionUnknown, facts.ExplainEvidence})
	}

	var vc *facts.VersionChange
	if versionKind {
		vc = classify(a, b)
	}
	id := compareIdentity(b.ID, c.from.Side, c.to.Side, a, b)
	if id.changed {
		verdicts = append(verdicts, verdict{facts.DirectionUnknown, facts.ExplainContent})
		if v, ok := known(b); ok && versionKind && vc == nil {
			vc = &facts.VersionChange{Class: facts.VersionClassSameVersionNew, From: v, To: v}
		}
	}
	if vc != nil {
		verdicts = append(verdicts, verdict{facts.DirectionUnknown, facts.ExplainVersion})
	}

	var notCompared []facts.NotCompared
	for _, reason := range id.notCompared {
		notCompared = append(notCompared, facts.NotCompared{FactID: b.ID, Kind: b.Kind, Subject: b.Subject, Reason: reason})
	}
	if len(verdicts) == 0 {
		return facts.Change{}, false, notCompared
	}
	d := aggregate(verdicts)
	return facts.Change{
		FactID: b.ID, Kind: b.Kind, Context: b.Context, ContextLabel: c.to.label(b.Context), Subject: b.Subject,
		Name: nameOf(b), Sources: c.to.sourcesOf(b), Change: facts.ChangeKindChanged, Direction: d.direction, DirectionReason: d.reason,
		Attributes: attrs, ContentChanged: id.changed, Version: vc,
	}, true, notCompared
}

// attributeNames lists the attribute names of two facts once each, in name order.
func attributeNames(a, b map[string]any) []string {
	seen := make(map[string]struct{}, len(a)+len(b))
	var names []string
	for _, m := range []map[string]any{a, b} {
		for name := range m {
			if _, ok := seen[name]; !ok {
				seen[name] = struct{}{}
				names = append(names, name)
			}
		}
	}
	slices.Sort(names)
	return names
}

// compareFindings lists the items that are new, resolved or changed in outcome or severity. A
// grouped finding is compared by its items, so one hook added to a group is one new item and the
// finding as a whole is neither new nor resolved; a finding of a rule that does not report per fact
// is its own single item, by the finding's id (spec FR-619). Unchanged counts items.
func compareFindings(from, to []facts.Finding) facts.FindingChanges {
	out := facts.FindingChanges{New: []facts.FindingRef{}, Resolved: []facts.FindingRef{}, Changed: []facts.FindingChange{}}
	before := make(map[string]facts.FindingRef)
	fromItems := findingItems(from)
	for _, ref := range fromItems {
		before[ref.ID] = ref
	}
	now := make(map[string]struct{})
	for _, ref := range findingItems(to) {
		now[ref.ID] = struct{}{}
		old, ok := before[ref.ID]
		switch {
		case !ok:
			out.New = append(out.New, ref)
		case old.Outcome != ref.Outcome || old.Severity != ref.Severity:
			out.Changed = append(out.Changed, facts.FindingChange{FindingRef: ref, WasOutcome: old.Outcome, WasSeverity: old.Severity})
		default:
			out.Unchanged++
		}
	}
	for _, ref := range fromItems {
		if _, ok := now[ref.ID]; !ok {
			out.Resolved = append(out.Resolved, ref)
		}
	}
	return out
}

// findingItems expands findings into what the change report compares, in order.
func findingItems(fs []facts.Finding) []facts.FindingRef {
	var out []facts.FindingRef
	for _, f := range fs {
		ref := facts.FindingRef{Rule: f.Rule, Title: f.Title, Outcome: f.Outcome, Severity: f.Severity}
		if len(f.Items) == 0 {
			ref.ID, ref.Subjects = f.ID, append([]string{}, f.Subjects...)
			out = append(out, ref)
			continue
		}
		for _, it := range f.Items {
			ref.ID, ref.Subjects = it.ID, []string{it.Label}
			out = append(out, ref)
		}
	}
	return out
}

// versionNote names the Abri and rule pack versions that differ between the two scans.
func versionNote(from, to facts.Scan) *facts.VersionNote {
	var n facts.VersionNote
	if from.Tool.Version != to.Tool.Version {
		n.Tool = &facts.VersionPair{From: from.Tool.Version, To: to.Tool.Version}
	}
	if from.RulePack.Version != to.RulePack.Version {
		n.RulePack = &facts.VersionPair{From: from.RulePack.Version, To: to.RulePack.Version}
	}
	if n.Tool == nil && n.RulePack == nil {
		return nil
	}
	return &n
}

// directionRank orders directions in the report: widened first, then unknown, narrowed, neutral.
func directionRank(d facts.Direction) int {
	switch d {
	case facts.DirectionWidened:
		return 0
	case facts.DirectionUnknown:
		return 1
	case facts.DirectionNarrowed:
		return 2
	case facts.DirectionNeutral:
		return 3
	}
	return 1
}

func sortChanges(cs []facts.Change) {
	slices.SortStableFunc(cs, func(a, b facts.Change) int {
		return cmp.Or(
			cmp.Compare(directionRank(a.Direction), directionRank(b.Direction)),
			cmp.Compare(a.Kind, b.Kind),
			cmp.Compare(a.Context, b.Context),
			strings.Compare(a.Subject, b.Subject),
			cmp.Compare(a.FactID, b.FactID),
			cmp.Compare(a.Change, b.Change),
		)
	})
}

func sortNotCompared(ns []facts.NotCompared) {
	slices.SortStableFunc(ns, func(a, b facts.NotCompared) int {
		return cmp.Or(
			cmp.Compare(a.Kind, b.Kind),
			strings.Compare(a.Subject, b.Subject),
			cmp.Compare(a.FactID, b.FactID),
			cmp.Compare(a.Reason, b.Reason),
		)
	})
}

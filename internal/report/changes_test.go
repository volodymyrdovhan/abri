package report

import (
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/volodymyrdovhan/abri/internal/facts"
)

var (
	changeFrom = time.Date(2026, 11, 1, 9, 0, 0, 0, time.UTC)
	changeTo   = time.Date(2026, 11, 2, 12, 0, 0, 0, time.UTC)
)

func comparedChanges() facts.ChangeReport {
	r := facts.NewChangeReport(facts.ComparableYes, "", "")
	r.From, r.To = changeFrom, changeTo
	src := []facts.FindingSource{{Path: "~/.claude.json", Key: "mcpServers.github", Scope: "user", Decides: true}}
	r.Changes = []facts.Change{
		{
			FactID: "f1", Kind: facts.KindMCPServer, Context: "c1", ContextLabel: "your account, interactive sessions", Subject: "github",
			Name: "github", Sources: src, Change: facts.ChangeKindAdded, Direction: facts.DirectionWidened,
			DirectionReason: "the rule pack reads adding this kind of item as widened", Attributes: []facts.AttributeChange{},
		},
		{
			FactID: "f2", Kind: facts.KindPermissionMode, Context: "c1", ContextLabel: "your account, interactive sessions", Subject: "defaultMode",
			Sources: []facts.FindingSource{}, Change: facts.ChangeKindChanged, Direction: facts.DirectionUnknown,
			DirectionReason: facts.ExplainMixed,
			Attributes: []facts.AttributeChange{
				{Name: "mode", Before: "default", After: "acceptEdits"},
				{Name: "bypass", Before: "available", After: "disabled"},
			},
		},
		{
			FactID: "f3", Kind: facts.KindComponentVersion, Context: "c1", ContextLabel: "your account, interactive sessions", Subject: "tool",
			Name: "claude-code", Sources: []facts.FindingSource{}, Change: facts.ChangeKindChanged, Direction: facts.DirectionUnknown,
			DirectionReason: facts.ExplainVersion, Attributes: []facts.AttributeChange{}, ContentChanged: true,
			Version: &facts.VersionChange{Class: facts.VersionClassUpgraded, From: "1.0.0", To: "1.1.0"},
		},
		{
			FactID: "f4", Kind: facts.KindSandbox, Context: "c1", ContextLabel: "your account, interactive sessions", Subject: "sandbox",
			Sources: []facts.FindingSource{}, Change: facts.ChangeKindChanged, Direction: facts.DirectionNarrowed,
			DirectionReason: "enabled went from false to true, which is narrower",
			Attributes:      []facts.AttributeChange{{Name: "enabled", Before: "false", After: "true"}},
		},
		{
			FactID: "f5", Kind: facts.KindHook, Context: "c1", ContextLabel: "your account, interactive sessions", Subject: "PreToolUse",
			Name: "PreToolUse", Sources: []facts.FindingSource{}, Change: facts.ChangeKindChanged, Direction: facts.DirectionNeutral,
			DirectionReason: facts.ExplainOrderOnly, Attributes: []facts.AttributeChange{{Name: "events", Before: "a, b", After: "b, a"}},
		},
	}
	r.NotCompared = []facts.NotCompared{
		{FactID: "f6", Kind: facts.KindInstruction, Subject: "CLAUDE.md", Reason: facts.NotComparedIdentityUnavailable},
		{FactID: "f7", Kind: facts.KindInstruction, Subject: "AGENTS.md", Reason: facts.NotComparedSchemeChanged},
		{FactID: "f8", Kind: facts.KindInstruction, Subject: "rules/a.md", Reason: facts.NotComparedNamesChanged},
	}
	ref := func(id, title string, o facts.Outcome, s facts.Severity) facts.FindingRef {
		return facts.FindingRef{ID: id, Rule: facts.RuleRef{ID: "CC-EXEC-001", Version: 3}, Title: title, Outcome: o, Severity: s, Subjects: []string{"Bash"}}
	}
	r.Findings = facts.FindingChanges{
		New:      []facts.FindingRef{ref("n1", "Claude Code may run commands without asking", facts.OutcomeFinding, facts.SeverityHigh)},
		Resolved: []facts.FindingRef{ref("r1", "Some places were not read", facts.OutcomeFinding, facts.SeverityInfo)},
		Changed: []facts.FindingChange{{
			FindingRef: ref("c1", "Permission mode could not be decided", facts.OutcomeFinding, facts.SeverityMedium),
			WasOutcome: facts.OutcomeUnknown, WasSeverity: facts.SeverityHigh,
		}},
		Unchanged: 4,
	}
	r.VersionNote = &facts.VersionNote{
		Tool:     &facts.VersionPair{From: "0.1.0", To: "0.2.0"},
		RulePack: &facts.VersionPair{From: "0.7.0", To: "0.8.0"},
	}
	r.Limitations = []string{facts.LimitationNoContentIdentity, facts.LimitationReducedValues}
	r.Integrity = facts.ChangeIntegrityNote
	NameChanges(&r)
	return r
}

func unchangedChanges() facts.ChangeReport {
	r := facts.NewChangeReport(facts.ComparableYes, "", "")
	r.From, r.To = changeFrom, changeTo
	r.Findings.Unchanged = 1
	r.Limitations = []string{facts.LimitationNoContentIdentity, facts.LimitationReducedValues}
	r.Integrity = facts.ChangeIntegrityNote
	return r
}

// changeStates is every comparable state and reason a report can show (spec FR-512).
func changeStates() map[string]facts.ChangeReport {
	return map[string]facts.ChangeReport{
		"yes-changes":                comparedChanges(),
		"yes-nothing-changed":        unchangedChanges(),
		"first-scan":                 facts.NewChangeReport(facts.ComparableFirstScan, "", ""),
		"no-snapshots":               facts.NewChangeReport(facts.ComparableNoSnapshots, "", ""),
		"no-corrupt":                 facts.NewChangeReport(facts.ComparableNo, facts.ComparisonCorrupt, facts.SideFrom),
		"no-incompatible-to":         facts.NewChangeReport(facts.ComparableNo, facts.ComparisonIncompatibleSchema, facts.SideTo),
		"not-compared-off":           facts.NewChangeReport(facts.ComparableNotCompared, facts.ComparisonNoSnapshot, ""),
		"not-compared-incomplete":    facts.NewChangeReport(facts.ComparableNotCompared, facts.ComparisonScanIncomplete, ""),
		"not-compared-state-refused": facts.NewChangeReport(facts.ComparableNotCompared, facts.ComparisonStateDirectoryRefused, ""),
	}
}

// TestChangeSectionGoldens renders each comparable state of the change report in the terminal and
// in HTML and compares it with its golden file, so every wording is reviewed (spec SC-407, FR-513).
func TestChangeSectionGoldens(t *testing.T) {
	for name, changes := range changeStates() {
		t.Run(name, func(t *testing.T) {
			s := stateScan(stateRows[8])
			s.Changes = changes
			var term strings.Builder
			if err := (Terminal{}).Render(&term, s); err != nil {
				t.Fatal(err)
			}
			goldenCheck(t, "changes-"+name+".txt", term.String())
			goldenCheck(t, "changes-"+name+".html", strings.Replace(render(t, s), stylesheet, "{stylesheet}", 1))
		})
	}
}

// TestEveryStateAndReasonHasWords fails, naming the value, when a change state, reason, direction,
// version class or kind has no plain-language text, so no report prints a raw identifier.
func TestEveryStateAndReasonHasWords(t *testing.T) {
	for _, reason := range facts.ComparisonReasons() {
		if comparisonText[facts.ComparisonReason(reason)] == "" {
			t.Errorf("comparison reason %q has no text", reason)
		}
	}
	for _, reason := range facts.NotComparedReasons() {
		if notComparedText[facts.NotComparedReason(reason)] == "" {
			t.Errorf("not-compared reason %q has no text", reason)
		}
	}
	for _, d := range facts.Directions() {
		if directionTitle[facts.Direction(d)] == "" || directionWord[facts.Direction(d)] == "" {
			t.Errorf("direction %q has no text", d)
		}
	}
	for _, class := range facts.VersionClasses() {
		if versionClassText[facts.VersionClass(class)] == "" {
			t.Errorf("version class %q has no text", class)
		}
	}
	for _, kind := range facts.Kinds() {
		if kindLabel[kind] == "" {
			t.Errorf("fact kind %q has no label", kind)
		}
	}
}

// TestChangeSectionEscapesInspectedValues puts hostile text in every inspected field of a change
// report and checks that neither format carries a raw control or direction character (ADR 0016).
func TestChangeSectionEscapesInspectedValues(t *testing.T) {
	hostile := "evil\x1b[31m" + string(rune(0x202e)) + "\\x41"
	r := comparedChanges()
	r.Changes[0].Subject, r.Changes[0].Name, r.Changes[0].ContextLabel = hostile, hostile, hostile
	r.Changes[0].Sources = []facts.FindingSource{{Path: hostile, Key: hostile, Scope: "user"}}
	r.Changes[1].Attributes = []facts.AttributeChange{{Name: hostile, Before: hostile, After: hostile}}
	r.Changes[2].Version = &facts.VersionChange{Class: facts.VersionClassUpgraded, From: hostile, To: hostile}
	r.NotCompared[0].Subject = hostile
	r.Findings.New[0].Title, r.Findings.New[0].Subjects = hostile, []string{hostile}
	r.VersionNote.Tool = &facts.VersionPair{From: hostile, To: hostile}
	s := stateScan(stateRows[8])
	s.Changes = r

	var term strings.Builder
	if err := (Terminal{}).Render(&term, s); err != nil {
		t.Fatal(err)
	}
	doc := strings.Replace(render(t, s), stylesheet, "", 1)
	for format, out := range map[string]string{"terminal": term.String(), "html": doc} {
		for _, bad := range []string{"\x1b", string(rune(0x202e))} {
			if strings.Contains(out, bad) {
				t.Errorf("%s holds the raw character %U", format, []rune(bad)[0])
			}
		}
	}
	if !strings.Contains(term.String(), `evil\x1b[31m\u202e\\x41`) {
		t.Errorf("the terminal does not show the escaped value:\n%s", term.String())
	}
}

// TestChangeSectionStructure checks the HTML section: a heading that the contents list links to,
// one labelled focusable region and table per direction group, and no table when nothing changed.
func TestChangeSectionStructure(t *testing.T) {
	s := stateScan(stateRows[8])
	s.Changes = comparedChanges()
	doc := render(t, s)
	for _, want := range []string{
		`<li><a href="#changes">Changes since the last scan</a></li>`,
		`<h2 id="changes">Changes since the last scan</h2>`,
		`role="region" aria-label="Widened: the agent can do more" tabindex="0"`,
		`role="region" aria-label="Narrowed: the agent can do less" tabindex="0"`,
	} {
		if !strings.Contains(doc, want) {
			t.Errorf("the page lacks %s", want)
		}
	}
	if got := strings.Count(doc, `<caption>`); got < 4 {
		t.Errorf("a table per direction group is expected, found %d captions", got)
	}
	s.Changes = unchangedChanges()
	quiet := render(t, s)
	if !strings.Contains(quiet, "<p>Nothing changed since the scan of 2026-11-01 09:00:00 UTC.</p>") || strings.Contains(quiet, `aria-label="Widened`) {
		t.Error("nothing changed must be a stated result without tables")
	}
}

// TestNoChangeSectionWithoutAReport leaves the section out of a scan that never went through the
// scanner, whose change report is the zero value.
func TestNoChangeSectionWithoutAReport(t *testing.T) {
	s := stateScan(stateRows[8])
	var term strings.Builder
	if err := (Terminal{}).Render(&term, s); err != nil {
		t.Fatal(err)
	}
	if strings.Contains(term.String(), "Changes since") || strings.Contains(render(t, s), "Changes since") {
		t.Error("a scan without a change report must not show the section")
	}
}

// TestChangeNames: NameChanges fills only the entries without a name, with the kind label, and the
// change lists show the name, falling back to the kind label for a document written before names
// existed (spec FR-610).
func TestChangeNames(t *testing.T) {
	r := facts.NewChangeReport(facts.ComparableYes, "", "")
	r.From, r.To = changeFrom, changeTo
	r.Changes = []facts.Change{
		{FactID: "f1", Kind: facts.KindMCPServer, Subject: "s-1", Name: "beta", Change: facts.ChangeKindAdded, Direction: facts.DirectionWidened, Attributes: []facts.AttributeChange{}},
		{FactID: "f2", Kind: facts.KindSandbox, Subject: "sandbox", Change: facts.ChangeKindChanged, Direction: facts.DirectionNarrowed, Attributes: []facts.AttributeChange{}},
	}
	phase5 := r
	phase5.Changes = slices.Clone(r.Changes)
	phase5.Changes[0].Name = ""

	filled := r
	filled.Changes = slices.Clone(r.Changes)
	NameChanges(&filled)
	if filled.Changes[0].Name != "beta" || filled.Changes[1].Name != kindLabel[facts.KindSandbox] {
		t.Errorf("names = %q, %q; want %q and the kind label", filled.Changes[0].Name, filled.Changes[1].Name, "beta")
	}
	if r.Changes[1].Name != "" {
		t.Error("NameChanges changed the report it was not given")
	}

	for name, tt := range map[string]struct {
		report facts.ChangeReport
		want   []string
	}{
		"filled":           {filled, []string{"beta", kindLabel[facts.KindSandbox]}},
		"empty name":       {r, []string{"beta", kindLabel[facts.KindSandbox]}},
		"phase 5 document": {phase5, []string{kindLabel[facts.KindMCPServer], kindLabel[facts.KindSandbox]}},
	} {
		t.Run(name, func(t *testing.T) {
			s := stateScan(stateRows[8])
			s.Changes = tt.report
			var term strings.Builder
			if err := (Terminal{}).Render(&term, s); err != nil {
				t.Fatal(err)
			}
			doc := render(t, s)
			for _, want := range tt.want {
				if !strings.Contains(term.String(), ": "+want+" (") {
					t.Errorf("the terminal does not name %q:\n%s", want, term.String())
				}
				if !strings.Contains(doc, "<td>"+want+"</td>") {
					t.Errorf("the page has no Name cell %q", want)
				}
			}
			if strings.Contains(doc, "<td>s-1</td>") {
				t.Error("the page shows the subject in the Name column")
			}
		})
	}
}

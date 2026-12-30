package drift

import (
	"encoding/json"
	"fmt"
	"reflect"
	"testing"
	"time"

	"github.com/volodymyrdovhan/abri/internal/facts"
	"github.com/volodymyrdovhan/abri/internal/rulepack"
	rulefiles "github.com/volodymyrdovhan/abri/rules"
)

const testContext = "claude-code/home/user/interactive"

// testTable is a small direction table in the shape of the shipped one.
func testTable() facts.ChangeDirections {
	mode := []string{"dontAsk", "plan", "default", "acceptEdits", "auto", "bypassPermissions"}
	return facts.ChangeDirections{Kinds: map[string]facts.KindDirections{
		facts.KindMCPServer: {Added: facts.DirectionWidened, Removed: facts.DirectionNarrowed},
		facts.KindHook:      {Added: facts.DirectionWidened, Removed: facts.DirectionNarrowed},
		facts.KindProjectUnassessed: {
			Added: facts.DirectionNeutral, Removed: facts.DirectionNeutral,
		},
		facts.KindPermissionMode: {Attributes: map[string]facts.AttributeDirection{
			"mode":          {Order: mode},
			"couldBeBypass": {Order: []string{"false", "true"}},
			"modeSource":    {Neutral: true},
		}},
		facts.KindCapabilityShell: {Attributes: map[string]facts.AttributeDirection{
			"breadth": {Order: []string{"none", "limited", "broad", "any"}},
			"result":  {Order: []string{"denied", "asks", "reviewed", "allowed"}},
			"rules":   {Ordered: true},
		}},
	}}
}

func mkFact(kind, subject string, attrs map[string]any) facts.Fact {
	return facts.NewFact(kind, testContext, subject, attrs, facts.Evidence{State: facts.EvidenceConfigured})
}

func mkSide(fs ...facts.Fact) Side {
	return Side{
		Scan: facts.Scan{
			ScannedAt: time.Date(2026, 11, 4, 10, 0, 0, 0, time.UTC),
			Tool:      facts.Tool{Name: "abri", Version: "0.1.0"}, RulePack: facts.RulePack{Version: "0.8.0"},
			Contexts: []facts.Context{{ID: testContext, Agent: "claude-code", Session: facts.SessionInteractive}},
			Sources:  []facts.Source{{ID: "src1", Path: "~/.claude/settings.json", Scope: facts.ScopeUser}},
			Facts:    fs,
		},
		Identities: facts.Identities{}, Scheme: 1, NameList: "names-1",
	}
}

func only(t *testing.T, r facts.ChangeReport) facts.Change {
	t.Helper()
	if len(r.Changes) != 1 {
		t.Fatalf("changes = %+v, want exactly one", r.Changes)
	}
	return r.Changes[0]
}

func TestCompareAddedRemoved(t *testing.T) {
	server := mkFact(facts.KindMCPServer, "files", map[string]any{"name": "files"})
	server.Evidence.Sources = []facts.SourceRef{{Source: "src1", Key: "mcpServers.files", Decides: true}}
	other := mkFact(facts.KindInstruction, "CLAUDE.md", map[string]any{"kind": "memory"})

	tests := []struct {
		name     string
		from, to Side
		change   facts.ChangeKind
		want     facts.Direction
		reason   string
	}{
		{"server added", mkSide(), mkSide(server), facts.ChangeKindAdded, facts.DirectionWidened, "the rule pack reads adding this kind of item as widened"},
		{"server removed", mkSide(server), mkSide(), facts.ChangeKindRemoved, facts.DirectionNarrowed, "the rule pack reads removing this kind of item as narrowed"},
		{"unlisted kind added", mkSide(), mkSide(other), facts.ChangeKindAdded, facts.DirectionUnknown, facts.ExplainNotClassified},
		{"unlisted kind removed", mkSide(other), mkSide(), facts.ChangeKindRemoved, facts.DirectionUnknown, facts.ExplainNotClassified},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			c := only(t, Compare(tt.from, tt.to, testTable()))
			if c.Change != tt.change || c.Direction != tt.want || c.DirectionReason != tt.reason {
				t.Errorf("change = %s %s %q, want %s %s %q", c.Change, c.Direction, c.DirectionReason, tt.change, tt.want, tt.reason)
			}
		})
	}

	c := only(t, Compare(mkSide(), mkSide(server), testTable()))
	if len(c.Sources) != 1 || c.Sources[0].Path != "~/.claude/settings.json" || c.Sources[0].Key != "mcpServers.files" || !c.Sources[0].Decides {
		t.Errorf("sources = %+v", c.Sources)
	}
	if c.ContextLabel != "your account, interactive sessions" || c.Kind != facts.KindMCPServer || c.Subject != "files" {
		t.Errorf("label, kind or subject wrong: %+v", c)
	}
}

func TestChangeName(t *testing.T) {
	tests := []struct {
		name  string
		attrs map[string]any
		want  string
	}{
		{"name", map[string]any{"name": "beta", "path": "/p", "event": "Stop"}, "beta"},
		{"path", map[string]any{"path": "~/.claude/CLAUDE.md", "event": "Stop"}, "~/.claude/CLAUDE.md"},
		{"event", map[string]any{"event": "PreToolUse"}, "PreToolUse"},
		{"no attribute", map[string]any{"mode": "auto"}, ""},
		{"not a string", map[string]any{"name": 3, "path": "/p"}, "/p"},
		{"empty name", map[string]any{"name": "", "event": "Stop"}, "Stop"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			c := only(t, Compare(mkSide(), mkSide(mkFact(facts.KindMCPServer, "s", tt.attrs)), testTable()))
			if c.Name != tt.want {
				t.Errorf("name = %q, want %q", c.Name, tt.want)
			}
		})
	}

	t.Run("removed entry takes the earlier fact", func(t *testing.T) {
		gone := mkFact(facts.KindMCPServer, "files", map[string]any{"name": "files"})
		c := only(t, Compare(mkSide(gone), mkSide(), testTable()))
		if c.Change != facts.ChangeKindRemoved || c.Name != "files" {
			t.Errorf("change = %s %q, want removed %q", c.Change, c.Name, "files")
		}
	})

	t.Run("renamed server takes the later name", func(t *testing.T) {
		before := mkFact(facts.KindMCPServer, "s", map[string]any{"name": "alpha"})
		after := mkFact(facts.KindMCPServer, "s", map[string]any{"name": "beta"})
		c := only(t, Compare(mkSide(before), mkSide(after), testTable()))
		if c.Name != "beta" {
			t.Errorf("name = %q, want %q", c.Name, "beta")
		}
		want := []facts.AttributeChange{{Name: "name", Before: "alpha", After: "beta"}}
		if !reflect.DeepEqual(c.Attributes, want) {
			t.Errorf("attributes = %+v, want %+v", c.Attributes, want)
		}
	})
}

func TestCompareAttributes(t *testing.T) {
	mode := func(attrs map[string]any) facts.Fact { return mkFact(facts.KindPermissionMode, "mode", attrs) }
	tests := []struct {
		name     string
		from, to map[string]any
		want     facts.Direction
	}{
		{"mode widened", map[string]any{"mode": "default"}, map[string]any{"mode": "bypassPermissions"}, facts.DirectionWidened},
		{"mode narrowed", map[string]any{"mode": "auto"}, map[string]any{"mode": "plan"}, facts.DirectionNarrowed},
		{"bool widened", map[string]any{"couldBeBypass": false}, map[string]any{"couldBeBypass": true}, facts.DirectionWidened},
		{"neutral attribute", map[string]any{"modeSource": "user"}, map[string]any{"modeSource": "project"}, facts.DirectionNeutral},
		{"unlisted attribute", map[string]any{"effective": "yes"}, map[string]any{"effective": "unknown"}, facts.DirectionUnknown},
		{"value outside the ordering", map[string]any{"mode": "default"}, map[string]any{"mode": "madeUp"}, facts.DirectionUnknown},
		{"attribute added", map[string]any{}, map[string]any{"mode": "auto"}, facts.DirectionUnknown},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			c := only(t, Compare(mkSide(mode(tt.from)), mkSide(mode(tt.to)), testTable()))
			if c.Change != facts.ChangeKindChanged || c.Direction != tt.want {
				t.Errorf("change = %s %s (%s), want changed %s", c.Change, c.Direction, c.DirectionReason, tt.want)
			}
			if len(c.Attributes) != 1 {
				t.Errorf("attributes = %+v", c.Attributes)
			}
		})
	}
}

func TestCompareAttributeValuesAsShown(t *testing.T) {
	from := mkSide(mkFact(facts.KindPermissionMode, "mode", map[string]any{"mode": "default", "couldBeBypass": false, "count": 3, "dirs": []string{"a"}}))
	to := mkSide(mkFact(facts.KindPermissionMode, "mode", map[string]any{"mode": "auto", "couldBeBypass": true, "count": 4, "dirs": []string{"a", "<b>"}}))
	c := only(t, Compare(from, to, testTable()))
	got := map[string][2]string{}
	for _, a := range c.Attributes {
		got[a.Name] = [2]string{a.Before, a.After}
	}
	want := map[string][2]string{
		"mode": {"default", "auto"}, "couldBeBypass": {"false", "true"}, "count": {"3", "4"}, "dirs": {`["a"]`, `["a","<b>"]`},
	}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("attributes = %v, want %v", got, want)
	}
	for i := 1; i < len(c.Attributes); i++ {
		if c.Attributes[i-1].Name >= c.Attributes[i].Name {
			t.Errorf("attributes are not in name order: %+v", c.Attributes)
		}
	}
}

func TestCompareAggregation(t *testing.T) {
	w := verdict{facts.DirectionWidened, "w"}
	n := verdict{facts.DirectionNarrowed, "n"}
	u := verdict{facts.DirectionUnknown, "u"}
	z := verdict{facts.DirectionNeutral, "z"}
	tests := []struct {
		name string
		in   []verdict
		want verdict
	}{
		{"narrowed with unknown is unknown", []verdict{n, u}, u},
		{"widened with unknown is unknown", []verdict{w, u}, u},
		{"unknown first", []verdict{u, w}, u},
		{"widened with narrowed is mixed", []verdict{w, n}, verdict{facts.DirectionUnknown, facts.ExplainMixed}},
		{"widened with neutral is widened", []verdict{z, w}, w},
		{"narrowed with neutral is narrowed", []verdict{n, z}, n},
		{"all neutral", []verdict{z, z}, z},
		{"two widened keep the first reason", []verdict{w, {facts.DirectionWidened, "second"}}, w},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := aggregate(tt.in); got != tt.want {
				t.Errorf("aggregate = %+v, want %+v", got, tt.want)
			}
		})
	}
}

func TestCompareAggregationOnFacts(t *testing.T) {
	shell := func(attrs map[string]any) facts.Fact { return mkFact(facts.KindCapabilityShell, "shell", attrs) }
	// breadth widens while an unclassified attribute changes too: unknown must win.
	c := only(t, Compare(
		mkSide(shell(map[string]any{"breadth": "limited", "reason": "a"})),
		mkSide(shell(map[string]any{"breadth": "broad", "reason": "b"})), testTable()))
	if c.Direction != facts.DirectionUnknown {
		t.Errorf("widened with an unclassified change = %s, want unknown", c.Direction)
	}
	// breadth widens while result narrows: mixed.
	c = only(t, Compare(
		mkSide(shell(map[string]any{"breadth": "limited", "result": "allowed"})),
		mkSide(shell(map[string]any{"breadth": "broad", "result": "asks"})), testTable()))
	if c.Direction != facts.DirectionUnknown || c.DirectionReason != facts.ExplainMixed {
		t.Errorf("widened with narrowed = %s (%s), want unknown (mixed)", c.Direction, c.DirectionReason)
	}
}

func TestCompareOrderOnly(t *testing.T) {
	shell := func(rules, other []string) facts.Fact {
		return mkFact(facts.KindCapabilityShell, "shell", map[string]any{"rules": rules, "tools": other})
	}
	// "tools" is not listed: a reorder is neutral, a different element is not classified.
	c := only(t, Compare(mkSide(shell(nil, []string{"a", "b"})), mkSide(shell(nil, []string{"b", "a"})), testTable()))
	if c.Direction != facts.DirectionNeutral || c.DirectionReason != facts.ExplainOrderOnly {
		t.Errorf("reorder = %s (%s), want neutral (order only)", c.Direction, c.DirectionReason)
	}
	c = only(t, Compare(mkSide(shell(nil, []string{"a", "b"})), mkSide(shell(nil, []string{"a", "c"})), testTable()))
	if c.Direction != facts.DirectionUnknown || c.DirectionReason != facts.ExplainNotClassified {
		t.Errorf("different element = %s (%s), want unknown (not classified)", c.Direction, c.DirectionReason)
	}
	// "rules" is marked ordered: a reorder is not neutral.
	c = only(t, Compare(mkSide(shell([]string{"a", "b"}, nil)), mkSide(shell([]string{"b", "a"}, nil)), testTable()))
	if c.Direction != facts.DirectionUnknown || c.DirectionReason != facts.ExplainOrderChanged {
		t.Errorf("ordered reorder = %s (%s), want unknown (order changed)", c.Direction, c.DirectionReason)
	}
}

func TestCompareEvidenceChange(t *testing.T) {
	a := mkFact(facts.KindPermissionMode, "mode", map[string]any{"mode": "default"})
	b := a
	b.Evidence.State = facts.EvidenceInferred
	c := only(t, Compare(mkSide(a), mkSide(b), testTable()))
	if c.Direction != facts.DirectionUnknown || c.DirectionReason != facts.ExplainEvidence || len(c.Attributes) != 1 || c.Attributes[0].Name != "evidence" {
		t.Errorf("evidence change = %+v", c)
	}
}

func TestCompareUnchanged(t *testing.T) {
	f := mkFact(facts.KindPermissionMode, "mode", map[string]any{"mode": "default", "n": 1})
	r := Compare(mkSide(f), mkSide(f), testTable())
	if len(r.Changes) != 0 || len(r.NotCompared) != 0 || r.Comparable != facts.ComparableYes {
		t.Errorf("unchanged scans compared as %+v", r)
	}
	// Empty lists must encode as [] so the closed schema accepts them.
	b, err := json.Marshal(r)
	if err != nil {
		t.Fatal(err)
	}
	var decoded map[string]any
	if err := json.Unmarshal(b, &decoded); err != nil {
		t.Fatal(err)
	}
	for _, key := range []string{"changes", "notCompared", "limitations"} {
		if list, ok := decoded[key].([]any); !ok || (key != "limitations" && len(list) != 0) {
			t.Errorf("%s encodes as %v", key, decoded[key])
		}
	}
	findings, _ := decoded["findings"].(map[string]any)
	for _, key := range []string{"new", "resolved", "changed"} {
		if _, ok := findings[key].([]any); !ok {
			t.Errorf("findings.%s encodes as %v", key, findings[key])
		}
	}
	if r.Integrity != facts.ChangeIntegrityNote || len(r.Limitations) != 2 {
		t.Errorf("standing statements missing: %+v", r)
	}
}

// TestCompareAfterJSONRoundTrip compares an in-memory scan with the same scan read back from JSON,
// as happens when the baseline comes from a snapshot: integers and lists change type, nothing else.
func TestCompareAfterJSONRoundTrip(t *testing.T) {
	f := mkFact(facts.KindPermissionMode, "mode", map[string]any{
		"mode": "default", "n": 3, "ok": true, "dirs": []string{"a", "b"}, "nested": map[string]any{"x": []int{1, 2}},
	})
	live := mkSide(f)
	encoded, err := json.Marshal(live.Scan)
	if err != nil {
		t.Fatal(err)
	}
	var stored facts.Scan
	if err := json.Unmarshal(encoded, &stored); err != nil {
		t.Fatal(err)
	}
	restored := Side{Scan: stored, Identities: facts.Identities{}, Scheme: 1, NameList: "names-1"}
	if r := Compare(restored, live, testTable()); len(r.Changes) != 0 {
		t.Errorf("a scan compared with itself after a JSON round trip changed: %+v", r.Changes)
	}
}

func TestCompareFindings(t *testing.T) {
	finding := func(id string, outcome facts.Outcome, sev facts.Severity) facts.Finding {
		return facts.Finding{ID: id, Rule: facts.RuleRef{ID: "CC-X-001", Version: 1}, Title: id, Outcome: outcome, Severity: sev, Subjects: []string{id}}
	}
	from, to := mkSide(), mkSide()
	from.Scan.Findings = []facts.Finding{
		finding("same", facts.OutcomeFinding, facts.SeverityHigh),
		finding("gone", facts.OutcomeFinding, facts.SeverityLow),
		finding("worse", facts.OutcomeFinding, facts.SeverityLow),
		finding("unknown", facts.OutcomeUnknown, facts.SeverityMedium),
	}
	to.Scan.Findings = []facts.Finding{
		finding("same", facts.OutcomeFinding, facts.SeverityHigh),
		finding("fresh", facts.OutcomeFinding, facts.SeverityMedium),
		finding("worse", facts.OutcomeFinding, facts.SeverityHigh),
		finding("unknown", facts.OutcomeFinding, facts.SeverityMedium),
	}
	got := Compare(from, to, testTable()).Findings
	ids := func(refs []facts.FindingRef) []string {
		out := []string{}
		for _, r := range refs {
			out = append(out, r.ID)
		}
		return out
	}
	if !reflect.DeepEqual(ids(got.New), []string{"fresh"}) || !reflect.DeepEqual(ids(got.Resolved), []string{"gone"}) || got.Unchanged != 1 {
		t.Errorf("findings = new %v resolved %v unchanged %d", ids(got.New), ids(got.Resolved), got.Unchanged)
	}
	if len(got.Changed) != 2 || got.Changed[0].ID != "worse" || got.Changed[0].WasSeverity != facts.SeverityLow ||
		got.Changed[1].ID != "unknown" || got.Changed[1].WasOutcome != facts.OutcomeUnknown {
		t.Errorf("changed = %+v", got.Changed)
	}
}

func TestCompareOrderingAndDeterminism(t *testing.T) {
	server := func(name string) facts.Fact { return mkFact(facts.KindMCPServer, name, nil) }
	hook := func(name string) facts.Fact { return mkFact(facts.KindHook, name, nil) }
	neutral := mkFact(facts.KindProjectUnassessed, "p", nil)
	unlisted := mkFact(facts.KindInstruction, "CLAUDE.md", nil)
	from := mkSide(server("old"), neutral)
	to := mkSide(hook("b"), unlisted, server("z"), server("a"), hook("a"))

	r := Compare(from, to, testTable())
	var got []string
	for _, c := range r.Changes {
		got = append(got, string(c.Direction)+" "+c.Kind+" "+c.Subject)
	}
	want := []string{
		"widened extension.hook a", "widened extension.hook b", "widened extension.mcp-server a", "widened extension.mcp-server z",
		"unknown instruction.file CLAUDE.md",
		"narrowed extension.mcp-server old",
		"neutral project.unassessed p",
	}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("order = %v\nwant    %v", got, want)
	}
	again := Compare(from, to, testTable())
	if !reflect.DeepEqual(r, again) {
		t.Error("two comparisons of the same pair differ")
	}
}

func TestCompareVersionNote(t *testing.T) {
	from, to := mkSide(), mkSide()
	if Compare(from, to, testTable()).VersionNote != nil {
		t.Error("equal versions must give no note")
	}
	to.Scan.Tool.Version = "0.2.0"
	to.Scan.RulePack.Version = "0.9.0"
	note := Compare(from, to, testTable()).VersionNote
	if note == nil || note.Tool == nil || *note.Tool != (facts.VersionPair{From: "0.1.0", To: "0.2.0"}) ||
		note.RulePack == nil || *note.RulePack != (facts.VersionPair{From: "0.8.0", To: "0.9.0"}) {
		t.Errorf("note = %+v", note)
	}
}

// TestRepeatedIdentifiersAreMatchedInOrder: a scan read back from a file may repeat an identifier;
// the repeats are matched in the order they appear, so rescanning the same configuration reports
// nothing, and a repeat that disappears is a removal.
func TestRepeatedIdentifiersAreMatchedInOrder(t *testing.T) {
	a := mkFact(facts.KindMCPServer, "s", map[string]any{"scope": "user"})
	b := mkFact(facts.KindMCPServer, "s", map[string]any{"scope": "project-local"})
	if r := Compare(mkSide(a, b), mkSide(a, b), testTable()); len(r.Changes) != 0 {
		t.Errorf("an unchanged pair of repeats gave %+v", r.Changes)
	}
	r := Compare(mkSide(a, b), mkSide(a), testTable())
	if len(r.Changes) != 1 || r.Changes[0].Change != facts.ChangeKindRemoved {
		t.Errorf("a vanished repeat gave %+v", r.Changes)
	}
}

// groupFinding is a grouped finding whose items are named s1, s2 and so on; the group id is the same
// whatever the items, as a real group's is.
func groupFinding(n int, outcome facts.Outcome) facts.Finding {
	items := make([]facts.FindingItem, n)
	for i := range items {
		items[i] = facts.FindingItem{ID: fmt.Sprintf("item-s%d", i+1), Subject: fmt.Sprintf("s%d", i+1), Label: fmt.Sprintf("Hook %d", i+1), Sources: []facts.FindingSource{}}
	}
	return facts.Finding{
		ID: "group", Rule: facts.RuleRef{ID: "CC-REPO-001", Version: 5}, Title: "Repository code can run",
		Outcome: outcome, Severity: facts.SeverityHigh, Items: items, Subjects: []string{"s1"},
	}
}

// TestCompareFindingItems (spec FR-619): a grouped finding is compared by its items, so one hook
// added or removed is one new or resolved item, and Unchanged counts items.
func TestCompareFindingItems(t *testing.T) {
	with := func(fs ...facts.Finding) Side {
		s := mkSide()
		s.Scan.Findings = fs
		return s
	}
	t.Run("a six-item group that did not change is six unchanged items", func(t *testing.T) {
		r := Compare(with(groupFinding(6, facts.OutcomeFinding)), with(groupFinding(6, facts.OutcomeFinding)), testTable())
		if r.Findings.Unchanged != 6 || len(r.Findings.New) != 0 || len(r.Findings.Resolved) != 0 || len(r.Findings.Changed) != 0 {
			t.Errorf("findings = %+v", r.Findings)
		}
	})
	t.Run("one item added is one new item and the group is not new", func(t *testing.T) {
		r := Compare(with(groupFinding(2, facts.OutcomeFinding)), with(groupFinding(3, facts.OutcomeFinding)), testTable())
		if len(r.Findings.New) != 1 || r.Findings.New[0].ID != "item-s3" || r.Findings.Unchanged != 2 || len(r.Findings.Resolved) != 0 {
			t.Errorf("findings = %+v", r.Findings)
		}
		if got := r.Findings.New[0]; got.Subjects[0] != "Hook 3" || got.Title != "Repository code can run" || got.Rule.ID != "CC-REPO-001" {
			t.Errorf("the new item = %+v, want the label as its subject text", got)
		}
	})
	t.Run("one item removed is one resolved item", func(t *testing.T) {
		r := Compare(with(groupFinding(3, facts.OutcomeFinding)), with(groupFinding(2, facts.OutcomeFinding)), testTable())
		if len(r.Findings.Resolved) != 1 || r.Findings.Resolved[0].ID != "item-s3" || r.Findings.Unchanged != 2 {
			t.Errorf("findings = %+v", r.Findings)
		}
	})
	t.Run("a group whose outcome changed changes every item", func(t *testing.T) {
		r := Compare(with(groupFinding(2, facts.OutcomeFinding)), with(groupFinding(2, facts.OutcomeUnknown)), testTable())
		if len(r.Findings.Changed) != 2 || r.Findings.Changed[0].WasOutcome != facts.OutcomeFinding || r.Findings.Unchanged != 0 {
			t.Errorf("findings = %+v", r.Findings)
		}
	})
	t.Run("a finding without items is one item with the finding's id", func(t *testing.T) {
		plain := facts.Finding{ID: "plain", Rule: facts.RuleRef{ID: "CC-EXEC-001", Version: 4}, Title: "Commands", Outcome: facts.OutcomeFinding, Severity: facts.SeverityHigh, Subjects: []string{"shell"}, Items: []facts.FindingItem{}}
		r := Compare(with(), with(plain), testTable())
		if len(r.Findings.New) != 1 || r.Findings.New[0].ID != "plain" || r.Findings.New[0].Subjects[0] != "shell" {
			t.Errorf("findings = %+v", r.Findings)
		}
		r = Compare(with(plain), with(plain), testTable())
		if r.Findings.Unchanged != 1 {
			t.Errorf("findings = %+v", r.Findings)
		}
	})
}

// TestFR6B02FirstDiffAfterUpgrade compares a 0.9.0-shaped fact with the same fact carrying the
// attributes phase 6b adds, against the shipped direction table: the new attributes are neutral,
// so the first diff after an upgrade lists the changed facts but does not call any of them wider,
// narrower or unknown, and the new guardrail fact is neutral when added. A change in the deny count
// has no order and stays unknown.
func TestFR6B02FirstDiffAfterUpgrade(t *testing.T) {
	pack, err := rulepack.Loader{FS: rulefiles.Files}.Load()
	if err != nil {
		t.Fatal(err)
	}
	table := pack.Data.ChangeDirections
	old := mkFact(facts.KindPermissionMode, "mode", map[string]any{"mode": "default", "couldBeBypass": false})
	upgraded := mkFact(facts.KindPermissionMode, "mode", map[string]any{
		"mode": "default", "couldBeBypass": false, "promptsRefused": "no", "planReview": "yes", "agentPresent": true,
	})
	oldKey := mkFact(facts.KindResourceSensitive, "ssh", map[string]any{"reachable": "no"})
	newKey := mkFact(facts.KindResourceSensitive, "ssh", map[string]any{
		"reachable": "no", "routeTools": "asks", "routeReaders": "asks", "routeCommands": "asks",
		"standsInWay": "prompt", "blockedBy": []any{},
	})
	guard := mkFact(facts.KindGuardrails, "guardrails", map[string]any{
		"residual": "asks", "residualGuard": "prompt",
	})
	report := Compare(mkSide(old, oldKey), mkSide(upgraded, newKey, guard), table)
	if len(report.Changes) != 3 {
		t.Fatalf("changes = %+v, want the two changed facts and the added guardrail fact", report.Changes)
	}
	for _, c := range report.Changes {
		if c.Direction != facts.DirectionNeutral {
			t.Errorf("%s %s: direction %s (%s), want neutral", c.Kind, c.Change, c.Direction, c.DirectionReason)
		}
	}

	before := mkFact(facts.KindDenyRules, "deny-rules", map[string]any{"denyCount": 3, "denyKnown": true})
	after := mkFact(facts.KindDenyRules, "deny-rules", map[string]any{"denyCount": 0, "denyKnown": true})
	if c := only(t, Compare(mkSide(before), mkSide(after), table)); c.Direction != facts.DirectionUnknown {
		t.Errorf("a change in the deny count: direction %s, want unknown", c.Direction)
	}
}

// TestFR6C01ApprovalDirection compares a shell fact of Claude Code 2.1.323, where the sandbox
// approves its commands, with one of an unknown version, where the approval is undecided: the result
// moving to unknown makes the change undecided, while the approval attribute itself is neutral, and
// a 0.10.0-shaped shell fact without the attribute diffs as neutral against an unchanged one with it
// (phase 6c FR-6C01).
func TestFR6C01ApprovalDirection(t *testing.T) {
	pack, err := rulepack.Loader{FS: rulefiles.Files}.Load()
	if err != nil {
		t.Fatal(err)
	}
	table := pack.Data.ChangeDirections
	shell := func(attrs map[string]any) facts.Fact { return mkFact(facts.KindCapabilityShell, "shell", attrs) }
	approved := shell(map[string]any{"result": "allowed", "breadth": "any", "sandboxed": "yes", "approval": "yes"})
	undecided := shell(map[string]any{"result": "unknown", "breadth": "none", "sandboxed": "yes", "approval": "unknown"})
	if c := only(t, Compare(mkSide(approved), mkSide(undecided), table)); c.Direction != facts.DirectionUnknown {
		t.Errorf("2.1.323 to an unknown version: direction %s (%s), want unknown", c.Direction, c.DirectionReason)
	}
	old := shell(map[string]any{"result": "asks", "breadth": "none", "sandboxed": "yes"})
	upgraded := shell(map[string]any{"result": "asks", "breadth": "none", "sandboxed": "yes", "approval": "no"})
	if c := only(t, Compare(mkSide(old), mkSide(upgraded), table)); c.Direction != facts.DirectionNeutral {
		t.Errorf("first diff after the upgrade: direction %s (%s), want neutral", c.Direction, c.DirectionReason)
	}
}

// TestFR6B08FirstDiffAfterUpgrade adds the extension capability facts to a 0.9.0-shaped scan, against
// the shipped table: each is neutral when added or removed and when its words change, so the first
// diff after an upgrade lists them without calling anything wider or narrower. Together with
// TestFR6B02FirstDiffAfterUpgrade it gives the changelog note.
func TestFR6B08FirstDiffAfterUpgrade(t *testing.T) {
	pack, err := rulepack.Loader{FS: rulefiles.Files}.Load()
	if err != nil {
		t.Fatal(err)
	}
	table := pack.Data.ChangeDirections
	server := mkFact(facts.KindMCPServer, "files", map[string]any{"name": "files", "transport": "stdio"})
	capability := mkFact(facts.KindExtensionCapability, "mcp-server:files:starts-program", map[string]any{
		"extension": "MCP server files", "extensionKind": "MCP server", "capability": "starts-program",
		"capabilityText": "starts a program on this computer when it connects", "applies": "yes",
	})
	report := Compare(mkSide(server), mkSide(server, capability), table)
	if c := only(t, report); c.Direction != facts.DirectionNeutral || c.Change != facts.ChangeKindAdded {
		t.Errorf("adding the capability fact: %s %s (%s), want a neutral addition", c.Change, c.Direction, c.DirectionReason)
	}
	changed := mkFact(facts.KindExtensionCapability, "mcp-server:files:starts-program", map[string]any{
		"extension": "MCP server files", "extensionKind": "MCP server", "capability": "starts-program",
		"capabilityText": "starts a program", "applies": "unknown", "reason": "applicability-unknown",
	})
	if c := only(t, Compare(mkSide(capability), mkSide(changed), table)); c.Direction != facts.DirectionNeutral {
		t.Errorf("a change in the capability fact: direction %s (%s), want neutral", c.Direction, c.DirectionReason)
	}
}

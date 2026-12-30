package rules

import (
	"reflect"
	"slices"
	"strings"
	"testing"

	"github.com/volodymyrdovhan/abri/internal/facts"
)

func validRule() Definition {
	return Definition{
		ID: "CC-TEST-001", Version: 1, Title: "Test rule", Category: "execution",
		Consequence: "ai-permissions", Question: "Does it fire?",
		Applies:       Applies{Client: "claude-code", Versions: ">=2.1.257 <=2.1.296", Platforms: []string{"macos"}},
		Requires:      []string{"capability.shell"},
		Preconditions: []string{"facts.exists(f, f.kind == 'capability.shell')"},
		When:          "facts.exists(f, f.kind == 'capability.shell' && f.attrs.result == 'allowed')",
		UnknownWhen:   "facts.exists(f, f.kind == 'capability.shell' && f.attrs.result == 'unknown')",
		OnMissing:     "unknown", OnConflict: "report-all-sources",
		Severity: "high", SeverityRationale: "Because.", Impact: "Something could happen.",
		Explain:     Explain{Simple: "Simple in {context}.", Technical: "Rule {rule}.", Expert: "Missing {nothing}."},
		Limitations: []string{"A limitation."},
		Sources:     []Source{{URL: "https://code.claude.com/docs/en/permissions", Section: "Manage permissions", Reviewed: "2026-10-26"}},
		Fixtures:    Fixtures{Positive: []string{"p"}, Negative: []string{"n"}},
	}
}

// groupedRule is validRule for a rule that reports per fact: its group-level texts hold no per-fact
// placeholder and its item names each fact by its subject and rule attribute.
func groupedRule() Definition {
	d := validRule()
	d.SubjectKind = facts.KindCapabilityShell
	d.Explain = Explain{Simple: "{count} found in {context}.", Technical: "Technical, {count} in {context}.", Expert: "Expert."}
	d.Item = Item{Label: "{rule}", Detail: "result {result}"}
	return d
}

func shell(result string, ev facts.EvidenceState) facts.Fact {
	return facts.NewFact(facts.KindCapabilityShell, "ctx", "shell",
		map[string]any{"result": result, "rule": "Bash", "reason": "state-file-not-found"},
		facts.Evidence{State: ev, Sources: []facts.SourceRef{{Source: "s1", Key: "permissions.allow", Decides: true}}})
}

func input(version string, fs ...facts.Fact) Input {
	return Input{
		Context:  facts.Context{ID: "ctx", Agent: facts.AgentClaudeCode, Session: facts.SessionHeadless},
		Facts:    fs,
		Sources:  map[string]facts.Source{"s1": {ID: "s1", Path: "~/.claude/settings.json", Scope: "user"}},
		Platform: "macos",
		Version:  version,
	}
}

func TestInvalidRuleStopsStartup(t *testing.T) {
	tests := []struct {
		name   string
		change func(*Definition)
		want   string
	}{
		{"invalid CEL", func(d *Definition) { d.When = "facts.exists(f, " }, "when"},
		{"non-boolean condition", func(d *Definition) { d.When = "size(facts)" }, "boolean"},
		{"missing title", func(d *Definition) { d.Title = "" }, "title is missing"},
		{"plain http source", func(d *Definition) { d.Sources[0].URL = "http://code.claude.com/docs/en/permissions" }, "https"},
		{"undated source", func(d *Definition) { d.Sources[0].Reviewed = "" }, "reviewed"},
		{"no counterexample", func(d *Definition) { d.Fixtures.Negative = nil }, "counterexample"},
		{"bad severity", func(d *Definition) { d.Severity = "severe" }, "severity"},
		{"bad version range", func(d *Definition) { d.Applies.Versions = "2.1" }, "applies.versions"},
		{"invalid subject scope", func(d *Definition) { d.SubjectKind = "other.kind" }, "subject_kind"},
		{"missing impact", func(d *Definition) { d.Impact = "" }, "impact is missing"},
		{"item without a subject kind", func(d *Definition) { d.Item = Item{Label: "x", Detail: "y"} }, "item is only for"},
		{"grouped rule without an item label", func(d *Definition) { *d = groupedRule(); d.Item.Label = "" }, "item.label is missing"},
		{"grouped rule without an item detail", func(d *Definition) { *d = groupedRule(); d.Item.Detail = "" }, "item.detail is missing"},
		{"per-fact placeholder in a group-level text", func(d *Definition) { *d = groupedRule(); d.Explain.Simple = "Seen in {source}." }, "{source}"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			d := validRule()
			tt.change(&d)
			_, err := Compile(PackDefinition{Version: "0.1.0", Rules: []Definition{d}})
			if err == nil {
				t.Fatal("Compile accepted an invalid rule")
			}
			if !strings.Contains(err.Error(), "CC-TEST-001") || !strings.Contains(err.Error(), tt.want) {
				t.Fatalf("error %q must name the rule and mention %q", err, tt.want)
			}
		})
	}
	if _, err := Compile(PackDefinition{Version: "0.1.0", Rules: []Definition{validRule(), validRule()}}); err == nil {
		t.Fatal("Compile accepted a duplicate rule id")
	}
	if _, err := Compile(PackDefinition{Version: "0.1.0"}); err == nil {
		t.Fatal("Compile accepted an empty pack")
	}
}

func TestCatalogue(t *testing.T) {
	second := validRule()
	second.ID = "CC-TEST-000"
	second.Version = 3
	second.Title = "Second rule"
	second.Sources = []Source{
		{URL: "https://code.claude.com/docs/en/settings", Section: "Settings files", Reviewed: "2026-11-02"},
		{URL: "https://code.claude.com/docs/en/hooks", Section: "Hooks", Reviewed: "2026-11-01"},
	}
	e, err := Compile(PackDefinition{Version: "0.1.0", Rules: []Definition{validRule(), second}})
	if err != nil {
		t.Fatal(err)
	}
	got := e.Catalogue()
	want := []facts.RuleInfo{
		{ID: "CC-TEST-000", Version: 3, Title: "Second rule", Sources: []facts.RuleLink{
			{URL: "https://code.claude.com/docs/en/settings", Section: "Settings files", Reviewed: "2026-11-02"},
			{URL: "https://code.claude.com/docs/en/hooks", Section: "Hooks", Reviewed: "2026-11-01"},
		}},
		{ID: "CC-TEST-001", Version: 1, Title: "Test rule", Sources: []facts.RuleLink{
			{URL: "https://code.claude.com/docs/en/permissions", Section: "Manage permissions", Reviewed: "2026-10-26"},
		}},
	}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("Catalogue = %+v, want %+v", got, want)
	}
}

func TestSubjectEvidence(t *testing.T) {
	d := groupedRule()
	e := compileValid(t, d)
	a := shell("allowed", facts.EvidenceConfigured)
	a.Subject = "server-a"
	b := shell("unknown", facts.EvidenceUnknown)
	b.Subject = "server-b"
	b.Evidence.Sources = []facts.SourceRef{{Source: "s2", Key: "other", Decides: true}}
	other := shell("allowed", facts.EvidenceConfigured)
	other.Context = "another-context"
	in := input("2.1.292", a, b, other)
	in.Sources["s2"] = facts.Source{ID: "s2", Path: "second.json", Scope: "project"}
	got, errs := e.Evaluate(in)
	if len(errs) != 0 || len(got) != 2 {
		t.Fatalf("findings = %+v, errors = %v", got, errs)
	}
	if got[0].Outcome != facts.OutcomeFinding || got[1].Outcome != facts.OutcomeUnknown || got[1].Reason != facts.ReasonStateFileNotFound {
		t.Fatalf("outcomes = %+v", got)
	}
	if len(got[0].Sources) != 1 || got[0].Sources[0].Path != "~/.claude/settings.json" || len(got[1].Sources) != 1 || got[1].Sources[0].Path != "second.json" || got[0].ID == got[1].ID {
		t.Fatalf("subject evidence or IDs mixed: %+v", got)
	}
	reversed := in
	reversed.Facts = []facts.Fact{b, a, other}
	again, errs := e.Evaluate(reversed)
	if len(errs) != 0 || len(again) != 2 || got[0].ID != again[0].ID || got[1].ID != again[1].ID {
		t.Fatalf("findings or IDs changed with input order: %+v; errors %v", again, errs)
	}
}

func compileValid(t *testing.T, d Definition) *Engine {
	t.Helper()
	e, err := Compile(PackDefinition{Version: "0.1.0", Rules: []Definition{d}})
	if err != nil {
		t.Fatal(err)
	}
	return e
}

func TestEvaluateOutcomes(t *testing.T) {
	e := compileValid(t, validRule())
	tests := []struct {
		name    string
		in      Input
		outcome facts.Outcome
		count   int
		reason  facts.Reason
	}{
		{"fires", input("2.1.292", shell("allowed", facts.EvidenceConfigured)), facts.OutcomeFinding, 1, ""},
		{"unknown", input("2.1.292", shell("unknown", facts.EvidenceUnknown)), facts.OutcomeUnknown, 1, facts.ReasonStateFileNotFound},
		{"nothing", input("2.1.292", shell("denied", facts.EvidenceConfigured)), "", 0, ""},
		{"no required fact", input("2.1.292"), "", 0, ""},
		{"older version", input("2.1.100", shell("denied", facts.EvidenceConfigured)), "", 0, ""},
		{"older version firing", input("2.1.100", shell("allowed", facts.EvidenceConfigured)), facts.OutcomeUnknown, 1, facts.ReasonVersionOutsideRange},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, errs := e.Evaluate(tt.in)
			if len(errs) > 0 {
				t.Fatalf("errors: %v", errs)
			}
			if len(got) != tt.count {
				t.Fatalf("findings = %d, want %d", len(got), tt.count)
			}
			if tt.count == 1 && (got[0].Outcome != tt.outcome || got[0].Reason != tt.reason) {
				t.Fatalf("outcome %s (%s), want %s (%s)", got[0].Outcome, got[0].Reason, tt.outcome, tt.reason)
			}
		})
	}

	other := input("2.1.292", shell("allowed", facts.EvidenceConfigured))
	other.Platform = "linux"
	if got, _ := e.Evaluate(other); len(got) != 0 {
		t.Fatal("a rule must not run on a platform it does not list")
	}
}

func TestFindingAssembly(t *testing.T) {
	e := compileValid(t, validRule())
	got, _ := e.Evaluate(input("2.1.292", shell("allowed", facts.EvidenceConfigured)))
	f := got[0]
	if f.Evidence != facts.EvidenceConfigured {
		t.Errorf("evidence = %s, want configured", f.Evidence)
	}
	if f.Explain.Simple != "Simple in your account, claude -p runs." || f.Explain.Technical != "Rule Bash." || f.Explain.Expert != "Missing unknown." {
		t.Errorf("explanations = %+v", f.Explain)
	}
	if len(f.Sources) != 1 || f.Sources[0].Path != "~/.claude/settings.json" || !f.Sources[0].Decides {
		t.Errorf("sources = %+v", f.Sources)
	}
	if f.Rule != (facts.RuleRef{ID: "CC-TEST-001", Version: 1}) || f.Severity != facts.SeverityHigh {
		t.Errorf("rule or severity = %+v %s", f.Rule, f.Severity)
	}
}

func TestWeakestEvidence(t *testing.T) {
	e := compileValid(t, validRule())
	got, _ := e.Evaluate(input("2.1.292", shell("allowed", facts.EvidenceInferred)))
	if got[0].Evidence != facts.EvidenceInferred {
		t.Fatalf("evidence = %s, want inferred", got[0].Evidence)
	}
	got, _ = e.Evaluate(input("", shell("allowed", facts.EvidenceConfigured)))
	if got[0].Evidence != facts.EvidenceInferred {
		t.Fatalf("unknown version: evidence = %s, want inferred", got[0].Evidence)
	}
	found := false
	for _, l := range got[0].Limitations {
		found = found || l == LimitVersionUnknown
	}
	if !found {
		t.Fatal("unknown version must add its limitation")
	}
	got, _ = e.Evaluate(input("2.1.400", shell("allowed", facts.EvidenceConfigured)))
	if got[0].Evidence != facts.EvidenceInferred {
		t.Fatalf("newer version: evidence = %s, want inferred", got[0].Evidence)
	}
}

func TestEvaluationErrorIsUnknown(t *testing.T) {
	d := validRule()
	d.When = "facts.exists(f, f.kind == 'capability.shell' && f.attrs.missing == 'x')"
	e := compileValid(t, d)
	got, errs := e.Evaluate(input("2.1.292", shell("allowed", facts.EvidenceConfigured)))
	if len(errs) != 1 || errs[0].Rule != "CC-TEST-001" || errs[0].Context != "ctx" {
		t.Fatalf("errors = %v, want one naming the rule and context", errs)
	}
	if len(got) != 1 || got[0].Outcome != facts.OutcomeUnknown || got[0].Reason != facts.ReasonRuleEvaluation {
		t.Fatalf("findings = %+v, want one unknown, rule-evaluation-failed", got)
	}
}

func TestCostLimit(t *testing.T) {
	d := validRule()
	d.When = "facts.all(a, facts.all(b, facts.all(c, a.kind + b.kind + c.kind != '')))"
	e := compileValid(t, d)
	many := make([]facts.Fact, 0, 200)
	for range 200 {
		many = append(many, shell("allowed", facts.EvidenceConfigured))
	}
	got, errs := e.Evaluate(input("2.1.292", many...))
	if len(errs) != 1 || len(got) != 1 || got[0].Reason != facts.ReasonRuleEvaluation {
		t.Fatalf("a cost overrun must make the rule unknown; got %d findings, errors %v", len(got), errs)
	}
}

// coverageRule is a rule that declares no upper or lower bound, like CC-VER-001 and CC-SCOPE-001.
func coverageRule() Definition {
	d := validRule()
	d.ID = "CC-TEST-002"
	d.Applies.Versions = ">=0"
	return d
}

func TestCoverageRulesIgnoreVersion(t *testing.T) {
	e := compileValid(t, coverageRule())
	for _, version := range []string{"0.0.1", "1.0.0", "2.1.10", "2.1.292", "99.0.0", ""} {
		t.Run("version "+version, func(t *testing.T) {
			got, errs := e.Evaluate(input(version, shell("allowed", facts.EvidenceConfigured)))
			if len(errs) != 0 || len(got) != 1 {
				t.Fatalf("findings %d, errors %v", len(got), errs)
			}
			if got[0].Outcome != facts.OutcomeFinding || got[0].Reason != "" {
				t.Fatalf("outcome %s (%s); a rule bounded by >=0 is never made unknown by the version", got[0].Outcome, got[0].Reason)
			}
			for _, l := range got[0].Limitations {
				if l == LimitVersionNewer || l == LimitVersionOlder {
					t.Errorf("limitation %q: such a rule is never older or newer", l)
				}
			}
		})
	}
	if pos := locate(e, []int{0, 0, 1}); pos != InRange {
		t.Errorf("Locate = %d, want in range", pos)
	}
}

func TestMixedRanges(t *testing.T) {
	bounded, coverage := validRule(), coverageRule()
	bounded.Applies.Versions = ">=2.1.257 <=2.1.307"
	e, err := Compile(PackDefinition{Version: "0.2.0", Rules: []Definition{bounded, coverage}})
	if err != nil {
		t.Fatal(err)
	}
	byRule := func(version string) map[string]facts.Finding {
		got, errs := e.Evaluate(input(version, shell("allowed", facts.EvidenceConfigured)))
		if len(errs) != 0 {
			t.Fatal(errs)
		}
		out := map[string]facts.Finding{}
		for _, f := range got {
			out[f.Rule.ID] = f
		}
		return out
	}

	older := byRule("2.1.200")
	if b := older["CC-TEST-001"]; b.Outcome != facts.OutcomeUnknown || b.Reason != facts.ReasonVersionOutsideRange {
		t.Errorf("bounded rule on an older version: %s (%s), want unknown version-outside-range", b.Outcome, b.Reason)
	}
	if c := older["CC-TEST-002"]; c.Outcome != facts.OutcomeFinding {
		t.Errorf("coverage rule on an older version: %s, want a finding", c.Outcome)
	}
	if locate(e, []int{2, 1, 200}) != Older {
		t.Error("the pack's verified range is the bounded rules': 2.1.200 is older")
	}

	newer := byRule("2.1.400")
	if b := newer["CC-TEST-001"]; b.Outcome != facts.OutcomeFinding || b.Evidence != facts.EvidenceInferred {
		t.Errorf("bounded rule on a newer version: %s %s, want an inferred finding", b.Outcome, b.Evidence)
	}
	if c := newer["CC-TEST-002"]; c.Evidence != facts.EvidenceConfigured {
		t.Errorf("coverage rule on a newer version: evidence %s, want configured", c.Evidence)
	}
	if locate(e, []int{2, 1, 400}) != Newer {
		t.Error("2.1.400 is newer than the pack's range")
	}

	inRange := byRule("2.1.292")
	if inRange["CC-TEST-001"].Outcome != facts.OutcomeFinding || locate(e, []int{2, 1, 292}) != InRange {
		t.Error("an in-range version is in range for both rules")
	}
}

// TestGroupedFindings (spec FR-616): the findings of a rule that reports per fact become one finding
// for each context, outcome and reason, with an item per fact in subject order, the group text
// filled once with the final count, and the same result whatever the order of the facts.
func TestGroupedFindings(t *testing.T) {
	e := compileValid(t, groupedRule())
	fact := func(subject, result string, ev facts.EvidenceState, source string) facts.Fact {
		f := shell(result, ev)
		f.Subject = subject
		f.Evidence.Sources = []facts.SourceRef{{Source: source, Key: "hooks." + subject, Decides: true}}
		return f
	}
	in := input("2.1.292",
		fact("c", "allowed", facts.EvidenceConfigured, "s1"),
		fact("a", "allowed", facts.EvidenceInferred, "s1"),
		fact("b", "allowed", facts.EvidenceConfigured, "s2"),
		fact("u", "unknown", facts.EvidenceUnknown, "s1"),
	)
	in.Sources["s2"] = facts.Source{ID: "s2", Path: "second.json", Scope: "project"}

	got, errs := e.Evaluate(in)
	if len(errs) != 0 || len(got) != 2 {
		t.Fatalf("findings = %d, errors = %v; want one finding for the allowed facts and one for the unknown", len(got), errs)
	}
	group := got[0]
	if group.Outcome != facts.OutcomeFinding || len(group.Items) != 3 {
		t.Fatalf("group = %+v, want a finding with 3 items", group)
	}
	for i, subject := range []string{"a", "b", "c"} {
		item := group.Items[i]
		if item.Subject != subject || item.ID != facts.ShortID("CC-TEST-001", "ctx", subject) || item.Label != "Bash" || item.Detail != "result allowed" || len(item.Sources) != 1 {
			t.Errorf("item %d = %+v", i, item)
		}
	}
	if group.ID != facts.ShortID("CC-TEST-001", "ctx", "finding", "") || got[1].ID == group.ID {
		t.Errorf("group id %q does not name the rule, context, outcome and reason, or equals the unknown group's", group.ID)
	}
	if group.Explain.Simple != "3 found in headless sessions." && !strings.HasPrefix(group.Explain.Simple, "3 found in ") {
		t.Errorf("simple = %q, want the final count", group.Explain.Simple)
	}
	if group.Evidence != facts.EvidenceInferred || len(group.Sources) != 3 || !reflect.DeepEqual(group.Subjects, []string{"a", "b", "c"}) || group.Impact != "Something could happen." {
		t.Errorf("union or weakest evidence wrong: %+v", group)
	}
	if len(got[1].Items) != 1 || got[1].Items[0].Subject != "u" || !strings.HasPrefix(got[1].Explain.Simple, "1 found in ") {
		t.Errorf("unknown group = %+v, want a group of one", got[1])
	}

	reversed := in
	reversed.Facts = []facts.Fact{in.Facts[3], in.Facts[2], in.Facts[1], in.Facts[0]}
	again, _ := e.Evaluate(reversed)
	if len(again) != 2 || !reflect.DeepEqual(again[0].Items, group.Items) || again[0].ID != group.ID {
		t.Errorf("the order of the facts changed the group: %+v", again)
	}

	other := in
	other.Facts = append(slices.Clone(in.Facts), func() facts.Fact {
		f := fact("z", "allowed", facts.EvidenceConfigured, "s1")
		f.Context = "elsewhere"
		return f
	}())
	if again, _ := e.Evaluate(other); len(again) != 2 || len(again[0].Items) != 3 {
		t.Errorf("a fact of another context joined the group: %+v", again)
	}
}

// TestUngroupedFindingsKeepTheirShape: a rule without a subject kind has no items, an empty list and
// not null, and its explanation is filled from the cited facts as before.
func TestUngroupedFindingsKeepTheirShape(t *testing.T) {
	e := compileValid(t, validRule())
	got, errs := e.Evaluate(input("2.1.292", shell("allowed", facts.EvidenceConfigured)))
	if len(errs) != 0 || len(got) != 1 {
		t.Fatalf("findings = %+v, errors = %v", got, errs)
	}
	if got[0].Items == nil || len(got[0].Items) != 0 || got[0].Impact != "Something could happen." || got[0].Explain.Technical != "Rule Bash." {
		t.Errorf("finding = %+v", got[0])
	}
}

// TestFR6B02SourceAbsent checks that a source a fact cites for what the file lacks reaches the
// finding with its absence, and that a source with a key that is there carries none.
func TestFR6B02SourceAbsent(t *testing.T) {
	e := compileValid(t, validRule())
	f := shell("allowed", facts.EvidenceConfigured)
	f.Evidence.Sources = []facts.SourceRef{
		{Source: "s1", Key: "permissions.deny", Absent: facts.AbsentNotSet},
		{Source: "s1", Key: "permissions.allow"},
	}
	got, errs := e.Evaluate(input("2.1.292", f))
	if len(errs) > 0 || len(got) != 1 {
		t.Fatalf("findings = %d, errors = %v", len(got), errs)
	}
	if len(got[0].Sources) != 2 || got[0].Sources[0].Absent != facts.AbsentNotSet || got[0].Sources[1].Absent != "" {
		t.Fatalf("sources = %+v", got[0].Sources)
	}
}

// TestFR6B05EvidenceAtMost checks that a rule can cap its findings' evidence at inferred: a
// configured or observed fact gives an inferred finding, a weaker one stays, and an unknown
// outcome stays unknown.
func TestFR6B05EvidenceAtMost(t *testing.T) {
	d := validRule()
	d.EvidenceAtMost = "inferred"
	e := compileValid(t, d)
	for _, tt := range []struct {
		name string
		fact facts.Fact
		want facts.EvidenceState
	}{
		{"configured is capped", shell("allowed", facts.EvidenceConfigured), facts.EvidenceInferred},
		{"observed is capped", shell("allowed", facts.EvidenceObserved), facts.EvidenceInferred},
		{"inferred stays", shell("allowed", facts.EvidenceInferred), facts.EvidenceInferred},
		{"unknown stays unknown", shell("unknown", facts.EvidenceUnknown), facts.EvidenceUnknown},
	} {
		t.Run(tt.name, func(t *testing.T) {
			got, errs := e.Evaluate(input("2.1.292", tt.fact))
			if len(errs) != 0 || len(got) != 1 || got[0].Evidence != tt.want {
				t.Fatalf("findings = %+v, errors = %v; want evidence %s", got, errs, tt.want)
			}
		})
	}
	d.EvidenceAtMost = "configured"
	if _, err := Compile(PackDefinition{Version: "0.1.0", Rules: []Definition{d}}); err == nil || !strings.Contains(err.Error(), "evidence_at_most") {
		t.Fatalf("only inferred may cap evidence: %v", err)
	}
}

// TestFR6B03ContextKinds checks that a grouped rule can see and cite a context fact of another kind
// while its items stay one per subject fact, and that the setting is refused where it makes no sense.
func TestFR6B03ContextKinds(t *testing.T) {
	d := groupedRule()
	d.ContextKinds = []string{facts.KindPermissionMode}
	d.When = "facts.exists(f, f.kind == 'permission.mode' && f.attrs.agentPresent == true) && facts.exists(f, f.kind == 'capability.shell' && f.attrs.result == 'allowed')"
	e := compileValid(t, d)
	mode := func(present bool, ctx string) facts.Fact {
		f := facts.NewFact(facts.KindPermissionMode, ctx, "mode", map[string]any{"agentPresent": present},
			facts.Evidence{State: facts.EvidenceConfigured, Sources: []facts.SourceRef{{Source: "s1", Key: "permissions.defaultMode", Absent: facts.AbsentNotSet}}})
		return f
	}
	subject := func(name string) facts.Fact {
		f := shell("allowed", facts.EvidenceConfigured)
		f.Subject = name
		return f
	}
	got, errs := e.Evaluate(input("2.1.292", subject("a"), subject("b"), mode(true, "ctx")))
	if len(errs) != 0 || len(got) != 1 || len(got[0].Items) != 2 {
		t.Fatalf("findings = %+v, errors = %v; want one group of two items, none for the context fact", got, errs)
	}
	var cited bool
	for _, s := range got[0].Sources {
		cited = cited || (s.Key == "permissions.defaultMode" && s.Absent == facts.AbsentNotSet)
	}
	if !cited {
		t.Errorf("the context fact is not cited: %+v", got[0].Sources)
	}
	if got, _ := e.Evaluate(input("2.1.292", subject("a"), mode(false, "ctx"))); len(got) != 0 {
		t.Errorf("a condition on the context fact did not hold: %+v", got)
	}
	if got, _ := e.Evaluate(input("2.1.292", subject("a"), mode(true, "elsewhere"))); len(got) != 0 {
		t.Errorf("a context fact of another context must not be seen: %+v", got)
	}

	for _, tt := range []struct {
		name   string
		change func(*Definition)
		want   string
	}{
		{"without a subject kind", func(d *Definition) { *d = validRule(); d.ContextKinds = []string{"permission.mode"} }, "context_kinds is only for"},
		{"naming the subject kind", func(d *Definition) { d.ContextKinds = []string{d.SubjectKind} }, "other than the subject kind"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			bad := groupedRule()
			tt.change(&bad)
			if _, err := Compile(PackDefinition{Version: "0.1.0", Rules: []Definition{bad}}); err == nil || !strings.Contains(err.Error(), tt.want) {
				t.Fatalf("error = %v, want %q", err, tt.want)
			}
		})
	}
}

// locate places a Claude Code version, the only agent the test packs have rules for.
func locate(e *Engine, v []int) Position {
	pos, _ := e.Locate(facts.AgentClaudeCode, v)
	return pos
}

// A rule speaks about its own agent only, and a version is placed against that agent's rules
// (spec v0.1-8 FR-012).
func TestEvaluateKeepsAgentsApart(t *testing.T) {
	codex := validRule()
	codex.ID, codex.Applies.Client, codex.Applies.Versions = "CX-TEST-001", facts.AgentCodex, ">=9.0.0 <=9.1.0"
	e, err := Compile(PackDefinition{Version: "0.1.0", Rules: []Definition{validRule(), codex}})
	if err != nil {
		t.Fatal(err)
	}
	e2, err := Compile(PackDefinition{Version: "0.1.0", Rules: []Definition{validRule()}})
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := e2.Locate(facts.AgentCodex, []int{9, 0, 0}); ok {
		t.Error("a version was placed for an agent with no rules")
	}
	for agent, want := range map[string]Position{facts.AgentClaudeCode: Newer, facts.AgentCodex: InRange} {
		if pos, ok := e.Locate(agent, []int{9, 0, 0}); !ok || pos != want {
			t.Errorf("%s: Locate = %d, %v, want %d", agent, pos, ok, want)
		}
	}
	for _, agent := range []string{facts.AgentClaudeCode, facts.AgentCodex} {
		in := input("", shell("allowed", facts.EvidenceConfigured))
		in.Context.Agent = agent
		found, errs := e.Evaluate(in)
		if len(errs) != 0 {
			t.Fatal(errs)
		}
		for _, f := range found {
			if (f.Rule.ID == codex.ID) != (agent == facts.AgentCodex) {
				t.Errorf("%s context got %s", agent, f.Rule.ID)
			}
		}
		if len(found) == 0 {
			t.Errorf("%s: no finding", agent)
		}
	}
}

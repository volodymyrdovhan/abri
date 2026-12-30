package app_test

import (
	"fmt"
	"slices"
	"strings"
	"testing"

	"github.com/volodymyrdovhan/abri/internal/facts"
	"github.com/volodymyrdovhan/abri/internal/rulepack"
	"github.com/volodymyrdovhan/abri/internal/rules"
	rulefiles "github.com/volodymyrdovhan/abri/rules"
)

const tableContext = "ctx"

var shippedEngine = func() func(t *testing.T) *rules.Engine {
	var engine *rules.Engine
	return func(t *testing.T) *rules.Engine {
		t.Helper()
		if engine == nil {
			pack, err := rulepack.Loader{FS: rulefiles.Files}.Load()
			if err != nil {
				t.Fatal(err)
			}
			// Only the rules the tables are about: the synthetic facts hold the attributes of these.
			ids := []string{"CC-FILE-001", "CC-EXEC-001", "CC-EXEC-002", "CC-MODE-002", "CC-GUARD-001", "CC-GUARD-002", "CC-GUARD-003"}
			pack.Rules = slices.DeleteFunc(pack.Rules, func(d rules.Definition) bool { return !slices.Contains(ids, d.ID) })
			if engine, err = rules.Compile(pack); err != nil {
				t.Fatal(err)
			}
		}
		return engine
	}
}()

type attrs = map[string]any

func fact(kind, subject string, a attrs) facts.Fact {
	return facts.NewFact(kind, tableContext, subject, a, facts.Evidence{
		State:   facts.EvidenceConfigured,
		Sources: []facts.SourceRef{{Source: "s1", Key: "permissions.defaultMode"}},
	})
}

// guardOutcomes evaluates the shipped rules over synthetic facts of one context and returns each
// rule's outcome: "finding", "unknown" or "" for nothing.
func guardOutcomes(t *testing.T, fs ...facts.Fact) map[string]string {
	t.Helper()
	in := rules.Input{
		Context:  facts.Context{ID: tableContext, Agent: "claude-code", Session: facts.SessionInteractive},
		Facts:    fs,
		Sources:  map[string]facts.Source{"s1": {ID: "s1", Path: "~/.claude/settings.json", Scope: "user"}},
		Platform: "macos", Version: "2.1.292",
	}
	found, errs := shippedEngine(t).Evaluate(in)
	if len(errs) > 0 {
		t.Fatalf("rule errors: %v", errs)
	}
	out := map[string]string{}
	for _, f := range found {
		out[f.Rule.ID] = string(f.Outcome)
	}
	return out
}

func modeFact(present bool, a attrs) facts.Fact {
	base := attrs{"agentPresent": present, "mode": "default", "source": "configured", "effective": "yes", "couldBeAuto": false}
	for k, v := range a {
		base[k] = v
	}
	return fact(facts.KindPermissionMode, "mode", base)
}

// TestFR6B03Table proves every row of the FR-6B03 outcome table: which of CC-FILE-001 and
// CC-GUARD-001 reports a credential, and that no category is reported by both.
func TestFR6B03Table(t *testing.T) {
	cred := func(a attrs) facts.Fact {
		base := attrs{
			"category": "ssh", "label": "SSH private keys", "exists": "yes", "userReadable": "yes", "reachable": "no",
			"standsInWay": "prompt", "standsText": "only your answer to a prompt stands in the way", "routesText": "the file tools need your answer to a prompt",
			"categories": "SSH private keys", "sandbox": "the sandbox is off", "link": false,
		}
		for k, v := range a {
			base[k] = v
		}
		return fact(facts.KindResourceSensitive, "ssh", base)
	}
	rest := func(present bool) []facts.Fact {
		return []facts.Fact{
			modeFact(present, nil), fact(facts.KindGuardrails, "guardrails", attrs{"residual": "asks", "residualGuard": "prompt"}),
			fact(facts.KindCapabilityShell, "shell", attrs{"result": "asks", "breadth": "none", "couldBeAny": false, "sandboxed": "no"}),
			fact(facts.KindCapabilityFileRead, "file-read", attrs{}), fact(facts.KindSandbox, "sandbox", attrs{"state": "no"}),
		}
	}
	tests := []struct {
		name        string
		cred        attrs
		agent       bool
		file, guard string
	}{
		{"reachable yes", attrs{"reachable": "yes", "standsInWay": "open"}, true, "finding", ""},
		{"unknown that rests only on auto availability", attrs{"reachable": "unknown", "standsInWay": "maybe-open"}, true, "", "finding"},
		{"unknown for another cause", attrs{"reachable": "unknown", "standsInWay": "unknown"}, true, "unknown", ""},
		{"unknown beside a known prompt", attrs{"reachable": "unknown", "standsInWay": "prompt"}, true, "unknown", ""},
		{"no, a prompt stands in the way", attrs{}, true, "", "finding"},
		{"no, the reviewer stands in the way", attrs{"standsInWay": "reviewer"}, true, "", "finding"},
		{"no, a prompt or the reviewer", attrs{"standsInWay": "prompt-or-reviewer"}, true, "", "finding"},
		{"no, what stands in the way is undecided", attrs{"standsInWay": "unknown"}, true, "", "unknown"},
		{"no, every route is refused or blocked", attrs{"standsInWay": "none"}, true, "", ""},
		{"no, the category does not exist", attrs{"exists": "no", "standsInWay": "none"}, true, "", ""},
		{"no, the category cannot be read", attrs{"userReadable": "unknown"}, true, "", ""},
		{"no agent on this computer", attrs{}, false, "", ""},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := guardOutcomes(t, append(rest(tt.agent), cred(tt.cred))...)
			if got["CC-FILE-001"] != tt.file || got["CC-GUARD-001"] != tt.guard {
				t.Fatalf("CC-FILE-001 %q, CC-GUARD-001 %q; want %q, %q", got["CC-FILE-001"], got["CC-GUARD-001"], tt.file, tt.guard)
			}
		})
	}
}

// TestFR6B04Table proves every row of the FR-6B04 outcome table for CC-GUARD-002, with the
// outcome of the rule that owns the case where there is one.
func TestFR6B04Table(t *testing.T) {
	tests := []struct {
		name     string
		guard    string // residualGuard
		shell    attrs
		mode     attrs
		agent    bool
		want     string // CC-GUARD-002
		owner    string // the owning rule, "" for none
		ownerOut string
	}{
		{"no sandbox, a prompt", "prompt", attrs{"sandboxed": "no"}, nil, true, "finding", "", ""},
		{"no sandbox, prompt or reviewer", "prompt-or-reviewer", attrs{"sandboxed": "no"}, nil, true, "finding", "", ""},
		{"a narrow allow rule does not silence it", "prompt", attrs{"sandboxed": "no", "result": "allowed", "breadth": "limited"}, nil, true, "finding", "", ""},
		{"no sandbox, any command allowed", "open", attrs{"sandboxed": "no", "result": "allowed", "breadth": "any"}, nil, true, "", "CC-EXEC-001", "finding"},
		{"a configured auto mode", "prompt-or-reviewer", attrs{"sandboxed": "no"}, attrs{"mode": "auto", "source": "configured"}, true, "", "CC-MODE-002", "finding"},
		{"every command refused", "none", attrs{"sandboxed": "no", "result": "denied"}, nil, true, "", "", ""},
		{"sandbox yes", "prompt", attrs{"sandboxed": "yes"}, nil, true, "", "", ""},
		{"sandbox network-only", "prompt", attrs{"sandboxed": "network-only"}, nil, true, "", "", ""},
		{"sandbox yes, any command allowed", "open", attrs{"sandboxed": "yes", "result": "allowed", "breadth": "any"}, nil, true, "", "CC-EXEC-002", "finding"},
		{"sandbox partial, a prompt", "prompt", attrs{"sandboxed": "partial"}, nil, true, "finding", "", ""},
		{"sandbox unknown, a prompt", "prompt", attrs{"sandboxed": "unknown"}, nil, true, "unknown", "", ""},
		{"sandbox unknown, residual unknown", "unknown", attrs{"sandboxed": "unknown"}, nil, true, "unknown", "", ""},
		{"sandbox no, residual unknown", "unknown", attrs{"sandboxed": "no"}, nil, true, "unknown", "", ""},
		{"sandbox partial, residual unknown", "unknown", attrs{"sandboxed": "partial"}, nil, true, "unknown", "", ""},
		{"sandbox unknown, every command refused", "none", attrs{"sandboxed": "unknown"}, nil, true, "", "", ""},
		{"sandbox yes, residual unknown", "unknown", attrs{"sandboxed": "yes"}, nil, true, "", "", ""},
		{"CC-EXEC-001 unknown", "unknown", attrs{"sandboxed": "no", "result": "unknown", "couldBeAny": true}, nil, true, "", "CC-EXEC-001", "unknown"},
		{"CC-MODE-002 unknown", "prompt", attrs{"sandboxed": "no"}, attrs{"effective": "unknown", "couldBeAuto": true}, true, "", "CC-MODE-002", "unknown"},
		{"no agent on this computer", "prompt", attrs{"sandboxed": "no"}, nil, false, "", "", ""},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			shell := attrs{"result": "asks", "breadth": "none", "couldBeAny": false, "sandboxed": "no", "mode": "default", "modeSource": "x"}
			for k, v := range tt.shell {
				shell[k] = v
			}
			got := guardOutcomes(t,
				modeFact(tt.agent, tt.mode),
				fact(facts.KindCapabilityShell, "shell", shell),
				fact(facts.KindSandbox, "sandbox", attrs{"state": shell["sandboxed"], "sandbox": "the sandbox is off"}),
				fact(facts.KindGuardrails, "guardrails", attrs{
					"residual": "asks", "residualGuard": tt.guard,
					"approver": "your answer to a prompt", "grantedText": "No allow rule runs a command without asking.",
				}),
			)
			if got["CC-GUARD-002"] != tt.want {
				t.Fatalf("CC-GUARD-002 = %q, want %q", got["CC-GUARD-002"], tt.want)
			}
			if tt.owner != "" && got[tt.owner] != tt.ownerOut {
				t.Fatalf("%s = %q, want %q", tt.owner, got[tt.owner], tt.ownerOut)
			}
		})
	}
}

// TestFR6B12DenyTable proves CC-GUARD-003: it fires when every applying layer was assessed and
// none holds a deny rule, and is unknown when one could not be.
func TestFR6B12DenyTable(t *testing.T) {
	for _, tt := range []struct {
		name  string
		count int
		known bool
		agent bool
		want  string
	}{
		{"no deny rule", 0, true, true, "finding"},
		{"a deny rule", 2, true, true, ""},
		{"a deny list that could not be read", 0, false, true, "unknown"},
		{"a rule and an unreadable layer", 1, false, true, "unknown"},
		{"no agent on this computer", 0, true, false, ""},
	} {
		t.Run(tt.name, func(t *testing.T) {
			got := guardOutcomes(t, modeFact(tt.agent, nil),
				fact(facts.KindDenyRules, "deny-rules", attrs{"denyCount": tt.count, "denyKnown": tt.known}))
			if got["CC-GUARD-003"] != tt.want {
				t.Fatalf("CC-GUARD-003 = %q, want %q", got["CC-GUARD-003"], tt.want)
			}
		})
	}
}

// TestSC6B02NoDoubleReport runs every fixture and checks that no cause is reported twice: a
// credential category is not reported by CC-GUARD-001 and CC-FILE-001 together, and a context has
// no CC-GUARD-002 beside CC-EXEC-001, CC-EXEC-002 or CC-MODE-002 in the same context, in a finding
// or an unknown (spec SC-6B02).
func TestSC6B02NoDoubleReport(t *testing.T) {
	// The scans come from the cache the report tests share, so the set is not scanned again.
	for _, r := range renderedFixtures(t) {
		name, scan := r.name, r.scan
		t.Run(name, func(t *testing.T) {
			// The two rules may report in one context, but never the same credential category (spec
			// FR-6B03). CC-GUARD-001 names its categories as items; CC-FILE-001 reports the categories
			// its own conditions select: reachable, or unknown for a cause other than maybe-open.
			byContext := map[string][]string{}
			guarded := map[string]bool{}
			for _, f := range scan.Findings {
				byContext[f.Context] = append(byContext[f.Context], f.Rule.ID)
				if f.Rule.ID == "CC-GUARD-001" {
					for _, it := range f.Items {
						guarded[f.Context+" "+it.Subject] = true
					}
				}
			}
			for _, x := range scan.Facts {
				if x.Kind != "resource.sensitive" || !slices.Contains(byContext[x.Context], "CC-FILE-001") {
					continue
				}
				reach := x.Attrs["reachable"]
				if (reach == "yes" || reach == "unknown" && x.Attrs["standsInWay"] != "maybe-open") && guarded[x.Context+" "+x.Subject] {
					t.Errorf("%s: CC-GUARD-001 and CC-FILE-001 both report %s in %s", name, x.Subject, x.Context)
				}
			}
			for ctx, ids := range byContext {
				if slices.Contains(ids, "CC-GUARD-002") {
					for _, owner := range []string{"CC-EXEC-001", "CC-EXEC-002", "CC-MODE-002"} {
						if slices.Contains(ids, owner) {
							t.Errorf("%s: CC-GUARD-002 and %s both report in %s", name, owner, ctx)
						}
					}
				}
			}
		})
	}
}

// TestGuard002ExclusionsMatchOwners checks that the exclusions of CC-GUARD-002 are the owning
// rules' own conditions, composed as the engine applies them (a condition that holds unless the
// rule's own exclusion does), so a later edit of an owner cannot leave the copy behind.
func TestGuard002ExclusionsMatchOwners(t *testing.T) {
	pack, err := rulepack.Loader{FS: rulefiles.Files}.Load()
	if err != nil {
		t.Fatal(err)
	}
	byID := map[string]rules.Definition{}
	for _, d := range pack.Rules {
		byID[d.ID] = d
	}
	fold := func(s string) string { return strings.Join(strings.Fields(s), " ") }
	var want []string
	for _, id := range []string{"CC-EXEC-001", "CC-EXEC-002", "CC-MODE-002"} {
		owner, ok := byID[id]
		if !ok {
			t.Fatalf("%s is not in the pack", id)
		}
		for _, cond := range []string{owner.When, owner.UnknownWhen} {
			text := "(" + fold(cond) + ")"
			for _, ex := range owner.Exclusions {
				text += fmt.Sprintf(" && !(%s)", fold(ex))
			}
			want = append(want, text)
		}
	}
	var got []string
	for _, ex := range byID["CC-GUARD-002"].Exclusions {
		got = append(got, fold(ex))
	}
	if !slices.Equal(got, want) {
		t.Fatalf("exclusions of CC-GUARD-002 differ from the owners' conditions:\n got  %q\n want %q", got, want)
	}
}

// guardOutcome is the outcome of a rule in the contexts of one session of a scan: finding,
// unknown, or "" for none, and the finding itself.
func guardOutcome(scan facts.Scan, rule string, session facts.Session) (facts.Outcome, facts.Finding) {
	for _, f := range scan.Findings {
		if f.Rule.ID != rule {
			continue
		}
		for _, c := range scan.Contexts {
			if c.ID == f.Context && c.Session == session && c.Project == "" {
				return f.Outcome, f
			}
		}
	}
	return "", facts.Finding{}
}

// TestFR6B03Fixtures runs the guardrail fixtures through a whole scan and checks the outcome of
// each rule in the user's interactive and claude -p contexts, including the plain words of the item
// (spec FR-6B03 to FR-6B06, FR-6B12, SC-6B02, SC-6B03).
func TestFR6B03Fixtures(t *testing.T) {
	const (
		finding = facts.OutcomeFinding
		unknown = facts.OutcomeUnknown
	)
	tests := []struct {
		fixture string
		rule    string
		session facts.Session
		want    facts.Outcome
		detail  string // text the first item's detail holds, "" for none
	}{
		{"guard-ssh-default-mode", "CC-GUARD-001", facts.SessionInteractive, finding, "only your answer to a prompt stands in the way"},
		{"guard-ssh-default-mode", "CC-GUARD-001", facts.SessionHeadless, "", ""},
		{"guard-ssh-default-mode", "CC-FILE-001", facts.SessionInteractive, "", ""},
		{"guard-ssh-read-deny-only", "CC-GUARD-001", facts.SessionInteractive, finding, "the file tools are refused; file-reading commands are refused; other commands need your answer to a prompt"},
		{"guard-built-in-ssh", "CC-GUARD-001", facts.SessionInteractive, finding, "if auto mode is available to you, Claude Code can read it without asking; otherwise only your answer to a prompt stands in the way"},
		{"guard-built-in-ssh", "CC-GUARD-001", facts.SessionHeadless, "", ""},
		{"guard-built-in-ssh", "CC-FILE-001", facts.SessionInteractive, "", ""},
		{"guard-built-in-ssh", "CC-GUARD-002", facts.SessionInteractive, finding, ""},
		{"guard-built-in-ssh", "CC-GUARD-003", facts.SessionInteractive, finding, ""},
		{"guard-ssh-refusal-unreadable", "CC-GUARD-001", facts.SessionInteractive, unknown, ""},
		{"guard-ssh-refusal-true", "CC-GUARD-001", facts.SessionInteractive, "", ""},
		{"guard-ssh-guarded", "CC-GUARD-001", facts.SessionInteractive, "", ""},
		{"guard-ssh-guarded", "CC-GUARD-003", facts.SessionInteractive, "", ""},
		{"guard-ssh-absent", "CC-GUARD-001", facts.SessionInteractive, "", ""},
		{"guard-ssh-dontask", "CC-GUARD-001", facts.SessionInteractive, "", ""},
		{"guard-cmd-default-mode", "CC-GUARD-002", facts.SessionInteractive, finding, ""},
		{"guard-cmd-default-mode", "CC-GUARD-002", facts.SessionHeadless, "", ""},
		{"guard-cmd-narrow-allow", "CC-GUARD-002", facts.SessionInteractive, finding, ""},
		{"guard-cmd-dontask", "CC-GUARD-002", facts.SessionInteractive, "", ""},
		{"guard-cmd-mode-auto-configured", "CC-GUARD-002", facts.SessionInteractive, "", ""},
		{"guard-cmd-mode-auto-configured", "CC-MODE-002", facts.SessionInteractive, finding, ""},
		{"guard-cmd-sandbox-unknown", "CC-GUARD-002", facts.SessionInteractive, "", ""},
		{"guard-cmd-sandbox-unknown", "CC-EXEC-001", facts.SessionInteractive, unknown, ""},
		{"guard-no-deny-user", "CC-GUARD-003", facts.SessionInteractive, finding, ""},
		{"guard-no-deny-user", "CC-GUARD-003", facts.SessionHeadless, finding, ""},
		{"guard-no-deny-wrong-type", "CC-GUARD-003", facts.SessionInteractive, unknown, ""},
		{"reach-ssh-shell-any", "CC-FILE-001", facts.SessionInteractive, finding, ""},
		{"reach-ssh-shell-any", "CC-GUARD-001", facts.SessionInteractive, "", ""},
		{"empty-home-ssh", "CC-GUARD-001", facts.SessionInteractive, finding, "if auto mode is available to you"},
		{"empty-home-ssh", "CC-GUARD-002", facts.SessionInteractive, finding, ""},
		{"empty-home-ssh", "CC-GUARD-003", facts.SessionInteractive, finding, ""},
		{"empty-home-ssh", "CC-FILE-001", facts.SessionInteractive, "", ""},
		{"empty-home-absent", "CC-GUARD-001", facts.SessionInteractive, "", ""},
		{"empty-home-absent", "CC-GUARD-002", facts.SessionInteractive, "", ""},
		{"empty-home-absent", "CC-GUARD-003", facts.SessionInteractive, "", ""},
	}
	for _, tt := range tests {
		t.Run(tt.fixture+"/"+tt.rule+"/"+string(tt.session), func(t *testing.T) {
			t.Parallel()
			scan := runFixture(t, tt.fixture).scan
			got, f := guardOutcome(scan, tt.rule, tt.session)
			if got != tt.want {
				t.Fatalf("%s in %s: outcome %q, want %q", tt.rule, tt.session, got, tt.want)
			}
			if tt.want == finding && strings.HasPrefix(tt.rule, "CC-GUARD") && f.Evidence != facts.EvidenceInferred {
				t.Errorf("evidence = %s, want inferred", f.Evidence)
			}
			if tt.detail != "" && (len(f.Items) == 0 || !strings.Contains(f.Items[0].Detail, tt.detail)) {
				t.Errorf("item detail = %+v, want it to hold %q", f.Items, tt.detail)
			}
			if tt.want == unknown && f.Reason == "" {
				t.Errorf("an unknown outcome must give its reason")
			}
		})
	}
}

// TestFR6B06EmptyHomeSummary checks that an empty configuration home with Claude Code installed
// and a credential gets the findings line, not "No findings.".
func TestFR6B06EmptyHomeSummary(t *testing.T) {
	out := runFixture(t, "empty-home-ssh").output
	if strings.Contains(out, "No findings.") || strings.Contains(out, "No Claude Code configuration found.") {
		t.Fatalf("an empty home must not read as clean:\n%s", out)
	}
	if !strings.Contains(out, "CC-GUARD-001") {
		t.Fatalf("the credential finding is missing:\n%s", out)
	}
	if absent := runFixture(t, "empty-home-absent").output; strings.Contains(absent, "CC-GUARD") {
		t.Fatalf("without the agent there is nothing to guard:\n%s", absent)
	}
}

// TestFR6B05GuardEvidence checks, on whole scans, what FR-6B05 asks of every guardrail finding: the
// evidence is inferred, the limitation names the session modes and flags that are not visible, and
// the finding cites the sources whose absence decides it, each with how the key is missing: not set
// for a file without it, empty for an empty list, file not found for a missing file.
func TestFR6B05GuardEvidence(t *testing.T) {
	absent := func(f facts.Finding, key string) []facts.Absence {
		var out []facts.Absence
		for _, s := range f.Sources {
			if s.Key == key && s.Absent != "" {
				out = append(out, s.Absent)
			}
		}
		return out
	}
	for _, tt := range []struct {
		fixture, rule, key string
		want               facts.Absence
	}{
		{"empty-home-ssh", "CC-GUARD-003", "permissions.deny", facts.AbsentNotFound},
		{"empty-home-ssh", "CC-GUARD-002", "sandbox.enabled", facts.AbsentNotFound},
		{"guard-built-in-ssh", "CC-GUARD-003", "permissions.deny", facts.AbsentNotSet},
		{"guard-deny-empty-list", "CC-GUARD-003", "permissions.deny", facts.AbsentEmpty},
		{"guard-ssh-default-mode", "CC-GUARD-002", "sandbox.enabled", facts.AbsentNotSet},
	} {
		t.Run(tt.fixture+"/"+tt.rule, func(t *testing.T) {
			t.Parallel()
			scan := runFixture(t, tt.fixture).scan
			got, f := guardOutcome(scan, tt.rule, facts.SessionInteractive)
			if got != facts.OutcomeFinding {
				t.Fatalf("%s outcome %q, want a finding", tt.rule, got)
			}
			if f.Evidence != facts.EvidenceInferred {
				t.Errorf("evidence = %s, want inferred", f.Evidence)
			}
			if !slices.ContainsFunc(f.Limitations, func(l string) bool { return strings.Contains(l, "--dangerously-skip-permissions") }) {
				t.Errorf("limitations %v do not name the session modes and flags that are not visible", f.Limitations)
			}
			if !slices.Contains(absent(f, tt.key), tt.want) {
				t.Errorf("sources %+v hold no %s with %s", f.Sources, tt.key, tt.want)
			}
		})
	}
}

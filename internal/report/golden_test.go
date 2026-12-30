package report

import (
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/volodymyrdovhan/abri/internal/facts"
)

// stateRow is one row of the output specification's golden combinations (G1 to G10).
type stateRow struct {
	name                            string
	substantive, coverage, unknowns bool
	configured, agentFailed         bool
	summary                         string
}

var stateRows = []stateRow{
	{"G1", true, true, true, true, false, ""},
	{"G2", true, false, false, true, false, ""},
	{"G3", true, false, false, true, true, ""},
	{"G4", false, false, false, true, true, ""},
	{"G5", false, false, false, false, false, "No Claude Code configuration found."},
	{"G6", false, false, true, false, false, "No Claude Code configuration found."},
	{"G7", false, false, true, true, false, "No confirmed findings; some results could not be decided (below)."},
	{"G8", false, true, true, true, false, "No confirmed findings; some results could not be decided (below)."},
	{"G9", false, false, false, true, false, "No findings."},
	{"G10", false, true, false, true, false, "No findings."},
}

// stateScan builds the scan of one golden row: only the parts the row asks for.
func stateScan(r stateRow) facts.Scan {
	ctx := facts.Context{ID: "c1", Agent: "claude-code", ConfigHome: "~/.claude", Session: facts.SessionInteractive}
	s := facts.Scan{
		Schema:     facts.ScanSchema,
		Tool:       facts.Tool{Name: "abri", Version: "test"},
		RulePack:   facts.RulePack{Version: "0.7.0", RuleCount: 3},
		ScannedAt:  time.Date(2026, 11, 2, 12, 0, 0, 0, time.UTC),
		Platform:   facts.Platform{OS: "macos", Version: "26.0"},
		Agents:     []facts.Agent{{Name: "claude-code", Version: "2.1.300", Verified: "in-range", State: facts.StatePresent, ContentIdentity: facts.ContentIdentityNone}},
		Scope:      facts.Scope{ConfigHomes: []facts.Home{{Path: "~/.claude", Assessed: true}}, Projects: []string{}},
		Contexts:   []facts.Context{ctx},
		Configured: r.configured,
		Notices:    facts.Notices{Assessment: facts.NoticeAssessment, Sensitive: facts.NoticeSensitive},
		Rules: []facts.RuleInfo{
			{ID: "CC-EXEC-001", Version: 3, Title: "Commands run without asking", Sources: []facts.RuleLink{{URL: "https://code.claude.com/docs/en/permissions", Section: "Manage permissions", Reviewed: "2026-10-26"}}},
			{ID: "CC-MODE-001", Version: 2, Title: "Permission mode", Sources: []facts.RuleLink{{URL: "https://code.claude.com/docs/en/permission-modes", Section: "Permission modes", Reviewed: "2026-10-26"}}},
			{ID: "CC-SCOPE-001", Version: 1, Title: "What the scan did not cover", Sources: []facts.RuleLink{{URL: "https://code.claude.com/docs/en/settings", Section: "Settings files", Reviewed: "2026-10-26"}}},
		},
	}
	if r.agentFailed {
		s.Agents[0] = facts.Agent{Name: "claude-code", Version: "unknown", Verified: "unknown", State: facts.StateUnknown, Reason: facts.ReasonAgentFailed, ContentIdentity: facts.ContentIdentityNone}
		s.Partial = true
	}
	if r.substantive {
		s.Findings = append(s.Findings, facts.Finding{
			ID: "1111aaaa2222bbbb", Rule: facts.RuleRef{ID: "CC-EXEC-001", Version: 3}, Title: "Claude Code may run commands without asking",
			Category: "execution", Context: "c1", Outcome: facts.OutcomeFinding, Severity: facts.SeverityHigh, Evidence: facts.EvidenceConfigured,
			Consequence: "ai-permissions",
			Explain:     facts.Explain{Simple: "Claude Code can run commands on your computer without asking you first.", Technical: "permissions.allow contains Bash, so shell commands are pre-approved.", Expert: "The allow rule Bash matches every command in the interactive context."},
			Sources:     []facts.FindingSource{{Path: "~/.claude/settings.json", Key: "permissions.allow", Scope: "user", Decides: true}},
			Limitations: []string{"Abri reads files; it does not watch what Claude Code does."},
		})
	}
	if r.coverage {
		s.Findings = append(s.Findings, facts.Finding{
			ID: "3333cccc4444dddd", Rule: facts.RuleRef{ID: "CC-SCOPE-001", Version: 1}, Title: "Some places were not read",
			Category: coverageCategory, Context: "c1", Outcome: facts.OutcomeFinding, Severity: facts.SeverityInfo, Evidence: facts.EvidenceConfigured,
			Consequence: "extensions",
			Explain:     facts.Explain{Simple: "Abri did not look in every place Claude Code reads.", Technical: "Projects not named on the command line were not assessed.", Expert: "Only the named projects and homes were read."},
			Sources:     []facts.FindingSource{{Path: "~/.claude.json", Key: "projects", Scope: "user"}},
		})
	}
	if r.unknowns {
		s.Findings = append(s.Findings, facts.Finding{
			ID: "5555eeee6666ffff", Rule: facts.RuleRef{ID: "CC-MODE-001", Version: 2}, Title: "Permission mode could not be decided",
			Category: "execution", Context: "c1", Outcome: facts.OutcomeUnknown, Reason: facts.ReasonManagedProfile, Severity: facts.SeverityHigh, Evidence: facts.EvidenceUnknown,
			Consequence: "ai-permissions",
			Explain:     facts.Explain{Simple: "Abri could not tell which mode Claude Code starts in.", Technical: "A managed configuration profile is present and is not read.", Expert: "managed-profile-not-interpreted."},
		})
	}
	if len(s.Findings) == 0 {
		s.Findings = []facts.Finding{}
	}
	return s
}

func goldenCheck(t *testing.T, name, got string) {
	t.Helper()
	path := filepath.Join("testdata", "golden", name)
	if os.Getenv("ABRI_UPDATE_GOLDENS") == "1" {
		if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, []byte(got), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	want, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("%v (run with ABRI_UPDATE_GOLDENS=1 to create it, then review it)", err)
	}
	if got != string(want) {
		t.Errorf("%s differs from its golden file:\n--- got\n%s\n--- want\n%s", name, got, want)
	}
}

// TestReferenceStates renders the ten state combinations of the output specification in the
// terminal and in HTML and compares each with its golden file (spec SC-407).
func TestReferenceStates(t *testing.T) {
	for _, r := range stateRows {
		t.Run(r.name, func(t *testing.T) {
			s := stateScan(r)
			var term strings.Builder
			if err := (Terminal{}).Render(&term, s); err != nil {
				t.Fatal(err)
			}
			goldenCheck(t, r.name+".txt", term.String())
			doc := render(t, s)
			goldenCheck(t, r.name+".html", strings.Replace(doc, stylesheet, "{stylesheet}", 1))
			if r.summary != "" && !strings.Contains(doc, "<p>"+r.summary+"</p>") {
				t.Errorf("the HTML summary is not %q", r.summary)
			}
			if r.summary != "" && !strings.Contains(term.String(), r.summary+"\n") {
				t.Errorf("the terminal summary is not %q", r.summary)
			}
			if !strings.Contains(doc, `<a class="skip" href="#main">`) || !strings.Contains(doc, `<main id="main"`) {
				t.Error("the skip link or its target is missing")
			}
			if r.agentFailed && !r.substantive && !strings.Contains(doc, "<strong>Not assessed:</strong>") {
				t.Error("a failed agent must appear in the summary when nothing else does")
			}
			for _, out := range []string{term.String(), strings.Replace(doc, stylesheet, "", 1)} {
				if regexp.MustCompile(`(?i)\b(safe|secure|no risk)\b`).MatchString(out) {
					t.Error("no output may call a configuration safe or secure")
				}
			}
		})
	}
}

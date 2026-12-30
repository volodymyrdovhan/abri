package report

import (
	"io/fs"
	"regexp"
	"strings"
	"testing"

	"github.com/volodymyrdovhan/abri/internal/facts"
	"github.com/volodymyrdovhan/abri/rules"
)

var guideAddress = regexp.MustCompile(`^https://abriscan\.com/checks/(c[cx]|ag)-[a-z]+-[0-9]{3}/$`)

func shippedIDs(t *testing.T) []string {
	t.Helper()
	var ids []string
	err := fs.WalkDir(rules.Files, ".", func(p string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() || strings.HasPrefix(p, "data/") || !strings.HasSuffix(p, ".yaml") {
			return err
		}
		data, err := fs.ReadFile(rules.Files, p)
		m := regexp.MustCompile(`(?m)^id: (\S+)$`).FindSubmatch(data)
		if m == nil {
			t.Fatalf("%s has no id", p)
		}
		ids = append(ids, string(m[1]))
		return err
	})
	if err != nil {
		t.Fatal(err)
	}
	return ids
}

func TestGuideURLForEveryShippedRule(t *testing.T) {
	ids := shippedIDs(t)
	if len(ids) != 53 || len(guides) != len(ids) {
		t.Errorf("%d shipped rules and %d guides, want 53 of each", len(ids), len(guides))
	}
	for _, id := range ids {
		got := guideURL(id)
		if got != "https://abriscan.com/checks/"+strings.ToLower(id)+"/" || !guideAddress.MatchString(got) {
			t.Errorf("guide of %s is %q", id, got)
		}
	}
	for _, bad := range []string{
		"", "CC-EXEC-999", "cc-exec-001", "CC-EXEC-001 ", "CC-EXEC-001/", "CC-EXEC-001?v=1", "CC-EXEC-001#x",
		"../CC-EXEC-001", "claude-code/CC-EXEC-001", "CC-EXEC-001.yaml", `"><script>`, "https://evil.example/",
	} {
		if got := guideURL(bad); got != "" {
			t.Errorf("guideURL(%q) = %q, want none", bad, got)
		}
	}
}

// TestGuideLinks renders one finding of every shipped rule, grouped and undecided, in both formats.
func TestGuideLinks(t *testing.T) {
	for _, id := range shippedIDs(t) {
		s := htmlScan()
		s.Findings[0].Rule.ID, s.Findings[1].Rule.ID = id, id
		s.Findings[0].Items = []facts.FindingItem{{Label: "one"}, {Label: "two"}}
		url := guideURL(id)
		doc := render(t, s)
		for _, label := range []string{"Guide for " + id, "About the " + id + " check"} {
			if want := `<a href="` + url + `" target="_blank" rel="noreferrer noopener">` + label + `</a>`; strings.Count(doc, want) != 1 {
				t.Errorf("%s: the HTML report does not hold %s once", id, want)
			}
		}
		var term strings.Builder
		if err := (Terminal{}).Render(&term, s); err != nil {
			t.Fatal(err)
		}
		for _, want := range []string{"    Guide: " + url + "\n", "    About this check: " + url + "\n"} {
			if strings.Count(term.String(), want) != 1 {
				t.Errorf("%s: the terminal report does not hold %q once", id, want)
			}
		}
	}
}

func TestGuideLinksOmittedForUnknownRule(t *testing.T) {
	s := htmlScan()
	s.Findings[0].Rule.ID, s.Findings[1].Rule.ID = "CC-EXEC-999", `x/../"><b>`
	ref := facts.FindingRef{Rule: facts.RuleRef{ID: "CC-EXEC-999"}, Title: "t", Outcome: facts.OutcomeFinding, Severity: facts.SeverityHigh}
	s.Changes = facts.ChangeReport{Comparable: facts.ComparableYes, Findings: facts.FindingChanges{New: []facts.FindingRef{ref}}}
	var term strings.Builder
	if err := (Terminal{}).Render(&term, s); err != nil {
		t.Fatal(err)
	}
	for _, out := range []string{render(t, s), term.String()} {
		if strings.Contains(out, "abriscan.com/checks/") {
			t.Error("an ID that is not shipped got a guide address")
		}
	}
}

func TestGuideLinksInChanges(t *testing.T) {
	ref := func(id string) facts.FindingRef {
		return facts.FindingRef{Rule: facts.RuleRef{ID: id}, Title: "t", Outcome: facts.OutcomeFinding, Severity: facts.SeverityHigh}
	}
	unknown := ref("CX-NET-001")
	unknown.Outcome = facts.OutcomeUnknown
	d := NewDiff(facts.Tool{}, facts.RulePack{}, DiffScope{}, facts.ChangeReport{Comparable: facts.ComparableYes, Findings: facts.FindingChanges{
		New:      []facts.FindingRef{ref("CC-EXEC-001")},
		Resolved: []facts.FindingRef{unknown},
		Changed:  []facts.FindingChange{{FindingRef: ref("CX-EXEC-001"), WasOutcome: facts.OutcomeUnknown}},
	}})
	doc, err := DiffHTML(d)
	if err != nil {
		t.Fatal(err)
	}
	var term strings.Builder
	if err := (DiffTerminal{}).Render(&term, d); err != nil {
		t.Fatal(err)
	}
	for id, label := range map[string]string{"CC-EXEC-001": "Guide for CC-EXEC-001", "CX-NET-001": "About the CX-NET-001 check", "CX-EXEC-001": "Guide for CX-EXEC-001"} {
		if want := `<a href="` + guideURL(id) + `" target="_blank" rel="noreferrer noopener">` + label + `</a>`; !strings.Contains(string(doc), want) {
			t.Errorf("the HTML comparison lacks %s", want)
		}
		if !strings.Contains(term.String(), ": "+guideURL(id)+"\n") {
			t.Errorf("the terminal comparison lacks the address of %s", id)
		}
	}
}

package report

import (
	"fmt"
	"strings"
	"testing"

	"github.com/volodymyrdovhan/abri/internal/facts"
)

// groupedScan is a scan with one grouped finding of n items, the first labelled with hostile text.
func groupedScan(n int, impact string) facts.Scan {
	s := stateScan(stateRows[8])
	items := make([]facts.FindingItem, n)
	for i := range items {
		items[i] = facts.FindingItem{
			ID: fmt.Sprintf("item%02d", i), Subject: fmt.Sprintf("s%02d", i),
			Label:   fmt.Sprintf("PostToolUse hook %d of %d, matcher Edit", i+1, n),
			Detail:  fmt.Sprintf("defined in .claude/settings.json; approval is no (%d)", i),
			Sources: []facts.FindingSource{{Path: "~/p/.claude/settings.json", Key: fmt.Sprintf("hooks.PostToolUse[0].hooks[%d]", i), Scope: "project", Decides: true}},
		}
	}
	items[0].Label = "evil\x1b[31m\u202e <b>hook</b>"
	items[0].Detail = "detail\x1b[2J"
	s.Findings = []facts.Finding{{
		ID: "9999aaaa", Rule: facts.RuleRef{ID: "CC-REPO-001", Version: 5}, Title: "Repository code can run in headless sessions",
		Category: "execution", Context: "c1", Outcome: facts.OutcomeFinding, Severity: facts.SeverityHigh, Evidence: facts.EvidenceConfigured,
		Consequence: "extensions", Subjects: []string{"s00"},
		Explain: facts.Explain{Simple: "Simple group text.", Technical: "Technical group text.", Expert: "Expert group text."},
		Impact:  impact, Items: items,
		Sources: []facts.FindingSource{{Path: "~/p/.claude/settings.json", Key: "hooks.PostToolUse[0].hooks[0]", Scope: "project", Decides: true}},
	}}
	return s
}

// TestGroupedFindingTerminal (spec FR-616, FR-618): one heading with the item count, the group text
// once, "What could happen", and each item with its own source; nothing raw from an inspected label.
func TestGroupedFindingTerminal(t *testing.T) {
	var out strings.Builder
	if err := (Terminal{}).Render(&out, groupedScan(6, "A repository could run a program.")); err != nil {
		t.Fatal(err)
	}
	text := out.String()
	for _, want := range []string{
		"Repository code can run in headless sessions (6 items)",
		"    Simple group text.\n",
		"    What could happen: A repository could run a program.\n",
		"      - PostToolUse hook 2 of 6, matcher Edit\n",
		"          From: ~/p/.claude/settings.json, hooks.PostToolUse[0].hooks[1] (decides)\n",
	} {
		if !strings.Contains(text, want) {
			t.Errorf("the terminal report lacks %q:\n%s", want, text)
		}
	}
	if n := strings.Count(text, "Simple group text."); n != 1 {
		t.Errorf("the group text appears %d times, want once", n)
	}
	if strings.Contains(text, "Detail") || strings.Contains(text, "detail") {
		t.Error("an item's detail is for the technical and expert levels and is not in the terminal report")
	}
	for _, raw := range []string{"\x1b", "\u202e"} {
		if strings.Contains(text, raw) {
			t.Errorf("the terminal report holds the raw character %U", []rune(raw)[0])
		}
	}
	if !strings.Contains(text, `evil\x1b[31m\u202e <b>hook</b>`) {
		t.Errorf("the hostile label is not shown escaped:\n%s", text)
	}
}

// TestGroupedFindingHTML: the item count in the heading, the impact under its own heading, the items
// as a list at every level with the detail at the technical and expert levels only, and every
// inspected value escaped.
func TestGroupedFindingHTML(t *testing.T) {
	doc := render(t, groupedScan(3, "A repository could run a program."))
	for _, want := range []string{
		`<span class="count">(3 items)</span>`,
		`<h4>What could happen</h4>`,
		`<p>A repository could run a program.</p>`,
		`<div class="level level-simple"><p class="level-name">Simple</p><p>Simple group text.</p><ul class="items">`,
		`<li>PostToolUse hook 2 of 3, matcher Edit</li>`,
		`<li>PostToolUse hook 2 of 3, matcher Edit: defined in .claude/settings.json; approval is no (1)</li>`,
	} {
		if !strings.Contains(doc, want) {
			t.Errorf("the page lacks %s", want)
		}
	}
	simple := doc[strings.Index(doc, `level-simple"`):strings.Index(doc, `level-technical"`)]
	if strings.Contains(simple, "approval is no") {
		t.Error("the simple level shows an item's detail")
	}
	for _, raw := range []string{"\x1b", "\u202e", "<b>hook</b>"} {
		if strings.Contains(doc, raw) {
			t.Errorf("the page holds the raw %q", raw)
		}
	}
	if !strings.Contains(doc, `&lt;b&gt;hook&lt;/b&gt;`) {
		t.Error("the hostile label is not escaped for HTML")
	}
}

// TestSingleItemGroupHasNoCount: a group of one is a finding with one item, and the heading does not
// count it.
func TestSingleItemGroupHasNoCount(t *testing.T) {
	var out strings.Builder
	if err := (Terminal{}).Render(&out, groupedScan(1, "It could happen.")); err != nil {
		t.Fatal(err)
	}
	if strings.Contains(out.String(), "(1 items)") || strings.Contains(out.String(), "(1 item)") {
		t.Errorf("a group of one is counted:\n%s", out.String())
	}
	if !strings.Contains(out.String(), "      - ") {
		t.Error("the one item is not listed")
	}
}

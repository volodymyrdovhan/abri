package main

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/volodymyrdovhan/abri/internal/facts"
)

const sixHookFixture = "ref-p08-repo-hooks-headless"

// sixHookLabels are the items the six-hook project gives: four PostToolUse hooks in one matcher
// group, then two PreToolUse hooks in two groups, the second with a matcher that is not a known tool.
var sixHookLabels = []string{
	"PostToolUse hook 1 of 4, matcher Edit|Write",
	"PostToolUse hook 2 of 4, matcher Edit|Write",
	"PostToolUse hook 3 of 4, matcher Edit|Write",
	"PostToolUse hook 4 of 4, matcher Edit|Write",
	"PreToolUse hook 1 of 2, matcher Bash",
	"PreToolUse hook 2 of 2, matcher not shown",
}

// scanSixHooks scans the six-hook project with every output, headless contexts included.
func scanSixHooks(t *testing.T) (scan facts.Scan, terminal, page string) {
	t.Helper()
	h := newHarness(t)
	scope := layFixture(t, h, sixHookFixture)
	out := t.TempDir()
	jsonPath, htmlPath := filepath.Join(out, "r.json"), filepath.Join(out, "r.html")
	code, stdout, stderr := h.run(append([]string{"scan", "--json", jsonPath, "--html", htmlPath}, scope...)...)
	if code != exitOK || stderr != "" {
		t.Fatalf("exit %d, stderr %q", code, stderr)
	}
	data, err := os.ReadFile(jsonPath)
	if err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(data, &scan); err != nil {
		t.Fatal(err)
	}
	return scan, stdout, mustRead(t, htmlPath)
}

// repoGroup finds the CC-REPO-001 finding of the headless session.
func repoGroup(t *testing.T, scan facts.Scan) facts.Finding {
	t.Helper()
	var found []facts.Finding
	for _, f := range scan.Findings {
		if f.Rule.ID == "CC-REPO-001" {
			found = append(found, f)
		}
	}
	if len(found) != 1 {
		t.Fatalf("%d CC-REPO-001 findings, want one finding for the headless session", len(found))
	}
	return found[0]
}

// TestSC611HookLabels (spec SC-611, FR-616, FR-617): six hooks in one project are one finding with six
// items, each named by event, position and matcher, in the JSON, the terminal and the HTML; the
// command, which carries a canary, is nowhere.
func TestSC611HookLabels(t *testing.T) {
	scan, terminal, page := scanSixHooks(t)
	g := repoGroup(t, scan)
	if len(g.Items) != 6 || len(g.Subjects) != 6 {
		t.Fatalf("%d items and %d subjects, want 6 each", len(g.Items), len(g.Subjects))
	}
	var labels []string
	for _, it := range g.Items {
		labels = append(labels, it.Label)
		if it.ID == "" || it.Detail == "" || len(it.Sources) == 0 || it.ID == g.ID {
			t.Errorf("item %+v is incomplete", it)
		}
	}
	for _, want := range sixHookLabels {
		if !containsString(labels, want) {
			t.Errorf("no item labelled %q; labels: %q", want, labels)
		}
	}
	if g.Impact == "" || !strings.Contains(g.Impact, "could") {
		t.Errorf("impact = %q", g.Impact)
	}
	if g.Explain.Simple == "" || strings.Contains(g.Explain.Simple, "{") {
		t.Errorf("the group text = %q", g.Explain.Simple)
	}
	if !strings.Contains(terminal, "Repository code can run in headless sessions (6 items)") || strings.Count(terminal, g.Explain.Simple) != 1 {
		t.Errorf("the terminal does not show one finding with 6 items and its text once:\n%s", terminal)
	}
	if !strings.Contains(terminal, "What could happen: ") {
		t.Error("the terminal lacks What could happen")
	}
	for _, label := range sixHookLabels {
		if !strings.Contains(terminal, "      - "+label+"\n") {
			t.Errorf("the terminal lacks the item %q", label)
		}
		if !strings.Contains(page, "<li>"+label+"</li>") {
			t.Errorf("the HTML lacks the item %q", label)
		}
	}
	if !strings.Contains(page, `<h4>What could happen</h4>`) || !strings.Contains(page, `(6 items)`) {
		t.Error("the HTML lacks the count or What could happen")
	}
	for name, out := range map[string]string{"terminal": terminal, "html": page, "json": jsonOf(t, scan)} {
		if strings.Contains(out, "cmdCanary9Kq") || strings.Contains(out, "mcp__custom__tool") {
			t.Errorf("the %s report holds a command or an unknown matcher", name)
		}
	}
}

func containsString(list []string, s string) bool {
	for _, x := range list {
		if x == s {
			return true
		}
	}
	return false
}

func jsonOf(t *testing.T, scan facts.Scan) string {
	t.Helper()
	data, err := json.Marshal(scan)
	if err != nil {
		t.Fatal(err)
	}
	return string(data)
}

// TestSC611ChangeItems (spec SC-611, FR-619): adding one hook to the project is one new item in the
// change report, whose group is neither new nor resolved, and the six items already there are
// counted as unchanged.
func TestSC611ChangeItems(t *testing.T) {
	h := newHarness(t)
	h.tracking = true
	scope := layFixture(t, h, sixHookFixture)
	settings := filepath.Join(h.home, "projects", "cloned", ".claude", "settings.json")
	h.d.now = func() time.Time { return time.Date(2026, 11, 1, 9, 0, 0, 0, time.UTC) }
	if code, _, stderr := h.run(append([]string{"scan"}, scope...)...); code != exitOK {
		t.Fatalf("first scan: exit %d, %q", code, stderr)
	}

	var doc map[string]any
	if err := json.Unmarshal([]byte(mustRead(t, settings)), &doc); err != nil {
		t.Fatal(err)
	}
	// The last hook of the file, so no other hook's position in the file moves: a hook subject carries
	// its place in the file, and inserting one earlier renumbers the ones after it.
	last := doc["hooks"].(map[string]any)["PreToolUse"].([]any)[1].(map[string]any)
	last["hooks"] = append(last["hooks"].([]any), map[string]any{"type": "command", "command": "echo pre-3"})
	data, err := json.Marshal(doc)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(settings, data, 0o600); err != nil {
		t.Fatal(err)
	}

	h.d.now = func() time.Time { return time.Date(2026, 11, 2, 9, 0, 0, 0, time.UTC) }
	out := filepath.Join(t.TempDir(), "r.json")
	code, stdout, stderr := h.run(append([]string{"scan", "--json", out}, scope...)...)
	if code != exitOK {
		t.Fatalf("second scan: exit %d, %q", code, stderr)
	}
	_ = stdout
	var scan facts.Scan
	if err := json.Unmarshal([]byte(mustRead(t, out)), &scan); err != nil {
		t.Fatal(err)
	}
	c := scan.Changes
	if c.Comparable != facts.ComparableYes {
		t.Fatalf("comparable = %s (%s)", c.Comparable, c.Reason)
	}
	var added []facts.FindingRef
	for _, ref := range c.Findings.New {
		if ref.Rule.ID == "CC-REPO-001" {
			added = append(added, ref)
		}
	}
	if len(added) != 1 || added[0].Subjects[0] != "PreToolUse hook 3 of 3, matcher not shown" {
		t.Fatalf("new CC-REPO-001 items = %+v, want the one added hook", added)
	}
	if len(c.Findings.Resolved) != 0 {
		t.Errorf("resolved = %+v, want none: the group did not go away", c.Findings.Resolved)
	}
	if c.Findings.Unchanged < 6 {
		t.Errorf("unchanged = %d, want the six items already there counted", c.Findings.Unchanged)
	}
}

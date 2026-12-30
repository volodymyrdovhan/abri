package report

import (
	"bytes"
	"encoding/json"
	"fmt"
	"strings"
	"testing"

	"github.com/volodymyrdovhan/abri/internal/facts"
)

// absentSources is a finding's sources where the finding rests on what a file lacks, with a
// hostile key to prove it is escaped like any other source.
func absentSources() []facts.FindingSource {
	return []facts.FindingSource{
		{Path: "~/.claude/settings.json", Key: "permissions.deny", Scope: "user", Absent: facts.AbsentNotSet},
		{Path: "~/p/.claude/settings.json", Key: "permissions.deny", Scope: "project", Absent: facts.AbsentEmpty},
		{Path: "~/p/.claude/settings.local.json", Key: "permissions.deny", Scope: "project-local", Absent: facts.AbsentNotFound},
		{Path: "~/.claude/settings.json", Key: "sandbox.enabled", Scope: "user"},
		{Path: "~/x.json", Key: "a\u001b[31mb", Scope: "user", Absent: facts.AbsentNotSet},
	}
}

// TestFR6B02AbsentSource checks that a source a finding cites for what it lacks is spelled out in
// the terminal, the HTML and the JSON, and escaped like any other source.
func TestFR6B02AbsentSource(t *testing.T) {
	var out bytes.Buffer
	sources(func(format string, a ...any) { fmt.Fprintf(&out, format+"\n", a...) }, absentSources())
	text := out.String()
	for _, want := range []string{
		"~/.claude/settings.json, permissions.deny: not set",
		"~/p/.claude/settings.json, permissions.deny: empty",
		"~/p/.claude/settings.local.json, permissions.deny: file not found",
		"~/.claude/settings.json, sandbox.enabled\n",
	} {
		if !strings.Contains(text, want) {
			t.Errorf("terminal sources lack %q:\n%s", want, text)
		}
	}
	if strings.Contains(text, "\u001b") {
		t.Errorf("a hostile key reached the terminal raw: %q", text)
	}

	f := facts.Finding{Rule: facts.RuleRef{ID: "CC-GUARD-003", Version: 1}, Title: "t", Sources: absentSources(), Items: []facts.FindingItem{}}
	view := newFinding(f, "your account", nil)
	html := strings.Join(view.From, "\n")
	for _, want := range []string{"permissions.deny: not set", "permissions.deny: empty", "permissions.deny: file not found"} {
		if !strings.Contains(html, want) {
			t.Errorf("HTML sources lack %q:\n%s", want, html)
		}
	}
	if strings.Contains(html, "\u001b") {
		t.Errorf("a hostile key reached the HTML raw: %q", html)
	}

	s := facts.Scan{Schema: facts.ScanSchema, Findings: []facts.Finding{f}}
	data, err := JSON(s)
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{`"absent": "not-set"`, `"absent": "empty"`, `"absent": "not-found"`} {
		if !bytes.Contains(data, []byte(want)) {
			t.Errorf("the JSON lacks %s:\n%s", want, data)
		}
	}
	if !json.Valid(data) {
		t.Errorf("the JSON must stay valid:\n%s", data)
	}
	if bytes.ContainsRune(data, 0x1b) {
		t.Errorf("a raw escape reached the JSON")
	}
}

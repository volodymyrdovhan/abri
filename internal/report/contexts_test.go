package report

import (
	"strings"
	"testing"

	"github.com/volodymyrdovhan/abri/internal/facts"
)

// twoSessions is a scan with the same MCP server finding, fact and route in interactive sessions
// and in claude -p runs.
func twoSessions() facts.Scan {
	s := groupedScan(1, "A package could change.")
	interactive := facts.Context{ID: "c1", ConfigHome: "~/.claude", Session: facts.SessionInteractive}
	headless := facts.Context{ID: "c2", ConfigHome: "~/.claude", Session: facts.SessionHeadless}
	s.Contexts = []facts.Context{interactive, headless}
	first := s.Findings[0]
	first.Context = "c1"
	first.Explain.Simple = "Runs in " + interactive.Describe() + "."
	second := first
	second.ID, second.Context = "8888bbbb", "c2"
	second.Explain.Simple = "Runs in " + headless.Describe() + "."
	second.Items = []facts.FindingItem{first.Items[0]}
	second.Items[0].ID = "other"
	s.Findings = []facts.Finding{first, second}
	mcp := func(ctx string) facts.Fact {
		return facts.Fact{Kind: facts.KindMCPServer, Context: ctx, Subject: "server:chrome", Attrs: map[string]any{"name": "chrome", "applies": "yes", "source": "~/.claude.json"}}
	}
	route := func(ctx string) facts.Fact {
		return facts.Fact{Kind: facts.KindExtensionRoute, Context: ctx, Subject: "route:ctx7", Attrs: map[string]any{"kind": "mcp-endpoint", "host": "mcp.example", "state": "unknown"}}
	}
	s.Facts = []facts.Fact{mcp("c1"), mcp("c2"), route("c1"), route("c2")}
	return s
}

// TestFindingsOfTwoSessionsAreOne (the real-scan duplicates): a finding that differs only in its
// session is shown once, naming both, in the terminal and the HTML; the scan keeps both.
func TestFindingsOfTwoSessionsAreOne(t *testing.T) {
	s := twoSessions()
	var terminal strings.Builder
	if err := (Terminal{}).Render(&terminal, s); err != nil {
		t.Fatal(err)
	}
	page, err := HTML(s)
	if err != nil {
		t.Fatal(err)
	}
	for name, text := range map[string]string{"terminal": terminal.String(), "html": string(page)} {
		// The HTML names it twice: in the list of what to fix first and on its own card.
		want := 1
		if name == "html" {
			want = 2
		}
		if n := strings.Count(text, "Repository code can run in headless sessions"); n != want {
			t.Errorf("%s: the finding appears %d times, want %d:\n%s", name, n, want, text)
		}
		if !strings.Contains(text, "your account, interactive sessions and claude -p runs") {
			t.Errorf("%s: the finding does not name both sessions:\n%s", name, text)
		}
		if strings.Contains(text, "Runs in your account, interactive sessions.") {
			t.Errorf("%s: the text still names one session only", name)
		}
	}
	text := terminal.String()
	if n := strings.Count(text, "MCP server chrome: yes"); n != 1 {
		t.Errorf("the MCP server is listed %d times, want once:\n%s", n, text)
	}
	if n := strings.Count(text, "mcp-endpoint to mcp.example: unknown"); n != 1 {
		t.Errorf("the route is listed %d times, want once:\n%s", n, text)
	}
	if len(s.Findings) != 2 {
		t.Error("the scan lost a finding")
	}
}

// TestFindingsOfDifferentItemsStayApart: a finding whose items differ between the sessions is not
// joined.
func TestFindingsOfDifferentItemsStayApart(t *testing.T) {
	s := twoSessions()
	s.Findings[1].Items[0].Label = "another hook"
	var terminal strings.Builder
	if err := (Terminal{}).Render(&terminal, s); err != nil {
		t.Fatal(err)
	}
	if n := strings.Count(terminal.String(), "Repository code can run in headless sessions"); n != 2 {
		t.Errorf("the finding appears %d times, want 2:\n%s", n, terminal.String())
	}
}

// TestTwoHooksOfOneContextStayTwo: two hooks with the same event and source in one context are two
// entries, not one; each is joined with its twin of the other session only.
func TestTwoHooksOfOneContextStayTwo(t *testing.T) {
	s := twoSessions()
	hook := func(ctx, subject string) facts.Fact {
		return facts.Fact{Kind: facts.KindHook, Context: ctx, Subject: subject, Attrs: map[string]any{"event": "PreToolUse", "applies": "yes", "source": "~/.claude/settings.json"}}
	}
	s.Facts = []facts.Fact{hook("c1", "h1"), hook("c1", "h2"), hook("c2", "h1"), hook("c2", "h2")}
	var terminal strings.Builder
	if err := (Terminal{}).Render(&terminal, s); err != nil {
		t.Fatal(err)
	}
	if n := strings.Count(terminal.String(), "hook PreToolUse: yes, your account, interactive sessions and claude -p runs"); n != 2 {
		t.Errorf("the two hooks are listed %d times, want 2:\n%s", n, terminal.String())
	}
}

// TestDescribeAllOrder: interactive sessions come first whatever order the contexts arrive in.
func TestDescribeAllOrder(t *testing.T) {
	headless := facts.Context{Session: facts.SessionHeadless}
	interactive := facts.Context{Session: facts.SessionInteractive}
	want := "your account, interactive sessions and claude -p runs"
	for name, cs := range map[string][]facts.Context{"headless first": {headless, interactive}, "interactive first": {interactive, headless}} {
		if got := describeAll(cs); got != want {
			t.Errorf("%s: %q, want %q", name, got, want)
		}
	}
}

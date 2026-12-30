package interpret

import (
	"strings"
	"testing"

	"github.com/volodymyrdovhan/abri/internal/agents/claudecode"
	"github.com/volodymyrdovhan/abri/internal/facts"
)

func TestHookLabel(t *testing.T) {
	tests := []struct {
		name            string
		event           string
		position, of    int
		matcher, expect string
	}{
		{"no matcher", "Stop", 1, 1, "", "Stop hook 1 of 1"},
		{"all tools", "PreToolUse", 2, 3, "*", "PreToolUse hook 2 of 3, matcher *"},
		{"known tools", "PostToolUse", 2, 4, "Edit|Write", "PostToolUse hook 2 of 4, matcher Edit|Write"},
		{"a matcher outside the known tools is not shown", "PostToolUse", 3, 4, "unknown", "PostToolUse hook 3 of 4, matcher not shown"},
		{"a long event name is clipped", strings.Repeat("E", 200), 1, 1, "", strings.Repeat("E", maxLabelPart) + "... hook 1 of 1"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := hookLabel(tt.event, tt.position, tt.of, tt.matcher); got != tt.expect {
				t.Errorf("label = %q, want %q", got, tt.expect)
			}
		})
	}
}

func TestClipKeepsCharacters(t *testing.T) {
	long := strings.Repeat("é", 80)
	got := clip(long)
	if !strings.HasSuffix(got, "...") || strings.Contains(strings.TrimSuffix(got, "..."), "�") {
		t.Errorf("clip cut a character in two: %q", got)
	}
}

func TestItemLabel(t *testing.T) {
	tests := []struct {
		name string
		fact facts.Fact
		want string
	}{
		{"a fact with a label", facts.Fact{Kind: facts.KindHook, Attrs: map[string]any{"label": "Stop hook 1 of 1"}}, "Stop hook 1 of 1"},
		{"an MCP server by its name", facts.Fact{Kind: facts.KindMCPServer, Attrs: map[string]any{"name": "github"}}, "MCP server github"},
		{"a hostile server name is clipped", facts.Fact{Kind: facts.KindMCPServer, Attrs: map[string]any{"name": strings.Repeat("n", 100)}}, "MCP server " + strings.Repeat("n", maxLabelPart) + "..."},
		{"anything else falls back to the subject", facts.Fact{Kind: facts.KindHook, Subject: "src:Stop:0", Attrs: map[string]any{}}, "src:Stop:0"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := itemLabel(tt.fact); got != tt.want {
				t.Errorf("label = %q, want %q", got, tt.want)
			}
		})
	}
}

// TestHookFactLabels (spec FR-617): the position counts one event's hooks in one source over every
// matcher group; the matcher is the collector's guarded one; and nothing else of the hook (command,
// URL, header, argument) is in a label, which the canaries prove.
func TestHookFactLabels(t *testing.T) {
	const canary = "labelCanary7Hq2"
	hook := func(event, matcher, source string, index int) claudecode.Hook {
		return claudecode.Hook{
			Event: event, Matcher: matcher, Type: "http", Source: source, Index: index, State: facts.StatePresent,
			Command: "run-" + canary, Args: []string{"--token", canary},
			Endpoint: claudecode.Endpoint{State: facts.StatePresent, Scheme: "https", Host: "hooks.example"},
			Headers:  []claudecode.EnvEntry{{Name: "Authorization"}},
		}
	}
	settings := claudecode.Settings{Source: "project-source", Hooks: claudecode.HookSource{State: facts.StatePresent, Items: []claudecode.Hook{
		hook("PostToolUse", "Read", "project-source", 0),
		hook("PreToolUse", "", "project-source", 1),
		hook("PostToolUse", "Edit|Write", "project-source", 2),
		hook("PostToolUse", "unknown", "project-source", 3),
		hook("PostToolUse", "*", "other-source", 4),
	}}}
	in := interpreter{}
	got := in.hookFacts(facts.Context{ID: "c", Session: facts.SessionHeadless}, []layer{{s: settings, project: true}}, nil, claudecode.Managed{})
	want := []string{
		"PostToolUse hook 1 of 3, matcher Read",
		"PreToolUse hook 1 of 1",
		"PostToolUse hook 2 of 3, matcher Edit|Write",
		"PostToolUse hook 3 of 3, matcher not shown",
		"PostToolUse hook 1 of 1, matcher *",
	}
	if len(got) != len(want) {
		t.Fatalf("%d hook facts, want %d", len(got), len(want))
	}
	for i, f := range got {
		label, _ := f.Attrs["label"].(string)
		if label != want[i] {
			t.Errorf("hook %d label = %q, want %q", i, label, want[i])
		}
		if strings.Contains(label, canary) || strings.Contains(label, "hooks.example") || strings.Contains(label, "Authorization") {
			t.Errorf("hook %d label holds a command, URL or header: %q", i, label)
		}
	}
}

// TestRepositoryEntryAndRouteLabels: the repository-entry and route facts carry the label of the hook
// or server they come from.
func TestRepositoryEntryAndRouteLabels(t *testing.T) {
	ctx := facts.Context{ID: "c", Project: "/p", Session: facts.SessionHeadless}
	hook := facts.NewFact(facts.KindHook, "c", "src:Stop:0", map[string]any{
		"repositoryOrigin": "yes", "applies": "yes", "source": "~/p/.claude/settings.json", "label": "Stop hook 1 of 1", "approval": "n/a",
	}, facts.Evidence{State: facts.EvidenceConfigured})
	server := facts.NewFact(facts.KindMCPServer, "c", "srv", map[string]any{
		"scope": facts.ScopeProject, "applies": "yes", "source": "~/p/.mcp.json", "name": "local", "approval": "no",
	}, facts.Evidence{State: facts.EvidenceConfigured})
	entries := repositoryFacts(ctx, []facts.Fact{hook, server})
	if len(entries) != 2 {
		t.Fatalf("%d repository entries, want 2", len(entries))
	}
	labels := map[string]bool{}
	for _, e := range entries {
		label, _ := e.Attrs["label"].(string)
		labels[label] = true
	}
	if !labels["Stop hook 1 of 1"] || !labels["MCP server local"] {
		t.Errorf("labels = %v", labels)
	}
}

package interpret

import (
	"slices"
	"strings"
	"testing"

	"github.com/volodymyrdovhan/abri/internal/facts"
)

func ext(kind, subject string, attrs map[string]any) facts.Fact {
	return facts.NewFact(kind, "ctx", subject, attrs, facts.Evidence{
		State:   facts.EvidenceConfigured,
		Sources: []facts.SourceRef{{Source: "u", Key: "k"}},
	})
}

// capsOf is each derived fact as "extension: capability (applies)".
func capsOf(out []facts.Fact) []string {
	var got []string
	for _, f := range out {
		got = append(got, f.Attrs["extension"].(string)+": "+f.Attrs["capability"].(string)+" ("+f.Attrs["applies"].(string)+")")
	}
	slices.Sort(got)
	return got
}

// TestFR6B08Capabilities checks one case per capability and the extensions that give none: the
// derived facts say what the configuration shows and nothing else.
func TestFR6B08Capabilities(t *testing.T) {
	own := []facts.Fact{
		ext(facts.KindMCPServer, "s1", map[string]any{"name": "files", "transport": "stdio", "applies": "yes"}),
		ext(facts.KindMCPServer, "s2", map[string]any{"name": "remote", "transport": "http", "applies": "yes"}),
		ext(facts.KindMCPServer, "s3", map[string]any{"name": "events", "transport": "sse", "applies": "yes"}),
		ext(facts.KindMCPServer, "s4", map[string]any{"name": "off", "transport": "stdio", "applies": "no"}),
		ext(facts.KindMCPServer, "s5", map[string]any{"name": "odd", "transport": "pipe", "applies": "yes"}),
		ext(facts.KindHook, "h1", map[string]any{"type": "command", "label": "PreToolUse hook 1 of 2", "applies": "yes"}),
		ext(facts.KindHook, "h2", map[string]any{"type": "http", "label": "PreToolUse hook 2 of 2", "applies": "yes"}),
		ext(facts.KindHook, "h3", map[string]any{"type": "prompt", "label": "Stop hook 1 of 1", "applies": "yes"}),
		ext(facts.KindInstructionTools, "t1", map[string]any{"kind": "skill", "path": "~/.claude/skills/a/SKILL.md", "result": "yes"}),
		ext(facts.KindInstructionTools, "t2", map[string]any{"kind": "skill", "path": "~/.claude/skills/own/SKILL.md", "result": "no", "repository": false}),
		ext(facts.KindInstruction, "i2", map[string]any{"kind": "skill", "path": "~/.claude/skills/own/SKILL.md", "applies": "conditional"}),
		ext(facts.KindInstructionTools, "t4", map[string]any{"kind": "skill", "path": "~/.claude/skills/off/SKILL.md", "result": "no", "repository": false}),
		ext(facts.KindInstruction, "i4", map[string]any{"kind": "skill", "path": "~/.claude/skills/off/SKILL.md", "applies": "no"}),
		ext(facts.KindInstructionTools, "t5", map[string]any{"kind": "skill", "path": "~/.claude/skills/maybe/SKILL.md", "result": "no", "repository": false}),
		ext(facts.KindInstruction, "i5", map[string]any{"kind": "skill", "path": "~/.claude/skills/maybe/SKILL.md", "applies": "unknown", "reason": "plugin-state-unknown"}),
		ext(facts.KindInstructionTools, "t3", map[string]any{"kind": "skill", "path": "~/.claude/skills/locked/SKILL.md", "result": "no", "repository": false, "because": "managed-rules-only"}),
		ext(facts.KindInstructionShell, "x1", map[string]any{"kind": "command", "path": "~/.claude/commands/c.md", "result": "yes"}),
		ext(facts.KindInstructionShell, "x2", map[string]any{"kind": "command", "path": "~/.claude/commands/d.md", "result": "no", "because": "synced"}),
	}
	want := []string{
		"MCP server events: remote-endpoint (yes)",
		"MCP server files: starts-program (yes)",
		"MCP server remote: remote-endpoint (yes)",
		"PreToolUse hook 1 of 2: runs-command (yes)",
		"PreToolUse hook 2 of 2: sends-http (yes)",
		"command ~/.claude/commands/c.md: runs-shell (yes)",
		"skill ~/.claude/skills/a/SKILL.md: pre-approves-tools (yes)",
		"skill ~/.claude/skills/maybe/SKILL.md: pre-approves-tools (unknown)",
		"skill ~/.claude/skills/own/SKILL.md: pre-approves-tools (yes)",
	}
	got := capsOf(capabilityFacts(facts.Context{ID: "ctx"}, own))
	if !slices.Equal(got, want) {
		t.Fatalf("capabilities:\n got  %q\n want %q", got, want)
	}
}

// TestFR6B08UnknownKept checks that an undecided extension is listed as unknown, even beside a
// decided one with the same label (a label is not an identity).
func TestFR6B08UnknownKept(t *testing.T) {
	undecided := ext(facts.KindMCPServer, "a", map[string]any{"name": "build", "transport": "stdio", "applies": "unknown", "reason": "state-file-not-found"})
	decided := ext(facts.KindMCPServer, "b", map[string]any{"name": "build", "transport": "stdio", "applies": "yes"})

	got := capabilityFacts(facts.Context{ID: "ctx"}, []facts.Fact{undecided})
	if len(got) != 1 || got[0].Attrs["applies"] != "unknown" || got[0].Attrs["reason"] != "state-file-not-found" || got[0].Evidence.State != facts.EvidenceUnknown {
		t.Fatalf("an undecided extension is one unknown fact with its reason: %+v", got)
	}
	got = capabilityFacts(facts.Context{ID: "ctx"}, []facts.Fact{undecided, decided})
	if len(got) != 2 {
		t.Fatalf("the unknown one is kept beside the decided one: %+v", got)
	}
	noReason := ext(facts.KindHook, "h", map[string]any{"type": "command", "label": "Stop hook 1 of 1", "applies": "unknown"})
	if got := capabilityFacts(facts.Context{ID: "ctx"}, []facts.Fact{noReason}); len(got) != 1 || got[0].Attrs["reason"] != string(facts.ReasonApplicabilityUnknown) {
		t.Fatalf("an undecided extension without a reason gets the generic one: %+v", got)
	}
}

// TestFR6B08LabelsCarryNoValue plants a canary in everything an extension's fact holds besides its
// name and type and proves it reaches no attribute of the capability fact.
func TestFR6B08LabelsCarryNoValue(t *testing.T) {
	const canary = "CAPCANARY9x"
	server := ext(facts.KindMCPServer, "s", map[string]any{
		"name": "files", "transport": "stdio", "applies": "yes",
		"host": canary, "scheme": canary, "command": canary, "url": canary, "headers": canary,
	})
	hook := ext(facts.KindHook, "h", map[string]any{"type": "http", "label": "PreToolUse hook 1 of 1", "applies": "yes", "host": canary, "url": canary, "command": canary})
	for _, f := range capabilityFacts(facts.Context{ID: "ctx"}, []facts.Fact{server, hook}) {
		for k, v := range f.Attrs {
			if s, ok := v.(string); ok && strings.Contains(s, canary) {
				t.Errorf("attribute %s of %s holds the canary: %q", k, f.Subject, s)
			}
		}
	}
}

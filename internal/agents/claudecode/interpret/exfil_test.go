package interpret

import (
	"testing"

	"github.com/volodymyrdovhan/abri/internal/facts"
)

func TestExtensionRoutesAndExfilPaths(t *testing.T) {
	ctx := facts.Context{ID: "ctx"}
	ev := facts.Evidence{State: facts.EvidenceConfigured, Sources: []facts.SourceRef{{Source: "sensitive", Key: "exists"}}}
	sensitive := facts.NewFact(facts.KindResourceSensitive, ctx.ID, "ssh", map[string]any{"label": "SSH keys", "reachable": "yes", "readReach": "yes", "shellReach": "no", "readRefs": sourceRefValues(ev.Sources), "shellRefs": sourceRefValues(ev.Sources)}, ev)
	route := facts.NewFact(facts.KindExtensionRoute, ctx.ID, "hook", map[string]any{"kind": "http-hook", "state": "yes", "event": "PreToolUse", "matcher": "Bash", "condition": "", "host": "203.0.113.1"}, facts.Evidence{State: facts.EvidenceConfigured, Sources: []facts.SourceRef{{Source: "hook", Key: "hooks.PreToolUse"}}})
	got := exfilFacts(ctx, []facts.Fact{sensitive, route})
	if len(got) != 1 || got[0].Attrs["result"] != "yes" || len(got[0].Evidence.Sources) != 2 {
		t.Fatalf("pre-tool input: %+v", got)
	}
	route.Attrs["event"], route.Attrs["matcher"] = "PostToolUse", "Read"
	if got := exfilFacts(ctx, []facts.Fact{sensitive, route}); len(got) != 1 || got[0].Attrs["result"] != "yes" {
		t.Fatalf("read output: %+v", got)
	}
	route.Attrs["matcher"] = "Bash"
	if got := exfilFacts(ctx, []facts.Fact{sensitive, route}); len(got) != 0 {
		t.Fatalf("file-tool-only reach cannot prove shell output: %+v", got)
	}
	route.Attrs["matcher"] = "unknown"
	if got := exfilFacts(ctx, []facts.Fact{sensitive, route}); len(got) != 1 || got[0].Attrs["result"] != "unknown" {
		t.Fatalf("unknown matcher: %+v", got)
	}
	route.Attrs["kind"] = "mcp-endpoint"
	if got := exfilFacts(ctx, []facts.Fact{sensitive, route}); len(got) != 0 {
		t.Fatalf("MCP endpoint alone: %+v", got)
	}
	route.Context = "other"
	if got := exfilFacts(ctx, []facts.Fact{sensitive, route}); len(got) != 0 {
		t.Fatalf("cross-context route: %+v", got)
	}
}

func TestExfilKnownAndUnknownPathsStayIndependent(t *testing.T) {
	ctx := facts.Context{ID: "ctx"}
	sensitive := facts.NewFact(facts.KindResourceSensitive, ctx.ID, "ssh", map[string]any{"label": "SSH keys", "reachable": "yes"}, facts.Evidence{State: facts.EvidenceConfigured, Sources: []facts.SourceRef{{Source: "resource", Key: "exists"}}})
	network := facts.NewFact(facts.KindCapabilityNetwork, ctx.ID, "network", map[string]any{"result": "allowed"}, facts.Evidence{State: facts.EvidenceConfigured, Sources: []facts.SourceRef{{Source: "network", Key: "allow"}}})
	unknown := facts.NewFact(facts.KindExtensionRoute, ctx.ID, "hook", map[string]any{"kind": "http-hook", "state": "unknown", "event": "PreToolUse", "matcher": "unknown", "condition": "", "reason": "unsupported"}, facts.Evidence{State: facts.EvidenceUnknown, Sources: []facts.SourceRef{{Source: "hook", Key: "hooks"}}})
	got := exfilFacts(ctx, []facts.Fact{sensitive, network, unknown})
	if len(got) != 2 || got[0].Attrs["result"] != "yes" || got[1].Attrs["result"] != "unknown" || got[0].Evidence.Sources[1].Source != "network" || got[1].Evidence.Sources[1].Source != "hook" || got[0].Subject == got[1].Subject {
		t.Fatalf("independent paths: %+v", got)
	}
}

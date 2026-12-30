package interpret

import (
	"testing"

	"github.com/volodymyrdovhan/abri/internal/facts"
)

func TestRepositorySubjectEvidence(t *testing.T) {
	ctx := facts.Context{ID: "project", Project: "/p", Session: facts.SessionHeadless}
	input := []facts.Fact{
		facts.NewFact(facts.KindHook, ctx.ID, "a", map[string]any{"repositoryOrigin": "yes", "applies": "yes", "recordedTrust": "not-trusted", "source": "one"}, facts.Evidence{State: facts.EvidenceConfigured, Sources: []facts.SourceRef{{Source: "s1", Key: "hooks"}}}),
		facts.NewFact(facts.KindMCPServer, ctx.ID, "b", map[string]any{"scope": facts.ScopeProject, "applies": "unknown", "recordedTrust": "unknown", "reason": "unreadable", "source": "two"}, facts.Evidence{State: facts.EvidenceUnknown, Sources: []facts.SourceRef{{Source: "s2", Key: "mcpServers"}}}),
		facts.NewFact(facts.KindHook, "other", "c", map[string]any{"repositoryOrigin": "yes", "applies": "yes"}, facts.Evidence{}),
	}
	got := repositoryFacts(ctx, input)
	if len(got) != 2 || got[0].Attrs["result"] != "yes" || got[1].Attrs["result"] != "unknown" || got[0].Evidence.Sources[0].Source != "s1" || got[1].Evidence.Sources[0].Source != "s2" {
		t.Fatalf("repository facts = %+v", got)
	}
	input[0].Attrs["trustAtProjectRoot"] = true
	if got := repositoryFacts(ctx, input); len(got) != 1 {
		t.Fatalf("trusted root excluded: %+v", got)
	}
}

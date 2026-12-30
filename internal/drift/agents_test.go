package drift

import (
	"testing"

	"github.com/volodymyrdovhan/abri/internal/facts"
)

// An agent that one scan did not assess adds or removes nothing; one that appears after it was
// looked for and not found does (spec v0.1-8 FR-014).
func TestCompareAgentCoverage(t *testing.T) {
	const codexContext = "codex/home/user/interactive"
	side := func(state facts.State, home string) Side {
		s := mkSide()
		if state == "" {
			return s
		}
		s.Scan.Agents = []facts.Agent{{Name: facts.AgentCodex, State: state}}
		if state == facts.StatePresent {
			s.Scan.Scope.ConfigHomes = []facts.Home{{Agent: facts.AgentCodex, Path: home, Assessed: true}}
			s.Scan.Contexts = append(s.Scan.Contexts, facts.Context{ID: codexContext, Agent: facts.AgentCodex})
			s.Scan.Facts = []facts.Fact{facts.NewFact(facts.KindMCPServer, codexContext, "demo", nil, facts.Evidence{State: facts.EvidenceConfigured})}
		}
		return s
	}
	for name, c := range map[string]struct {
		from, to             Side
		changes, notCompared int
	}{
		"not listed before":   {side("", ""), side(facts.StatePresent, "~/.codex"), 0, 1},
		"not listed after":    {side(facts.StatePresent, "~/.codex"), side("", ""), 0, 1},
		"unknown":             {side(facts.StatePresent, "~/.codex"), side(facts.StateUnknown, ""), 0, 1},
		"another home":        {side(facts.StatePresent, "~/.codex"), side(facts.StatePresent, "~/other"), 0, 1},
		"never there":         {side("", ""), side(facts.StateNotFound, ""), 0, 0},
		"installed since":     {side(facts.StateNotFound, ""), side(facts.StatePresent, "~/.codex"), 1, 0},
		"assessed both times": {side(facts.StatePresent, "~/.codex"), side(facts.StatePresent, "~/.codex"), 0, 0},
	} {
		t.Run(name, func(t *testing.T) {
			r := Compare(c.from, c.to, testTable())
			if len(r.Changes) != c.changes || len(r.NotCompared) != c.notCompared {
				t.Fatalf("changes = %+v, not compared = %+v", r.Changes, r.NotCompared)
			}
		})
	}
}

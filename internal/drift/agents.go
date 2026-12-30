package drift

import (
	"slices"

	"github.com/volodymyrdovhan/abri/internal/facts"
)

// kindAgent marks the entry that says an agent's part of two scans was not compared.
const kindAgent = "agent"

// assessed is how one scan covered one agent.
type assessed struct {
	listed bool
	state  facts.State
	homes  []string
}

func coverage(s facts.Scan, agent string) assessed {
	var a assessed
	for _, entry := range s.Agents {
		if entry.Name == agent {
			a.listed, a.state = true, entry.State
		}
	}
	for _, home := range s.Scope.ConfigHomes {
		if home.Agent == agent && home.Assessed {
			a.homes = append(a.homes, home.Path)
		}
	}
	slices.Sort(a.homes)
	return a
}

// comparableAgents removes, from both sides, every agent other than Claude Code that the two
// scans did not assess alike: nothing of it is then added, removed, new or resolved (spec v0.1-8
// FR-014). Claude Code's homes are part of the snapshot's scope already.
func comparableAgents(from, to Side) (Side, Side, []facts.NotCompared) {
	var names []string
	for _, a := range slices.Concat(from.Scan.Agents, to.Scan.Agents) {
		if a.Name != facts.AgentClaudeCode && !slices.Contains(names, a.Name) {
			names = append(names, a.Name)
		}
	}
	var skipped []facts.NotCompared
	for _, name := range names {
		a, b := coverage(from.Scan, name), coverage(to.Scan, name)
		var say bool
		switch {
		// An agent that one scan does not list and the other did not find has nothing to compare.
		case !a.listed && b.state == facts.StateNotFound, !b.listed && a.state == facts.StateNotFound:
		case !a.listed || !b.listed || a.state == facts.StateUnknown || b.state == facts.StateUnknown:
			say = true
		case a.state == facts.StatePresent && b.state == facts.StatePresent && !slices.Equal(a.homes, b.homes):
			say = true
		default:
			continue
		}
		from.Scan, to.Scan = without(from.Scan, name), without(to.Scan, name)
		if say {
			skipped = append(skipped, facts.NotCompared{
				FactID: kindAgent + ":" + name, Kind: kindAgent, Subject: facts.AgentName(name), Reason: facts.NotComparedAgent,
			})
		}
	}
	return from, to, skipped
}

// without drops an agent's contexts with their facts and findings.
func without(s facts.Scan, agent string) facts.Scan {
	gone := map[string]bool{}
	var contexts []facts.Context
	for _, c := range s.Contexts {
		if c.Agent == agent {
			gone[c.ID] = true
			continue
		}
		contexts = append(contexts, c)
	}
	s.Contexts = contexts
	s.Facts = slices.DeleteFunc(slices.Clone(s.Facts), func(f facts.Fact) bool { return gone[f.Context] })
	s.Findings = slices.DeleteFunc(slices.Clone(s.Findings), func(f facts.Finding) bool { return gone[f.Context] })
	return s
}

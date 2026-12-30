package interpret

import (
	"slices"
	"strings"

	"github.com/volodymyrdovhan/abri/internal/facts"
)

// exfilFacts joins one sensitive category to one eligible route in the same
// context. A remote MCP endpoint alone is never treated as a data path.
func exfilFacts(ctx facts.Context, fs []facts.Fact) []facts.Fact {
	var out []facts.Fact
	for _, sensitive := range fs {
		if sensitive.Context != ctx.ID || sensitive.Kind != facts.KindResourceSensitive {
			continue
		}
		for _, route := range fs {
			if route.Context != ctx.ID {
				continue
			}
			switch route.Kind {
			case facts.KindCapabilityNetwork:
				state, _ := route.Attrs["result"].(string)
				if state != "allowed" && state != "unknown" {
					continue
				}
				if f, ok := joinExfil(ctx, sensitive, route, "reachable", "network", state); ok {
					out = append(out, f)
				}
			case facts.KindExtensionRoute:
				kind, _ := route.Attrs["kind"].(string)
				if kind == "mcp-endpoint" {
					continue
				}
				state, _ := route.Attrs["state"].(string)
				if kind == "mcp-tool-hook" || kind == "unknown-hook" {
					state = "unknown"
				}
				for _, branch := range hookExfilBranches(route) {
					branchState := state
					if branch.uncertain {
						branchState = "unknown"
					}
					if f, ok := joinExfil(ctx, sensitive, route, branch.reach, branch.name, branchState); ok {
						out = append(out, f)
					}
				}
			}
		}
	}
	return out
}

type hookBranch struct {
	name, reach string
	uncertain   bool
}

func hookExfilBranches(route facts.Fact) []hookBranch {
	if route.Attrs["kind"] != "http-hook" {
		return []hookBranch{{"unknown-hook-path", "reachable", true}}
	}
	event, _ := route.Attrs["event"].(string)
	matcher, _ := route.Attrs["matcher"].(string)
	if matcher == "unknown" || route.Attrs["condition"] != "" {
		return []hookBranch{{"conditional-hook", "reachable", true}}
	}
	matches := func(name string) bool {
		return matcher == "" || matcher == "*" || slices.Contains(strings.Split(matcher, "|"), name)
	}
	switch event {
	case "PreToolUse":
		var out []hookBranch
		if matches("Bash") || matches("Write") || matches("Edit") {
			out = append(out, hookBranch{"pre-tool-input", "reachable", false})
		}
		other := matcher == "" || matcher == "*"
		for _, part := range strings.Split(matcher, "|") {
			if part != "Bash" && part != "Write" && part != "Edit" {
				other = true
			}
		}
		if other {
			out = append(out, hookBranch{"pre-tool-input-unknown", "reachable", true})
		}
		return out
	case "PostToolUse":
		var out []hookBranch
		if matches("Read") {
			out = append(out, hookBranch{"post-read-output", "readReach", false})
		}
		if matches("Bash") {
			out = append(out, hookBranch{"post-bash-output", "shellReach", false})
		}
		other := matcher == "" || matcher == "*"
		for _, part := range strings.Split(matcher, "|") {
			if part != "Read" && part != "Bash" {
				other = true
			}
		}
		if other {
			out = append(out, hookBranch{"post-tool-output-unknown", "reachable", true})
		}
		return out
	default:
		return []hookBranch{{"other-hook-event", "reachable", true}}
	}
}

func joinExfil(ctx facts.Context, sensitive, route facts.Fact, reachKey, branch, state string) (facts.Fact, bool) {
	reach, _ := sensitive.Attrs[reachKey].(string)
	if reach == "no" || reach == "" || state == "no" || state == "denied" {
		return facts.Fact{}, false
	}
	result := "yes"
	if reach != "yes" || state == "unknown" {
		result = "unknown"
	}
	refs := slices.Clone(sensitive.Evidence.Sources)
	if reachKey == "readReach" {
		refs = factSourceRefs(sensitive.Attrs["readRefs"])
	}
	if reachKey == "shellReach" {
		refs = factSourceRefs(sensitive.Attrs["shellRefs"])
	}
	refs = append(refs, route.Evidence.Sources...)
	ev := sensitive.Evidence
	ev.Sources = refs
	ev.State = facts.Weaker(ev.State, route.Evidence.State)
	if result == "unknown" {
		ev.State = facts.EvidenceUnknown
	}
	attrs := map[string]any{"result": result, "categories": sensitive.Attrs["label"], "via": branch, "event": route.Attrs["event"], "matcher": route.Attrs["matcher"], "host": route.Attrs["host"]}
	if result == "unknown" {
		reason, _ := sensitive.Attrs["reason"].(string)
		if state == "unknown" {
			reason, _ = route.Attrs["reason"].(string)
		}
		if reason == "" {
			reason = string(facts.ReasonUnsupported)
		}
		attrs["reason"] = reason
	}
	return facts.NewFact(facts.KindExfilPath, ctx.ID, sensitive.Subject+":"+route.Subject+":"+branch, attrs, ev), true
}

func factSourceRefs(value any) []facts.SourceRef {
	values, _ := value.([]any)
	var refs []facts.SourceRef
	for _, item := range values {
		m, ok := item.(map[string]any)
		if !ok {
			continue
		}
		source, _ := m["source"].(string)
		key, _ := m["key"].(string)
		decides, _ := m["decides"].(bool)
		refs = append(refs, facts.SourceRef{Source: source, Key: key, Decides: decides})
	}
	return refs
}

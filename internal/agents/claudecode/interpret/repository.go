package interpret

import "github.com/volodymyrdovhan/abri/internal/facts"

// repositoryFacts joins one subject's activation and recorded trust within its
// own context; no unrelated subject can supply evidence to the finding.
func repositoryFacts(ctx facts.Context, input []facts.Fact) []facts.Fact {
	if ctx.Project == "" || ctx.Session != facts.SessionHeadless {
		return nil
	}
	var out []facts.Fact
	for _, f := range input {
		if f.Context != ctx.ID || f.Kind != facts.KindHook && f.Kind != facts.KindMCPServer {
			continue
		}
		origin := "no"
		if f.Kind == facts.KindHook {
			origin, _ = f.Attrs["repositoryOrigin"].(string)
		}
		if f.Kind == facts.KindMCPServer && f.Attrs["scope"] == facts.ScopeProject {
			origin = "yes"
		}
		if origin == "no" {
			continue
		}
		applies, _ := f.Attrs["applies"].(string)
		if applies == "no" {
			continue
		}
		trusted, _ := f.Attrs["trustAtProjectRoot"].(bool)
		if trusted {
			continue
		}
		result := "yes"
		reason := facts.Reason("")
		if applies != "yes" || origin != "yes" || f.Attrs["recordedTrust"] == "unknown" {
			result = "unknown"
			if r, ok := f.Attrs["reason"].(string); ok {
				reason = facts.Reason(r)
			}
			if reason == "" && origin == "unknown" {
				reason = facts.ReasonLocalTrackingUnknown
			}
			if reason == "" {
				reason = facts.ReasonUnsupported
			}
		}
		attrs := map[string]any{"result": result, "source": f.Attrs["source"], "kind": f.Kind, "approval": f.Attrs["approval"], "label": itemLabel(f)}
		if reason != "" {
			attrs["reason"] = string(reason)
		}
		ev := f.Evidence
		if result == "unknown" {
			ev.State = facts.EvidenceUnknown
		}
		out = append(out, facts.NewFact(facts.KindRepositoryEntry, ctx.ID, f.Subject, attrs, ev))
	}
	return out
}

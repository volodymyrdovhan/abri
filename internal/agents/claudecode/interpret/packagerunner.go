package interpret

import (
	"github.com/volodymyrdovhan/abri/internal/agents/reduce"
	"github.com/volodymyrdovhan/abri/internal/facts"
)

type packageResult struct {
	recognised            bool
	result, launcher, pkg string
}

func fromRunner(r reduce.PackageResult) packageResult {
	return packageResult{recognised: r.Recognised, result: r.Result, launcher: r.Launcher, pkg: r.Pkg}
}

func hookPackageRunner(command string, args, supported []string) packageResult {
	return fromRunner(reduce.HookPackageRunner(command, args, supported))
}

func packageRunner(command string, args, supported []string) packageResult {
	return fromRunner(reduce.PackageRunner(command, args, supported))
}

func supplyFact(ctx facts.Context, parent facts.Fact, r packageResult) (facts.Fact, bool) {
	if !r.recognised {
		return facts.Fact{}, false
	}
	result := r.result
	if parent.Attrs["applies"] == "no" {
		result = "no"
	} else if parent.Attrs["applies"] == "unknown" && result == "yes" {
		result = "unknown"
	}
	attrs := map[string]any{"result": result, "launcher": r.launcher, "package": r.pkg, "source": parent.Attrs["source"]}
	ev := parent.Evidence
	if result == "unknown" {
		ev.State = facts.EvidenceUnknown
		attrs["reason"] = string(facts.ReasonUnsupported)
	}
	return facts.NewFact(facts.KindPackageRunner, ctx.ID, parent.Subject, attrs, ev), true
}

func supplyFacts(ctx facts.Context, parents []facts.Fact) []facts.Fact {
	var out []facts.Fact
	for _, parent := range parents {
		result, ok := parent.Attrs["runnerResult"].(string)
		if !ok {
			continue
		}
		launcher, _ := parent.Attrs["launcher"].(string)
		pkg, _ := parent.Attrs["package"].(string)
		if f, ok := supplyFact(ctx, parent, packageResult{recognised: true, result: result, launcher: launcher, pkg: pkg}); ok {
			out = append(out, f)
		}
	}
	return out
}

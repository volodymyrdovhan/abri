package interpret

import (
	"github.com/volodymyrdovhan/abri/internal/facts"
)

// Capabilities an extension's configuration shows (spec FR-6B08).
const (
	capStartsProgram   = "starts-program"
	capRemoteEndpoint  = "remote-endpoint"
	capRunsCommand     = "runs-command"
	capSendsHTTP       = "sends-http"
	capPreApprovesTool = "pre-approves-tools"
	capRunsShell       = "runs-shell"
)

// capabilityWords says in plain words what an extension with the capability can do. It claims what
// the configuration shows: a type, a transport, a grant. It says nothing about what the extension
// reached or what the person has read.
var capabilityWords = map[string]string{
	capStartsProgram:   "starts a program on this computer when it connects",
	capRemoteEndpoint:  "connects to a remote endpoint",
	capRunsCommand:     "runs a command when its event happens",
	capSendsHTTP:       "sends its event, with the tool input, to a web address",
	capPreApprovesTool: "pre-approves tools without asking while it runs",
	capRunsShell:       "runs shell commands when it is invoked",
}

// loadKey identifies an instruction file among the facts of one context.
func loadKey(kind, origin, path string) string {
	return kind + "\x00" + origin + "\x00" + path
}

// capabilityFacts derives the extension.capability facts of one context from the extension facts it
// already holds: one per extension and capability that the configuration shows. An extension that
// does not apply is left out. A capability whose applicability could not be decided is kept as
// unknown: a label is not an identity (two hooks of different files can share one), so an undecided
// extension is never hidden behind a decided one (spec FR-6B08, amended). The label names the
// extension and holds no command, URL or header.
func capabilityFacts(ctx facts.Context, own []facts.Fact) []facts.Fact {
	// loads is whether each instruction file loads, for the grant of a skill the person owns.
	type load struct{ applies, reason string }
	loads := map[string]load{}
	for _, p := range own {
		if p.Kind == facts.KindInstruction {
			kind, _ := p.Attrs["kind"].(string)
			origin, _ := p.Attrs["origin"].(string)
			path, _ := p.Attrs["path"].(string)
			applies, _ := p.Attrs["applies"].(string)
			reason, _ := p.Attrs["reason"].(string)
			loads[loadKey(kind, origin, path)] = load{applies, reason}
		}
	}
	var found []facts.Fact
	add := func(parent facts.Fact, kind, extension, capability, applies, reason string) {
		if applies == "no" || capability == "" {
			return
		}
		if applies != "yes" {
			applies = "unknown"
		}
		attrs := map[string]any{
			"extension": extension, "extensionKind": kind, "capability": capability,
			"capabilityText": capabilityWords[capability], "applies": applies,
		}
		state := facts.EvidenceConfigured
		if applies == "unknown" {
			state = facts.EvidenceUnknown
			if reason == "" {
				reason = string(facts.ReasonApplicabilityUnknown)
			}
			attrs["reason"] = reason
		}
		ev := parent.Evidence
		ev.State = state
		ev.Method = facts.MethodDerived
		ev.Sources = append([]facts.SourceRef(nil), parent.Evidence.Sources...)
		f := facts.NewFact(facts.KindExtensionCapability, ctx.ID, parent.Kind+":"+parent.Subject+":"+capability, attrs, ev)
		found = append(found, f)
	}
	for _, p := range own {
		applies, _ := p.Attrs["applies"].(string)
		reason, _ := p.Attrs["reason"].(string)
		switch p.Kind {
		case facts.KindMCPServer:
			capability := ""
			switch p.Attrs["transport"] {
			case "stdio":
				capability = capStartsProgram
			case "http", "sse", "ws":
				capability = capRemoteEndpoint
			}
			add(p, "MCP server", itemLabel(p), capability, applies, reason)
		case facts.KindHook:
			capability := ""
			switch p.Attrs["type"] {
			case "command":
				capability = capRunsCommand
			case "http":
				capability = capSendsHTTP
			}
			add(p, "hook", itemLabel(p), capability, applies, reason)
		case facts.KindInstructionTools, facts.KindInstructionShell:
			result, _ := p.Attrs["result"].(string)
			kind, _ := p.Attrs["kind"].(string)
			path, _ := p.Attrs["path"].(string)
			capability := capPreApprovesTool
			if p.Kind == facts.KindInstructionShell {
				capability = capRunsShell
			}
			// The tools fact reports only a grant a repository makes to itself and records the person's
			// own skills as "no"; the capability is the grant itself, wherever it comes from, unless
			// something stops it (a managed lock) or the file does not load (then its own applicability).
			if _, stopped := p.Attrs["because"]; p.Kind == facts.KindInstructionTools && result == "no" && !stopped && p.Attrs["repository"] == false {
				origin, _ := p.Attrs["origin"].(string)
				l := loads[loadKey(kind, origin, path)]
				result, reason = l.applies, l.reason
				if result == appliesConditional {
					// A skill or command loads when it is invoked, which is when its grant applies.
					result = "yes"
				}
			}
			add(p, kind, clip(kind+" "+path), capability, result, reason)
		}
	}
	return found
}

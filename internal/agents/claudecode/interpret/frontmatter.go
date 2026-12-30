package interpret

import (
	"slices"
	"strconv"

	"github.com/volodymyrdovhan/abri/internal/agents/claudecode"
	"github.com/volodymyrdovhan/abri/internal/facts"
)

// The limits Claude Code puts on the hooks of one source of skills from 2.1.304: at most 1,024
// hooks, whose matchers total at most 16,384 characters (research C78).
const (
	skillSourceHookLimit    = 1024
	skillSourceMatcherLimit = 16384
)

// frontmatterSource is one skill, command or agent file whose frontmatter declares hooks or
// servers, with the plugin it belongs to, if any.
type frontmatterSource struct {
	inst claudecode.Instruction
	st   *pluginState
}

// serverReference is a server an agent names without defining it.
type serverReference struct {
	inst claudecode.Instruction
	ref  claudecode.MCPReference
	// d is whether the agent that names the server loads.
	d decision
}

// frontmatterResult is what one context takes from frontmatter: hook and server facts, which join
// the context's extensions before credentials, runners, routes and exfiltration are derived, and the
// references to servers it names, resolved once the context's servers are known.
type frontmatterResult struct {
	hooks, servers []facts.Fact
	references     []serverReference
}

// frontmatterGroup is the source of skills a file counts against: the project and its parents, the
// user's skills folder, the managed directory, or one plugin (research C78).
func frontmatterGroup(inst claudecode.Instruction, st *pluginState) string {
	switch inst.Origin {
	case claudecode.OriginProject, claudecode.OriginParent, claudecode.OriginLocal:
		return "project"
	case claudecode.OriginManaged:
		return "managed"
	case claudecode.OriginPlugin:
		if st != nil {
			// By the record, not its protected id: two ids that reduce to one label are not one source.
			return "plugin:" + strconv.Itoa(st.rec.Position)
		}
		return "plugin:" + inst.Plugin
	}
	return "user"
}

// overHookLimit finds the sources of skills that declare more hooks, or more matcher characters,
// than Claude Code registers. Which hooks it does register then depends on the order skills are
// invoked, so none of that source's hooks is known. Before 2.1.304 there is no limit; with the
// version unknown the limit may apply, and a source over it is unknown.
func (in interpreter) overHookLimit(sources []frontmatterSource) map[string]bool {
	known, ge304 := versionAtLeast(in.opt.Version, "2.1.304")
	if known && !ge304 {
		return nil
	}
	type totals struct{ hooks, chars int }
	sums := map[string]totals{}
	for _, s := range sources {
		if s.inst.Kind != claudecode.InstructionSkill && s.inst.Kind != claudecode.InstructionCommand {
			continue
		}
		t := sums[frontmatterGroup(s.inst, s.st)]
		t.hooks += s.inst.Frontmatter.HookCount
		t.chars += s.inst.Frontmatter.MatcherChars
		sums[frontmatterGroup(s.inst, s.st)] = t
	}
	over := map[string]bool{}
	for group, t := range sums {
		if t.hooks > skillSourceHookLimit || t.chars > skillSourceMatcherLimit {
			over[group] = true
		}
	}
	return over
}

// managedHooksOnly reports whether allowManagedHooksOnly is set in the managed settings, or cannot
// be read.
func managedHooksOnly(m claudecode.Managed) (set, unknown bool) {
	if m.MCPAdminReason != "" {
		unknown = true
	}
	for _, doc := range managedHookDocuments(m) {
		v := doc.ManagedHooksOnly
		switch v.State {
		case facts.StateUnknown:
			unknown = true
		case facts.StatePresent:
			set = set || v.Bool
		case facts.StateNotFound:
		}
	}
	return set, unknown
}

// frontmatterExtensions builds the hook and server facts of the skills, commands and agents that
// apply in a context (spec FR-3C06). A project's skill or command follows the rule for hooks in
// settings files; a project agent's hooks and inline servers need the exact folder trusted, which
// trust resolution already looks up by repository root, and never apply in a claude -p run; user and
// managed agents are exempt. A plugin's skill follows the plugin, and a plugin agent's hooks and
// servers are ignored by Claude Code, so none is read for it. Under allowManagedHooksOnly an agent's
// frontmatter hooks are blocked (documented); a skill's or command's are not mentioned, so they are
// unknown.
func (in interpreter) frontmatterExtensions(ctx facts.Context, h claudecode.Home, p *claudecode.Project, ls []layer, trust *claudecode.Trust, plug pluginResult) frontmatterResult {
	var sources []frontmatterSource
	collect := func(list []claudecode.Instruction, st *pluginState) {
		for _, inst := range list {
			fm := inst.Frontmatter
			if inst.Location || inst.Kind == claudecode.InstructionRule {
				continue
			}
			if fm.Hooks.State == facts.StateNotFound && fm.Servers.State == facts.StateNotFound && len(fm.References) == 0 {
				continue
			}
			sources = append(sources, frontmatterSource{inst: inst, st: st})
		}
	}
	collect(h.Managed.Instructions, nil)
	collect(h.Instructions, nil)
	if p != nil {
		collect(p.Instructions, nil)
	}
	for i := range plug.states {
		collect(plug.states[i].rec.Instructions, &plug.states[i])
	}
	var out frontmatterResult
	if len(sources) == 0 {
		return out
	}
	env := in.newInstructionEnv(ls, p)
	over := in.overHookLimit(sources)
	hooksOnly, hooksOnlyUnknown := managedHooksOnly(h.Managed)
	for _, src := range sources {
		inst := src.inst
		d := in.decide(env, inst)
		if src.st != nil {
			d = overlayPlugin(d, *src.st)
		}
		restrict := func(fs []facts.Fact) []facts.Fact {
			for i := range fs {
				fs[i] = in.frontmatterOverlay(ctx, fs[i], inst, d, trust, src.st)
				if over[frontmatterGroup(inst, src.st)] && fs[i].Kind == facts.KindHook {
					fs[i] = weaken(fs[i], appliesUnknown, facts.ReasonHookLimit)
				}
				if fs[i].Kind == facts.KindHook && (hooksOnly || hooksOnlyUnknown) && (inst.Kind != claudecode.InstructionAgent || inst.Origin == claudecode.OriginManaged) {
					fs[i] = weaken(fs[i], appliesUnknown, facts.ReasonNoDocumentedBasis)
				}
			}
			if src.st == nil && inst.Origin != claudecode.OriginManaged {
				fs = env.strict.restrict(fs)
			}
			return fs
		}
		if inst.Frontmatter.Hooks.State != facts.StateNotFound {
			out.hooks = append(out.hooks, restrict(in.frontmatterHookFacts(ctx, h, ls, trust, inst, src.st))...)
		}
		if inst.Frontmatter.Servers.State != facts.StateNotFound {
			servers := inst.Frontmatter.Servers
			if servers.Source == "" {
				// A file whose front matter was refused has no servers to name, and the unknown
				// result still points at the file.
				servers.Source, servers.Scope, servers.Key = inst.Source, facts.ScopeFrontmatter, "mcpServers"
			}
			out.servers = append(out.servers, restrict(in.mcpSourceFacts(ctx, servers, claudecode.ProjectMCPState{}, ls, trust, h.Managed))...)
		}
		for _, ref := range inst.Frontmatter.References {
			out.references = append(out.references, serverReference{inst: inst, ref: ref, d: d})
		}
	}
	return out
}

// frontmatterHookFacts assesses one file's hooks with the code that assesses settings hooks, as a
// layer of its own. Hooks in an agent's frontmatter are blocked by allowManagedHooksOnly, as the
// documentation says; those of a skill or command are not covered by it, so that block is skipped
// here and they are made unknown by the caller.
func (in interpreter) frontmatterHookFacts(ctx facts.Context, h claudecode.Home, ls []layer, trust *claudecode.Trust, inst claudecode.Instruction, st *pluginState) []facts.Fact {
	s := claudecode.Settings{Source: inst.Source, Scope: facts.ScopeFrontmatter, State: facts.StatePresent, Hooks: inst.Frontmatter.Hooks}
	l := layer{s: s}
	switch inst.Origin {
	case claudecode.OriginProject, claudecode.OriginParent, claudecode.OriginLocal:
		l.project = true
	case claudecode.OriginPlugin:
		l.exemptHooks = st != nil && st.managedForce
	}
	if inst.Origin != claudecode.OriginPlugin && (inst.Kind != claudecode.InstructionAgent || inst.Origin == claudecode.OriginManaged) {
		l.exemptHooks = true
	}
	return in.hookFacts(ctx, append([]layer{l}, stripHooks(ls)...), trust, h.Managed)
}

// appliesRank orders applicability from the least to the most that it claims.
func appliesRank(applies string) int {
	switch applies {
	case appliesNever:
		return 0
	case appliesUnknown:
		return 1
	}
	return 2
}

// weaken lowers a fact's applicability, never raising it: a fact that does not apply stays so, and
// one that applies becomes unknown or no. The attributes that follow from it stay consistent.
func weaken(f facts.Fact, applies string, reason facts.Reason) facts.Fact {
	current, _ := f.Attrs["applies"].(string)
	if appliesRank(applies) >= appliesRank(current) {
		return f
	}
	f.Attrs["applies"] = applies
	if applies == appliesNever {
		delete(f.Attrs, "reason")
	} else {
		f.Attrs["reason"] = string(reason)
		f.Evidence.State = facts.EvidenceUnknown
	}
	if f.Kind == facts.KindMCPServer {
		derived := "no"
		if applies == appliesUnknown {
			derived = "unknown"
		}
		f.Attrs["plainHTTP"], f.Attrs["autoApproval"] = derived, derived
	}
	return f
}

// frontmatterOverlay applies what is specific to the file the hook or server came from: whether the
// file itself loads, the trust a project agent needs, and the plugin it belongs to.
func (in interpreter) frontmatterOverlay(ctx facts.Context, f facts.Fact, inst claudecode.Instruction, d decision, trust *claudecode.Trust, st *pluginState) facts.Fact {
	f.Attrs["origin"], f.Attrs["instruction"], f.Attrs["instructionKind"] = inst.Origin, inst.Path, inst.Kind
	switch d.applies {
	case appliesNo:
		f = weaken(f, appliesNever, "")
	case appliesUnknown:
		f = weaken(f, appliesUnknown, d.reason)
	}
	if inst.Kind == claudecode.InstructionAgent && (inst.Origin == claudecode.OriginProject || inst.Origin == claudecode.OriginParent || inst.Origin == claudecode.OriginLocal) {
		switch {
		case ctx.Session == facts.SessionHeadless:
			f = weaken(f, appliesNever, "")
		case inst.Origin != claudecode.OriginProject:
			f = weaken(f, appliesUnknown, facts.ReasonNoDocumentedBasis)
		case trust == nil:
			f = weaken(f, appliesUnknown, facts.ReasonStateFileNotFound)
		case trust.State == claudecode.TrustUnknown:
			f = weaken(f, appliesUnknown, trust.Reason)
		case trust.State == claudecode.NotTrusted:
			f = weaken(f, appliesNever, "")
		case trust.State == claudecode.Trusted:
		}
	}
	if st != nil {
		f = in.pluginOverlay(ctx, f, *st)
	}
	return f
}

// referenceFacts resolves the servers agents name without defining them, against the servers that
// apply in the context after precedence. Exactly one effective server of that name is the match,
// and the reference applies as it does; none is unmatched; more than one, a name that was withheld
// as hash-shaped, or an unreadable source that could hold the name, leave it unknown. A reference
// never creates a route or a credential of its own (spec FR-3C06).
func (in interpreter) referenceFacts(ctx facts.Context, refs []serverReference, servers []facts.Fact) []facts.Fact {
	var out []facts.Fact
	unreadable := slices.ContainsFunc(servers, func(f facts.Fact) bool {
		name, _ := f.Attrs["name"].(string)
		return name == "" && f.Attrs["applies"] == appliesUnknown
	})
	for _, r := range refs {
		if r.d.applies == appliesNo {
			continue
		}
		var matches []facts.Fact
		for _, f := range servers {
			if name, _ := f.Attrs["name"].(string); name == r.ref.Name && f.Attrs["scope"] != facts.ScopeFrontmatter && f.Attrs["applies"] != appliesNever {
				matches = append(matches, f)
			}
		}
		attrs := map[string]any{"name": r.ref.Name, "agent": r.inst.Path, "origin": r.inst.Origin, "applies": appliesUnknown, "result": "unknown"}
		reason := facts.Reason("")
		switch {
		case r.d.applies == appliesUnknown:
			reason = r.d.reason
		case claudecode.Withheld(r.ref.Name):
			reason = facts.ReasonIdentityWithheld
		case len(matches) == 0:
			attrs["result"], reason = "unmatched", facts.ReasonReferenceUnmatched
		case len(matches) > 1 || unreadable:
			reason = facts.ReasonUnsupported
		default:
			attrs["result"], attrs["applies"], attrs["server"] = "matched", matches[0].Attrs["applies"], matches[0].Subject
			if r, ok := matches[0].Attrs["reason"].(string); ok && matches[0].Attrs["applies"] == appliesUnknown {
				reason = facts.Reason(r)
			}
		}
		if reason != "" {
			attrs["reason"] = string(reason)
		}
		state := facts.EvidenceConfigured
		if attrs["applies"] == appliesUnknown {
			state = facts.EvidenceUnknown
		}
		refs := []facts.SourceRef{{Source: r.inst.Source, Key: r.ref.Key, Decides: true}}
		out = append(out, facts.NewFact(facts.KindMCPReference, ctx.ID, "reference:"+r.inst.Source+":"+r.ref.Key, attrs, in.evidence(state, refs, []string{"A named server is looked up among the servers configured in this context; nothing is started."})))
	}
	return out
}

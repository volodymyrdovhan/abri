package interpret

import (
	"fmt"
	"maps"
	"slices"

	"github.com/volodymyrdovhan/abri/internal/agents/claudecode"
	"github.com/volodymyrdovhan/abri/internal/facts"
)

// stripHooks keeps the layers' other keys and drops their hook definitions, so that assessing one
// plugin's hooks emits no fact for a hook the settings hold.
func stripHooks(ls []layer) []layer {
	out := slices.Clone(ls)
	for i := range out {
		out[i].s.Hooks = claudecode.HookSource{State: facts.StateNotFound}
	}
	return out
}

// pluginHookFacts assesses one plugin's hooks with the same code that assesses settings hooks. The
// plugin is a layer of its own: a managed force-enable exempts it from allowManagedHooksOnly, a
// user-enabled plugin is not exempt (accepted S46), and the plugin's own applicability is applied
// afterwards.
func (in interpreter) pluginHookFacts(ctx facts.Context, h claudecode.Home, ls []layer, trust *claudecode.Trust, st pluginState) []facts.Fact {
	var out []facts.Fact
	for _, hs := range st.rec.Hooks {
		s := claudecode.Settings{Source: hs.Source, Scope: facts.ScopePlugin, State: facts.StatePresent, Hooks: hs}
		plugin := layer{s: s, exemptHooks: st.managedForce}
		for _, f := range in.hookFacts(ctx, append([]layer{plugin}, stripHooks(ls)...), trust, h.Managed) {
			out = append(out, in.pluginOverlay(ctx, f, st))
		}
	}
	return out
}

// pluginServerFacts assesses one plugin's MCP servers with the code that assesses other servers.
// A managed exclusive server file may or may not reach plugin servers: that is not established, so
// a server it would exclude is unknown, not excluded.
func (in interpreter) pluginServerFacts(ctx facts.Context, h claudecode.Home, ls []layer, trust *claudecode.Trust, st pluginState, others []claudecode.MCPServer) []facts.Fact {
	var out []facts.Fact
	for _, src := range st.rec.MCP {
		byName := map[string]claudecode.MCPServer{}
		for _, server := range src.Servers {
			byName[server.Name] = server
		}
		for _, f := range in.mcpSourceFacts(ctx, src, claudecode.ProjectMCPState{}, ls, trust, h.Managed) {
			if name, _ := f.Attrs["name"].(string); name != "" {
				f = dedupeServer(f, byName[name], others)
			}
			if h.Managed.MCP.State == facts.StatePresent && f.Attrs["applies"] == "no" && f.Attrs["managedExclusive"] != true {
				f.Attrs["applies"], f.Attrs["reason"] = "unknown", string(facts.ReasonUnsupported)
				f.Evidence.State = facts.EvidenceUnknown
			}
			out = append(out, in.pluginOverlay(ctx, f, st))
		}
	}
	return out
}

// pluginOverlay applies the plugin's own applicability to one of its extension facts and records
// the plugin as the origin: a disabled plugin's hook does not run, and one whose applicability is
// unknown is unknown. The subject carries the record's position so records that share an
// installation keep distinct facts.
func (in interpreter) pluginOverlay(ctx facts.Context, f facts.Fact, st pluginState) facts.Fact {
	rec := st.rec
	f.Attrs["plugin"], f.Attrs["pluginName"], f.Attrs["pluginScope"] = rec.ID, rec.Name, rec.Scope
	f.Attrs["origin"] = "plugin"
	for _, key := range []string{"package", "launcher"} {
		if v, ok := f.Attrs[key].(string); ok {
			f.Attrs[key] = claudecode.ProtectIdentity(v)
		}
	}
	if f.Kind == facts.KindHook {
		origin := "no"
		if rec.Scope == "project" || rec.Scope == "local" {
			// A repository's plugin needs the trust check before it applies, and whether the headless
			// session skips it is not established: a repository origin is never asserted (spec B62).
			origin = "unknown"
		}
		f.Attrs["repositoryOrigin"] = origin
	}
	switch applies, _ := f.Attrs["applies"].(string); {
	case applies == "no":
	case st.applies == "no":
		f.Attrs["applies"] = "no"
		delete(f.Attrs, "reason")
		in.settleDerived(f)
	case st.applies == "unknown" || applies == "unknown":
		f.Attrs["applies"] = "unknown"
		if st.applies == "unknown" {
			f.Attrs["reason"] = string(st.reason)
		}
		in.settleDerived(f)
		f.Evidence.State = facts.EvidenceUnknown
	}
	f.Evidence.Sources = append(f.Evidence.Sources, st.refs...)
	f.Subject = fmt.Sprintf("plugin:%d:%s", rec.Position, f.Subject)
	f.ID = facts.ShortID(f.Kind, ctx.ID, f.Subject)
	return f
}

// settleDerived keeps the attributes that follow from applicability consistent with it.
func (in interpreter) settleDerived(f facts.Fact) {
	if f.Kind != facts.KindMCPServer {
		return
	}
	switch f.Attrs["applies"] {
	case "no":
		f.Attrs["plainHTTP"], f.Attrs["autoApproval"] = "no", "no"
	case "unknown":
		if f.Attrs["plainHTTP"] == "yes" {
			f.Attrs["plainHTTP"] = "unknown"
		}
	}
}

// sameServer says whether two reduced server definitions are provably the same server ("yes"),
// provably different ("no") or cannot be told apart ("unknown"). Servers are compared by endpoint
// or launch command, not by name: the user and project name hierarchy does not apply between a
// plugin and another source (spec FR-3B04). The reduction drops a URL's path and any credential in
// a command, so the same authority, or the same command with a credential, is not enough.
func sameServer(a, b claudecode.MCPServer) string {
	if a.Transport != b.Transport || a.Transport == "" {
		return "no"
	}
	if a.State == facts.StateUnknown || b.State == facts.StateUnknown {
		return "unknown"
	}
	if a.Transport == "stdio" {
		switch {
		case a.Command == "" || b.Command == "":
			return "unknown"
		case a.Command != b.Command || !slices.Equal(a.Args, b.Args):
			return "no"
		case len(a.Credentials) > 0 || len(b.Credentials) > 0 || a.ExpansionOutsideEnv || b.ExpansionOutsideEnv:
			return "unknown"
		}
		return "yes"
	}
	if a.Endpoint.State != facts.StatePresent || b.Endpoint.State != facts.StatePresent {
		return "unknown"
	}
	if a.Endpoint.Host != b.Endpoint.Host || a.Endpoint.Port != b.Endpoint.Port || a.Endpoint.Scheme != b.Endpoint.Scheme {
		return "no"
	}
	return "unknown"
}

// dedupeServer settles one plugin server fact against the servers configured elsewhere in the
// context. A server provably the same as another is not an additional one; one that may be is
// unknown, never merged.
func dedupeServer(f facts.Fact, server claudecode.MCPServer, others []claudecode.MCPServer) facts.Fact {
	if f.Attrs["applies"] == "no" {
		return f
	}
	for _, o := range others {
		switch sameServer(server, o) {
		case "yes":
			f.Attrs["applies"], f.Attrs["precedence"] = "no", "duplicate"
			delete(f.Attrs, "reason")
			f.Attrs["plainHTTP"], f.Attrs["autoApproval"] = "no", "no"
			return f
		case "unknown":
			f.Attrs["applies"], f.Attrs["reason"] = "unknown", string(facts.ReasonEndpointUnproven)
			if f.Attrs["plainHTTP"] == "yes" {
				f.Attrs["plainHTTP"] = "unknown"
			}
			f.Evidence.State = facts.EvidenceUnknown
		}
	}
	return f
}

// strictCustomisation is what an observed managed strictPluginOnlyCustomization does to settings
// hooks and servers: no introduction boundary is established in the verified range, so a relevant
// value makes the affected subjects unknown, not blocked. Entries from managed policy and built-in
// entries are exempt as documented; the exemption is not a claim that the policy is effective.
type strictCustomisation struct {
	hooks, servers bool
	// instructions says which kinds of instruction file (skill, agent, command) the lock may
	// restrict, so a source of that kind outside plugins and managed policy is unknown.
	instructions map[string]bool
	refs         []facts.SourceRef
}

// knownCustomisationKinds are the kinds Abri can tell apart; a listed kind it does not know could be
// either, so it makes both relevant.
var knownCustomisationKinds = []string{"skills", "agents", "hooks", "mcp", "commands"}

func strictPolicy(ls []layer) strictCustomisation {
	var out strictCustomisation
	for _, l := range ls {
		if !l.managed || l.s.State == facts.StateUnknown {
			continue
		}
		v := l.s.Plugins.StrictCustomisation
		if v.State != facts.StatePresent && v.State != facts.StateUnknown {
			continue
		}
		if v.State == facts.StatePresent && !v.Bool {
			continue
		}
		hooks, servers := true, true
		instructions := map[string]bool{claudecode.InstructionSkill: true, claudecode.InstructionAgent: true, claudecode.InstructionCommand: true}
		if items := l.s.Plugins.StrictKinds.Items; v.State == facts.StatePresent && len(items) > 0 {
			hooks, servers = slices.Contains(items, "hooks"), slices.Contains(items, "mcp")
			instructions = map[string]bool{
				claudecode.InstructionSkill:   slices.Contains(items, "skills"),
				claudecode.InstructionAgent:   slices.Contains(items, "agents"),
				claudecode.InstructionCommand: slices.Contains(items, "commands"),
			}
			if slices.ContainsFunc(items, func(k string) bool { return !slices.Contains(knownCustomisationKinds, k) }) {
				hooks, servers = true, true
				for kind := range instructions {
					instructions[kind] = true
				}
			}
		}
		if hooks || servers || slices.Contains(slices.Collect(maps.Values(instructions)), true) {
			out.hooks, out.servers = out.hooks || hooks, out.servers || servers
			if out.instructions == nil {
				out.instructions = map[string]bool{}
			}
			for kind, on := range instructions {
				out.instructions[kind] = out.instructions[kind] || on
			}
			out.refs = append(out.refs, facts.SourceRef{Source: l.s.Source, Key: "strictPluginOnlyCustomization", Decides: true})
		}
	}
	return out
}

// restrict makes the unmanaged settings facts of the affected kind unknown.
func (p strictCustomisation) restrict(fs []facts.Fact) []facts.Fact {
	for _, f := range fs {
		affected := f.Kind == facts.KindHook && p.hooks || f.Kind == facts.KindMCPServer && p.servers
		managed := f.Attrs["scope"] == facts.ScopeManaged || f.Attrs["scope"] == facts.ScopeManagedRemote ||
			f.Attrs["managedProvided"] == true || f.Attrs["managedExclusive"] == true
		if !affected || managed || f.Attrs["applies"] != "yes" {
			continue
		}
		f.Attrs["applies"], f.Attrs["reason"] = "unknown", string(facts.ReasonPluginPolicyUnproven)
		if f.Kind == facts.KindMCPServer {
			f.Attrs["plainHTTP"], f.Attrs["autoApproval"] = "unknown", "unknown"
		}
		f.Evidence.State = facts.EvidenceUnknown
		f.Evidence.Sources = append(f.Evidence.Sources, p.refs...)
	}
	return fs
}

// serversOf lists the servers of several sources.
func serversOf(sources ...claudecode.MCPSource) []claudecode.MCPServer {
	var out []claudecode.MCPServer
	for _, s := range sources {
		out = append(out, s.Servers...)
	}
	return out
}

// pluginOptionFacts are the credential facts of a plugin's options (spec FR-3B05): a declared
// default, and a stored value in the settings. An option counts when its name is credential-like or
// its manifest declares it sensitive, whatever its name. A non-empty literal is a possible
// credential; a reference or an empty value is not; a form or declaration that cannot be decided is
// unknown. An absent stored value yields no fact and the secure store is never read.
func (in interpreter) pluginOptionFacts(ctx facts.Context, ls []layer, trust *claudecode.Trust, st pluginState) []facts.Fact {
	rec := st.rec
	declared := map[string]claudecode.PluginOption{}
	for _, o := range rec.Options {
		if !claudecode.Withheld(o.Name) {
			declared[o.Name] = o
		}
	}
	sensitive := func(o claudecode.PluginOption, ok bool) bool {
		return ok && o.Sensitive.State == facts.StatePresent && o.Sensitive.Bool
	}
	undecided := func(o claudecode.PluginOption, ok bool) bool { return ok && o.Sensitive.State == facts.StateUnknown }
	declaresSensitive := false
	for _, o := range rec.Options {
		declaresSensitive = declaresSensitive || sensitive(o, true) || undecided(o, true)
	}
	parent := fmt.Sprintf("plugin-option:%d", rec.Position)
	var out []facts.Fact
	for i, o := range rec.Options {
		if o.Default == "" || !sensitive(o, true) && !o.CredentialNamed && !undecided(o, true) {
			continue
		}
		form := o.Default
		if undecided(o, true) && !o.CredentialNamed {
			form = claudecode.FormUnknown
		}
		e := claudecode.EnvEntry{Name: o.Name, Form: form, CredentialNamed: true, Key: o.Key + ".default"}
		out = append(out, in.credentialFact(ctx, rec.Manifest.Source, o.Key, e, i, parent+":default"))
	}
	for _, l := range ls {
		if l.s.Plugins.ConfigsState == facts.StateUnknown && declaresSensitive {
			e := claudecode.EnvEntry{Name: "pluginConfigs", Form: claudecode.FormUnknown, CredentialNamed: true, Key: "pluginConfigs"}
			out = append(out, in.credentialFact(ctx, l.s.Source, "pluginConfigs", e, 0, parent+":stored"))
		}
		if l.s.Plugins.ConfigsState != facts.StatePresent {
			continue
		}
		plc := placement(l, ctx.Session, trust)
		if plc.place == placeNever || plc.place == placeWaiting {
			continue
		}
		for i, cfg := range l.s.Plugins.Configs {
			if cfg.Plugin != rec.ID {
				continue
			}
			// A withheld plugin id or option name cannot be matched to a declaration: when the plugin
			// declares a sensitive option, a stored value under such a label is unknown.
			if (claudecode.Withheld(rec.ID) || claudecode.Withheld(cfg.Name)) && declaresSensitive {
				e := claudecode.EnvEntry{Name: cfg.Name, Form: claudecode.FormUnknown, CredentialNamed: true, Key: cfg.Key}
				out = append(out, in.credentialFact(ctx, l.s.Source, cfg.Key, e, i, parent+":stored"))
				continue
			}
			o, ok := declared[cfg.Name]
			if !sensitive(o, ok) && !cfg.CredentialNamed && !undecided(o, ok) {
				continue
			}
			form := cfg.Form
			if plc.place == placePending || undecided(o, ok) && !cfg.CredentialNamed && form != claudecode.FormEmpty {
				form = claudecode.FormUnknown
			}
			e := claudecode.EnvEntry{Name: cfg.Name, Form: form, CredentialNamed: true, Key: cfg.Key}
			out = append(out, in.credentialFact(ctx, l.s.Source, cfg.Key, e, i, parent+":stored"))
		}
	}
	return out
}

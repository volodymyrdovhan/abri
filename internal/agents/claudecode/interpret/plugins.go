package interpret

import (
	"fmt"
	"slices"
	"strings"

	"github.com/volodymyrdovhan/abri/internal/agents/claudecode"
	"github.com/volodymyrdovhan/abri/internal/facts"
)

// Plugin enablement results.
const (
	enabledYes     = "yes"
	enabledNo      = "no"
	enabledNotSet  = "not-set"
	enabledUnknown = "unknown"
)

// enablement is the result of resolving one plugin id through the layers of a context.
type enablement struct {
	value  string
	reason facts.Reason
	refs   []facts.SourceRef
	// byManaged is true when a managed layer's entry decided the result: a force-enable or
	// force-disable.
	byManaged bool
}

// enablementOf resolves enabledPlugins for one plugin id, highest precedence first: a managed
// true or false decides before any lower scope, and a project entry counts only where the trust
// rules say it applies. An entry whose applicability cannot be decided makes the result unknown,
// and so does an unreadable layer: an undecidable source is never treated as absent (spec FR-3B03).
func (in interpreter) enablementOf(id string, ls []layer, session facts.Session, trust *claudecode.Trust) enablement {
	if strings.Contains(id, claudecode.IdentityPlaceholder) {
		return enablement{value: enabledUnknown, reason: facts.ReasonIdentityWithheld}
	}
	for _, l := range ls {
		key := "enabledPlugins." + id
		if l.s.State == facts.StateUnknown {
			if plc := placement(l, session, trust); plc.place == placeNever || plc.place == placeWaiting {
				continue
			}
			return enablement{value: enabledUnknown, reason: l.s.Reason, refs: []facts.SourceRef{{Source: l.s.Source, Key: "enabledPlugins", Decides: true}}}
		}
		var entry *claudecode.PluginSwitch
		for i := range l.s.Plugins.Enabled {
			if l.s.Plugins.Enabled[i].ID == id {
				entry = &l.s.Plugins.Enabled[i]
			}
		}
		unreadable := l.s.Plugins.EnabledState == facts.StateUnknown
		if entry == nil && !unreadable {
			continue
		}
		plc := placement(l, session, trust)
		switch plc.place {
		case placeNever, placeWaiting:
			continue
		case placePending:
			return enablement{value: enabledUnknown, reason: plc.reason, refs: []facts.SourceRef{{Source: l.s.Source, Key: key, Decides: true}}}
		case placeKnown:
		}
		if unreadable {
			return enablement{value: enabledUnknown, reason: facts.ReasonMalformed, refs: []facts.SourceRef{{Source: l.s.Source, Key: "enabledPlugins", Decides: true}}}
		}
		ref := []facts.SourceRef{{Source: l.s.Source, Key: entry.Key, Decides: true}}
		switch {
		case entry.Value.State != facts.StatePresent:
			return enablement{value: enabledUnknown, reason: facts.ReasonMalformed, refs: ref}
		case entry.Value.Bool:
			return enablement{value: enabledYes, refs: ref, byManaged: l.managed}
		default:
			return enablement{value: enabledNo, refs: ref, byManaged: l.managed}
		}
	}
	return enablement{value: enabledNotSet}
}

// pluginPolicy is what the managed policy keys do to a plugin's applicability. A managed tier that
// could not be read, a marketplace allowlist or blocklist (whose load-time effect has no
// established boundary in the verified range) and a command-source restriction that may reach the
// plugin each make it unknown (spec FR-3B03 policy table).
type pluginPolicy struct {
	unknown bool
	reason  facts.Reason
	refs    []facts.SourceRef
}

func (in interpreter) pluginPolicy(ls []layer, marketplaceKind string) pluginPolicy {
	var out pluginPolicy
	mark := func(l layer, key string, reason facts.Reason) {
		if !out.unknown {
			out.unknown, out.reason = true, reason
		}
		out.refs = append(out.refs, facts.SourceRef{Source: l.s.Source, Key: key, Decides: true})
	}
	for _, l := range ls {
		if !l.managed {
			continue
		}
		if l.s.State == facts.StateUnknown {
			mark(l, "plugin policy", l.s.Reason)
			continue
		}
		p := l.s.Plugins
		set := func(v claudecode.Value) bool { return v.State == facts.StatePresent || v.State == facts.StateUnknown }
		if set(p.StrictKnown) {
			mark(l, "strictKnownMarketplaces", facts.ReasonPluginPolicyUnproven)
		}
		if set(p.Blocked) {
			mark(l, "blockedMarketplaces", facts.ReasonPluginPolicyUnproven)
		}
		if set(p.DisableCommandSources) && marketplaceKind == "command" {
			mark(l, "disableCommandPluginSources", facts.ReasonPluginPolicyUnproven)
		}
	}
	return out
}

// pluginResult is everything one context takes from plugins: the inventory facts, and the hook
// and server facts of the plugins' supported definitions, which join the context's extensions
// before credentials, runners, routes and exfiltration are derived from them.
type pluginResult struct {
	inventory, hooks, servers, credentials []facts.Fact
	// states are the recorded plugins that apply to the context, with their applicability: the
	// instruction files of each follow it.
	states []pluginState
}

// pluginState is one recorded plugin's applicability in a context and the sources behind it.
type pluginState struct {
	rec     claudecode.PluginRecord
	applies string
	reason  facts.Reason
	refs    []facts.SourceRef
	// managedForce is true when a managed enabledPlugins entry force-enabled the plugin.
	managedForce bool
	enabled      string
}

// plugins builds a context's plugin and marketplace inventory facts, covering every recorded
// installation that applies to it, every plugin the settings enable that has no record, and every
// marketplace recorded or declared (spec FR-3B01), and the extension facts of the plugins whose
// definitions are supported (spec FR-3B04).
func (in interpreter) plugins(ctx facts.Context, h claudecode.Home, ls []layer, trust *claudecode.Trust, others []claudecode.MCPServer) pluginResult {
	var out pluginResult
	inv := h.Plugins
	kinds := map[string]string{}
	for _, m := range inv.Marketplaces {
		if !claudecode.Withheld(m.Name) {
			kinds[m.Name] = m.Kind
		}
	}
	recorded := map[string]bool{}
	for _, rec := range inv.Plugins {
		if (rec.Scope == "project" || rec.Scope == "local") && rec.Project != ctx.Project {
			continue
		}
		if !claudecode.Withheld(rec.ID) {
			// A withheld id stands for any plugin: it must not hide a declaration that merely shares it.
			recorded[rec.ID] = true
		}
		st := in.pluginStateOf(ctx, rec, ls, trust, kinds[rec.Marketplace])
		out.states = append(out.states, st)
		out.inventory = append(out.inventory, in.recordedPlugin(ctx, inv, st))
		out.hooks = append(out.hooks, in.pluginHookFacts(ctx, h, ls, trust, st)...)
		out.servers = append(out.servers, in.pluginServerFacts(ctx, h, ls, trust, st, others)...)
		out.credentials = append(out.credentials, in.pluginOptionFacts(ctx, ls, trust, st)...)
		out.inventory = append(out.inventory, in.pluginVersionFacts(ctx, inv, st)...)
		out.inventory = append(out.inventory, in.pluginUpdateFact(ctx, inv, ls, trust, st))
	}
	out.inventory = append(out.inventory, in.declaredPlugins(ctx, inv, recorded, ls, trust)...)
	out.inventory = append(out.inventory, in.marketplaceFacts(ctx, inv, ls, trust)...)
	out.inventory = append(out.inventory, in.marketplaceVersionFacts(ctx, inv)...)
	return out
}

// pluginStateOf decides whether a recorded plugin applies in a context.
func (in interpreter) pluginStateOf(ctx facts.Context, rec claudecode.PluginRecord, ls []layer, trust *claudecode.Trust, kind string) pluginState {
	enabled := in.enablementOf(rec.ID, ls, ctx.Session, trust)
	policy := in.pluginPolicy(ls, kind)
	st := pluginState{rec: rec, applies: "yes", managedForce: enabled.byManaged && enabled.value == enabledYes}
	st.refs = append([]facts.SourceRef{{Source: rec.Source, Key: rec.Key}}, enabled.refs...)
	switch {
	case rec.State == facts.StateUnknown:
		st.applies, st.reason = "unknown", rec.Reason
	case enabled.value == enabledNo, enabled.value == enabledNotSet:
		st.applies = "no"
	case enabled.value == enabledUnknown:
		st.applies, st.reason = "unknown", enabled.reason
	case rec.InstallState == facts.StateNotFound:
		st.applies, st.reason = "unknown", facts.ReasonPluginNotInstalled
	case rec.InstallState == facts.StateUnknown:
		st.applies, st.reason = "unknown", rec.InstallReason
	case policy.unknown:
		st.applies, st.reason = "unknown", policy.reason
		st.refs = append(st.refs, policy.refs...)
	}
	if st.applies == "unknown" {
		st.managedForce = false
	}
	st.enabled = enabled.value
	return st
}

func (in interpreter) recordedPlugin(ctx facts.Context, inv claudecode.PluginInventory, st pluginState) facts.Fact {
	rec := st.rec
	installed := "recorded"
	switch {
	case rec.State == facts.StateUnknown:
		installed = "unknown"
	case rec.InstallState == facts.StateNotFound:
		installed = "missing"
	case rec.InstallState == facts.StateUnknown:
		installed = "unknown"
	}
	attrs := map[string]any{
		"name": rec.Name, "marketplace": rec.Marketplace, "scope": rec.Scope, "project": rec.Project, "plugin": rec.ID,
		"origin": originOf(inv, rec.Marketplace), "enabled": st.enabled, "installed": installed,
		"applies": st.applies, "declared": false, "position": rec.Position, "session": string(ctx.Session),
		"components": componentList(rec),
	}
	if st.reason != "" {
		attrs["reason"] = string(st.reason)
	}
	state := facts.EvidenceConfigured
	if st.applies == "unknown" {
		state = facts.EvidenceUnknown
	}
	ev := in.evidence(state, st.refs, nil)
	ev.Method = facts.MethodFileParse
	return facts.NewFact(facts.KindPlugin, ctx.ID, fmt.Sprintf("plugin:%d:%s", rec.Position, rec.ID), attrs, ev)
}

// componentList is the declared components of a plugin as plain strings, never a body.
func componentList(rec claudecode.PluginRecord) []any {
	out := make([]any, 0, len(rec.Components))
	for _, c := range rec.Components {
		text := c.Kind + " " + c.Name
		if c.State == facts.StateUnknown {
			text += " (unknown: " + string(c.Reason) + ")"
		}
		out = append(out, text)
	}
	return out
}

// originOf says where a plugin's marketplace came from, as the record states it.
func originOf(inv claudecode.PluginInventory, marketplace string) string {
	for _, m := range inv.Marketplaces {
		if m.Name == marketplace && m.State == facts.StatePresent && !claudecode.Withheld(marketplace) {
			if m.Repo == "" {
				return m.Kind
			}
			return m.Kind + " " + m.Repo
		}
	}
	return "unknown"
}

// declaredPlugins covers the plugins the settings enable or disable that no record of the home
// names: they are declared, not recorded, and a cache override leaves them unknown for that reason.
func (in interpreter) declaredPlugins(ctx facts.Context, inv claudecode.PluginInventory, recorded map[string]bool, ls []layer, trust *claudecode.Trust) []facts.Fact {
	var ids []string
	for _, l := range ls {
		for _, e := range l.s.Plugins.Enabled {
			if !recorded[e.ID] && !slices.Contains(ids, e.ID) {
				ids = append(ids, e.ID)
			}
		}
	}
	var out []facts.Fact
	for _, id := range ids {
		enabled := in.enablementOf(id, ls, ctx.Session, trust)
		name, marketplace := splitID(id)
		applies, reason := "unknown", facts.ReasonPluginNotInstalled
		installed := "not-recorded"
		switch {
		case enabled.value == enabledNo, enabled.value == enabledNotSet:
			applies, reason = "no", ""
		case enabled.value == enabledUnknown:
			reason = enabled.reason
		case inv.Override:
			reason, installed = facts.ReasonPluginCacheOverride, "unknown"
		case inv.Installed.State == facts.StateUnknown:
			reason, installed = inv.Installed.Reason, "unknown"
		}
		attrs := map[string]any{
			"name": name, "marketplace": marketplace, "scope": "", "project": ctx.Project, "plugin": id, "origin": originOf(inv, marketplace),
			"enabled": enabled.value, "installed": installed, "applies": applies, "declared": true, "position": -1,
			"session": string(ctx.Session), "components": []any{},
		}
		if reason != "" {
			attrs["reason"] = string(reason)
		}
		state := facts.EvidenceConfigured
		if applies == "unknown" {
			state = facts.EvidenceUnknown
		}
		ev := in.evidence(state, enabled.refs, nil)
		ev.Method = facts.MethodFileParse
		out = append(out, facts.NewFact(facts.KindPlugin, ctx.ID, "declared:"+id, attrs, ev))
	}
	return out
}

// splitID splits name@marketplace at the last @.
func splitID(id string) (string, string) {
	if i := strings.LastIndex(id, "@"); i > 0 {
		return id[:i], id[i+1:]
	}
	return id, ""
}

// marketplaceFacts are the marketplaces recorded for the home and the ones its settings declare.
func (in interpreter) marketplaceFacts(ctx facts.Context, inv claudecode.PluginInventory, ls []layer, trust *claudecode.Trust) []facts.Fact {
	var out []facts.Fact
	for _, m := range inv.Marketplaces {
		refs := []facts.SourceRef{{Source: m.Source, Key: m.Key}}
		out = append(out, in.marketplaceFact(ctx, m, fmt.Sprintf("marketplace:%d:%s", m.Position, m.Name), "recorded", refs))
	}
	if inv.Override || inv.Known.State == facts.StateUnknown {
		reason := inv.Known.Reason
		if inv.Override {
			reason = facts.ReasonPluginCacheOverride
		}
		refs := []facts.SourceRef{{Source: inv.Known.Source, Key: claudecode.KnownMarketplacesFile, Decides: true}}
		attrs := map[string]any{"name": "", "kind": "", "repo": "", "autoUpdate": "unknown", "declared": false, "origin": "recorded", "state": "unknown", "reason": string(reason), "session": string(ctx.Session)}
		out = append(out, facts.NewFact(facts.KindMarketplace, ctx.ID, "marketplace-records", attrs, in.evidence(facts.EvidenceUnknown, refs, nil)))
	}
	for _, l := range ls {
		if l.s.Plugins.MarketplacesState != facts.StatePresent {
			continue
		}
		plc := placement(l, ctx.Session, trust)
		if plc.place == placeNever || plc.place == placeWaiting {
			continue
		}
		for _, m := range l.s.Plugins.Marketplaces {
			refs := []facts.SourceRef{{Source: l.s.Source, Key: m.Key}}
			f := in.marketplaceFact(ctx, m, fmt.Sprintf("declared-marketplace:%s:%d:%s", l.s.Scope, m.Position, m.Name), "settings", refs)
			if plc.place == placePending {
				f.Attrs["state"], f.Attrs["reason"] = "unknown", string(plc.reason)
				f.Evidence.State = facts.EvidenceUnknown
			}
			f.Attrs["scope"] = scopeLabel(l.s.Scope)
			out = append(out, f)
		}
	}
	return out
}

func (in interpreter) marketplaceFact(ctx facts.Context, m claudecode.MarketplaceRecord, subject, origin string, refs []facts.SourceRef) facts.Fact {
	auto := "not-set"
	switch {
	case m.AutoUpdate.State == facts.StateUnknown:
		auto = "unknown"
	case m.AutoUpdate.State == facts.StatePresent && m.AutoUpdate.Bool:
		auto = "on"
	case m.AutoUpdate.State == facts.StatePresent:
		auto = "off"
	}
	attrs := map[string]any{
		"name": m.Name, "kind": m.Kind, "repo": m.Repo, "autoUpdate": auto, "declared": origin == "settings",
		"origin": origin, "state": string(m.State), "session": string(ctx.Session),
	}
	state := facts.EvidenceConfigured
	if m.State == facts.StateUnknown {
		attrs["reason"] = string(m.Reason)
		state = facts.EvidenceUnknown
	}
	ev := in.evidence(state, refs, nil)
	ev.Method = facts.MethodFileParse
	return facts.NewFact(facts.KindMarketplace, ctx.ID, subject, attrs, ev)
}

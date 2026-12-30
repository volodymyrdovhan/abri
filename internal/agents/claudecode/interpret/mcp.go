package interpret

import (
	"slices"
	"strings"

	"github.com/volodymyrdovhan/abri/internal/agents/claudecode"
	"github.com/volodymyrdovhan/abri/internal/facts"
)

// managedMCPServers selects the admin source or merges entries by name.
// It stays independent of the phase 2 interpreter's conservative treatment
// of managedSourcesBehavior=merge.
func (in interpreter) managedMCPServers(m claudecode.Managed) claudecode.MCPSource {
	unknown := func(reason facts.Reason) claudecode.MCPSource {
		return claudecode.MCPSource{State: facts.StateUnknown, Reason: reason, Scope: facts.ScopeManaged}
	}
	if m.MCPAdminReason != "" {
		return unknown(m.MCPAdminReason)
	}
	var supplier *claudecode.Settings
	behaviour := "first-wins"
	for i := range m.MCPAdminDocuments {
		doc := &m.MCPAdminDocuments[i]
		if doc.ManagedBehaviour.State == facts.StateUnknown {
			return unknown(facts.ReasonManagedBehaviourInvalid)
		}
		if doc.ManagedBehaviour.State == facts.StatePresent {
			behaviour = doc.ManagedBehaviour.Text
		}
		if supplier == nil && hasManagedPolicy(*doc) {
			supplier = doc
		}
		if supplier != nil || doc.ManagedBehaviour.State == facts.StatePresent {
			break
		}
	}
	if behaviour != "first-wins" && behaviour != "merge" {
		return unknown(facts.ReasonManagedBehaviourInvalid)
	}
	if supplier == nil {
		for i := range m.MCPAdminDocuments {
			if hasManagedPolicy(m.MCPAdminDocuments[i]) {
				supplier = &m.MCPAdminDocuments[i]
				break
			}
		}
	}
	if supplier == nil {
		return claudecode.MCPSource{State: facts.StateNotFound}
	}
	out := claudecode.MCPSource{State: facts.StateNotFound, Scope: facts.ScopeManaged}
	seen := map[string]bool{}
	for _, doc := range m.MCPAdminDocuments {
		if behaviour == "first-wins" && doc.Scope != supplier.Scope {
			continue
		}
		if doc.MCPServers.State == facts.StateUnknown {
			source := doc.MCPServers
			source.Key = "managedMcpServers"
			return source
		}
		if doc.MCPServers.State != facts.StatePresent {
			continue
		}
		out.State = facts.StatePresent
		for _, server := range doc.MCPServers.Servers {
			if !seen[server.Name] {
				seen[server.Name] = true
				out.Servers = append(out.Servers, server)
			}
		}
	}
	if len(out.Servers) > 0 {
		known, supported := versionAtLeast(in.opt.Version, "2.1.259")
		if !known {
			return unknown(facts.ReasonVersionUnknown)
		}
		if !supported {
			return unknown(facts.ReasonVersionOutsideRange)
		}
	}
	return out
}

func hasManagedPolicy(s claudecode.Settings) bool {
	for key, kind := range s.PolicyKeys {
		if kind != claudecode.KindNull && key != "managedSourcesBehavior" && key != "wslInheritsWindowsSettings" {
			return true
		}
	}
	return false
}

func trustEvidenceKey(trust *claudecode.Trust) string {
	if trust.StateKey == "" {
		return "projects"
	}
	return "projects." + trust.StateKey + ".hasTrustDialogAccepted"
}

func managedMerge(docs []claudecode.Settings) bool {
	for _, doc := range docs {
		if doc.ManagedBehaviour.State == facts.StatePresent {
			return doc.ManagedBehaviour.Text == "merge"
		}
		if doc.ManagedBehaviour.State == facts.StateUnknown || hasManagedPolicy(doc) {
			return false
		}
	}
	return false
}

// mcpPatternMatch returns unknown when a comparison would require discarded data.
func mcpPatternMatch(p claudecode.PolicyPattern, server claudecode.MCPServer) string {
	if p.State != facts.StatePresent {
		return "unknown"
	}
	switch p.Kind {
	case "name":
		if p.Name == server.Name {
			return "yes"
		}
		return "no"
	case "command":
		if server.Transport != "stdio" {
			return "no"
		}
		words := append([]string{server.Command}, server.Args...)
		if strings.Contains(strings.Join(words, "\x00"), "<") {
			return "unknown"
		}
		if p.Command == strings.Join(words, "\x00") {
			return "yes"
		}
		return "no"
	case "url":
		if server.Transport == "stdio" {
			return "no"
		}
		if p.Endpoint.State == "" && p.PathClass == "any" {
			return "yes"
		}
		if server.Endpoint.State != facts.StatePresent || p.Endpoint.State != facts.StatePresent {
			return "unknown"
		}
		if strings.Contains(p.Endpoint.Host, "*") || strings.Contains(p.Endpoint.Port, "*") {
			return "unknown"
		}
		if p.Endpoint.Scheme != server.Endpoint.Scheme || p.Endpoint.Host != server.Endpoint.Host || endpointPort(p.Endpoint) != endpointPort(server.Endpoint) {
			return "no"
		}
		if p.PathClass != "any" {
			return "unknown"
		}
		return "yes"
	default:
		return "unknown"
	}
}

func endpointPort(e claudecode.Endpoint) string {
	if e.Port != "" {
		return e.Port
	}
	switch e.Scheme {
	case "http", "ws":
		return "80"
	case "https", "wss":
		return "443"
	}
	return ""
}

type mcpPolicy struct {
	allow, deny []claudecode.PolicyPattern
	allowSet    bool
	reason      facts.Reason
	refs        []facts.SourceRef
}

// resolveMCPPolicy applies the S59 cross-source lock without treating an
// uninterpreted admin source or unsupported cross-source version as empty.
func (in interpreter) resolveMCPPolicy(m claudecode.Managed, ls []layer) mcpPolicy {
	var out mcpPolicy
	var lock, lockUnknown bool
	for _, doc := range m.MCPAdminDocuments {
		if doc.MCPManagedOnly.State == facts.StatePresent && doc.MCPManagedOnly.Bool {
			lock = true
		}
		if doc.MCPManagedOnly.State == facts.StateUnknown {
			lockUnknown = true
		}
		if doc.MCPManagedOnly.State == facts.StatePresent || doc.MCPManagedOnly.State == facts.StateUnknown {
			out.refs = append(out.refs, facts.SourceRef{Source: doc.Source, Key: "allowManagedMcpServersOnly"})
		}
	}
	if m.MCPAdminReason != "" {
		out.reason = m.MCPAdminReason
	}
	if lockUnknown && !lock && out.reason == "" {
		out.reason = facts.ReasonMalformed
	}
	if lock && len(m.MCPAdminDocuments) > 1 {
		known, newer := versionAtLeast(in.opt.Version, "2.1.273")
		if !known {
			out.reason = facts.ReasonVersionUnknown
		} else if !newer {
			out.reason = facts.ReasonUnsupported
		}
	}
	add := func(doc claudecode.Settings, allow bool) {
		list, key := doc.MCPDenied, "deniedMcpServers"
		if allow {
			list, key = doc.MCPAllowed, "allowedMcpServers"
		}
		if list.State == facts.StateUnknown {
			if out.reason == "" {
				out.reason = list.Reason
			}
			if out.reason == "" {
				out.reason = facts.ReasonMalformed
			}
			return
		}
		if list.State != facts.StatePresent {
			return
		}
		out.refs = append(out.refs, facts.SourceRef{Source: doc.Source, Key: key})
		if allow {
			out.allowSet = true
			out.allow = append(out.allow, list.Items...)
		} else {
			out.deny = append(out.deny, list.Items...)
		}
	}
	for _, doc := range m.MCPAdminDocuments {
		add(doc, false)
	}
	if lock {
		for _, doc := range m.MCPAdminDocuments {
			if doc.MCPAllowed.State != facts.StateNotFound && doc.MCPAllowed.State != "" {
				add(doc, true)
				break
			}
		}
	} else {
		// In first-wins mode only the selected admin source supplies its allowlist.
		merge := managedMerge(m.MCPAdminDocuments)
		var selectedScope string
		for _, doc := range m.MCPAdminDocuments {
			if hasManagedPolicy(doc) {
				selectedScope = doc.Scope
				break
			}
		}
		for _, doc := range m.MCPAdminDocuments {
			if merge || doc.Scope == selectedScope {
				add(doc, true)
			}
		}
	}
	for _, l := range ls {
		if l.managed {
			continue
		}
		if l.s.State == facts.StateUnknown && out.reason == "" {
			out.reason = l.valueReason()
		}
		add(l.s, false)
		if !lock {
			add(l.s, true)
		}
	}
	return out
}

func (p mcpPolicy) decision(server claudecode.MCPServer, exempt bool) (string, facts.Reason) {
	unknown := p.reason != ""
	for _, pattern := range p.deny {
		switch mcpPatternMatch(pattern, server) {
		case "yes":
			return "no", ""
		case "unknown":
			unknown = true
		}
	}
	if !exempt && p.allowSet {
		mustKind := "url"
		if server.Transport == "stdio" {
			mustKind = "command"
		}
		specific := slices.ContainsFunc(p.allow, func(pattern claudecode.PolicyPattern) bool { return pattern.Kind == mustKind })
		matched := false
		for _, pattern := range p.allow {
			if specific && pattern.Kind == "name" {
				continue
			}
			switch mcpPatternMatch(pattern, server) {
			case "yes":
				matched = true
			case "unknown":
				unknown = true
			}
		}
		if !matched && !unknown {
			return "no", ""
		}
		if !matched {
			unknown = true
		}
	}
	if unknown {
		if p.reason != "" {
			return "unknown", p.reason
		}
		return "unknown", facts.ReasonUnsupported
	}
	return "yes", ""
}

// projectServerApproval describes observed state choices and the documented
// headless approval bypass. Later managed-policy resolution can narrow it.
func projectServerApproval(name string, ctx facts.Context, state claudecode.ProjectMCPState, ls []layer, trust *claudecode.Trust) (string, facts.Reason, []facts.SourceRef) {
	var refs []facts.SourceRef
	stateKey := state.Key
	if stateKey == "" {
		stateKey = "projects"
	}
	if state.State == facts.StateUnknown {
		return "unknown", state.Reason, refs
	}
	pending := facts.Reason("")
	for i, list := range []claudecode.List{state.Disabled, state.DisabledServers} {
		if list.State == facts.StateUnknown {
			pending = facts.ReasonMalformed
		}
		if slices.Contains(list.Items, name) {
			keys := []string{stateKey + ".disabledMcpjsonServers", stateKey + ".disabledMcpServers"}
			refs = append(refs, facts.SourceRef{Source: state.Source, Key: keys[i], Decides: true})
			return "no", "", refs
		}
	}
	for _, l := range ls {
		if l.s.MCPDisabled.State == facts.StateUnknown {
			pending = facts.ReasonMalformed
		}
		if slices.Contains(l.s.MCPDisabled.Items, name) {
			refs = append(refs, facts.SourceRef{Source: l.s.Source, Key: "disabledMcpjsonServers", Decides: true})
			return "no", "", refs
		}
	}
	if pending != "" {
		return "unknown", pending, refs
	}
	if ctx.Session == facts.SessionHeadless {
		return "yes", "", refs
	}
	if state.Enabled.State == facts.StateUnknown {
		return "unknown", facts.ReasonMalformed, refs
	}
	if slices.Contains(state.Enabled.Items, name) {
		refs = append(refs, facts.SourceRef{Source: state.Source, Key: stateKey + ".enabledMcpjsonServers", Decides: true})
		return "yes", "", refs
	}
	for _, l := range ls {
		p := approvalPlacement(l, ctx, trust)
		if p.place == placeWaiting || p.place == placeNever {
			continue
		}
		if l.s.MCPEnabled.State == facts.StateUnknown {
			pending = facts.ReasonMalformed
			continue
		}
		if slices.Contains(l.s.MCPEnabled.Items, name) {
			if p.place == placePending {
				pending = p.reason
				continue
			}
			refs = append(refs, facts.SourceRef{Source: l.s.Source, Key: "enabledMcpjsonServers", Decides: true})
			return "yes", "", refs
		}
	}
	exactTrust := trust != nil && trust.State == claudecode.Trusted && trust.Key == ctx.Project
	for _, l := range ls {
		p := approvalPlacement(l, ctx, trust)
		if p.place == placeWaiting || p.place == placeNever || l.s.MCPAllowAll.State == facts.StateNotFound {
			continue
		}
		if l.s.MCPAllowAll.State == facts.StateUnknown {
			pending = facts.ReasonMalformed
			continue
		}
		if p.place == placePending {
			pending = p.reason
			continue
		}
		refs = append(refs, facts.SourceRef{Source: l.s.Source, Key: "enableAllProjectMcpServers", Decides: true})
		if l.s.MCPAllowAll.Bool {
			return "yes", "", refs
		}
		if exactTrust {
			break
		}
	}
	if pending != "" {
		return "unknown", pending, refs
	}
	return "no", "", refs
}

// approvalPlacement treats a trusted parent as distinct from trust of the
// project itself. Local settings remain uncertain if their tracking is unknown.
func approvalPlacement(l layer, ctx facts.Context, trust *claudecode.Trust) placed {
	if !l.project {
		return placed{place: placeKnown}
	}
	if trust == nil {
		return placed{place: placePending, reason: facts.ReasonStateFileNotFound}
	}
	if trust.State == claudecode.TrustUnknown {
		return placed{place: placePending, reason: trust.Reason}
	}
	if trust.State == claudecode.Trusted && trust.Key == ctx.Project {
		return placed{place: placeKnown}
	}
	if l.local && !l.s.ClaudeDirSymlink {
		return placed{place: placePending, reason: facts.ReasonLocalTrackingUnknown}
	}
	return placed{place: placeWaiting}
}

func (in interpreter) mcpSourceFacts(ctx facts.Context, source claudecode.MCPSource, state claudecode.ProjectMCPState, ls []layer, trust *claudecode.Trust, managed claudecode.Managed) []facts.Fact {
	var out []facts.Fact
	policy := in.resolveMCPPolicy(managed, ls)
	if source.State == facts.StateUnknown {
		if source.Source == "" && len(managed.Sources) > 0 {
			source.Source = managed.Sources[0]
		}
		attrs := map[string]any{"applies": "unknown", "plainHTTP": "unknown", "autoApproval": "unknown", "session": string(ctx.Session), "reason": string(source.Reason), "scope": source.Scope, "source": in.display(source.Source)}
		key := source.Key
		if key == "" {
			key = "mcpServers"
		}
		refs := []facts.SourceRef{{Source: source.Source, Key: key, Decides: true}}
		// The same file can hold servers at several scopes, so the scope is part of the identity.
		out = append(out, facts.NewFact(facts.KindMCPServer, ctx.ID, source.Source+":unknown", attrs, in.evidence(facts.EvidenceUnknown, refs, nil)).Distinguished(source.Scope))
	}
	for _, server := range source.Servers {
		applies, reason := "yes", facts.Reason("")
		approval := "not-applicable"
		var refs []facts.SourceRef
		if server.State == facts.StateUnknown {
			applies, reason = "unknown", server.Reason
		}
		if source.Scope == facts.ScopeProject {
			applies, reason, refs = projectServerApproval(server.Name, ctx, state, ls, trust)
			approval = applies
			if server.State == facts.StateUnknown && applies != "no" {
				applies, reason = "unknown", server.Reason
			}
		}
		refs = append(refs, policy.refs...)
		exclusive := server.Source == managed.MCP.Source && managed.MCP.Source != ""
		adminServer := server.Scope == facts.ScopeManaged || server.Scope == facts.ScopeManagedRemote
		switch {
		case !exclusive && !adminServer && managed.MCP.State == facts.StatePresent:
			applies, reason = "no", ""
			refs = append(refs, facts.SourceRef{Source: managed.MCP.Source, Key: "mcpServers", Decides: true})
		case managed.MCP.State == facts.StateUnknown && applies != "no":
			applies, reason = "unknown", managed.MCP.Reason
		case applies != "no":
			exempt, exemptionUnknown := adminServer && !exclusive, false
			if exclusive {
				known259, since259 := versionAtLeast(in.opt.Version, "2.1.259")
				known305, since305 := versionAtLeast(in.opt.Version, "2.1.305")
				if !known259 || !known305 {
					exemptionUnknown = policy.allowSet
				} else {
					exempt = since259 && !server.ExpansionOutsideEnv && (since305 || !server.ExpansionInEnv)
				}
			}
			decision, policyReason := policy.decision(server, exempt)
			if exemptionUnknown {
				exemptDecision, _ := policy.decision(server, true)
				if exemptDecision != decision {
					decision, policyReason = "unknown", facts.ReasonVersionUnknown
				}
			}
			switch decision {
			case "no":
				applies, reason = "no", ""
			case "unknown":
				applies, reason = "unknown", policyReason
			}
		}
		serverKey := server.Key
		if serverKey == "" {
			serverKey = "mcpServers." + server.Name
		}
		refs = append(refs, facts.SourceRef{Source: server.Source, Key: serverKey, Decides: true})
		attrs := map[string]any{"name": server.Name, "scope": server.Scope, "transport": server.Transport, "approval": approval, "applies": applies, "source": in.display(server.Source), "scheme": server.Endpoint.Scheme, "host": server.Endpoint.Host, "port": server.Endpoint.Port, "loopback": server.Endpoint.Loopback}
		attrs["connection"] = "unknown"
		if server.State == facts.StateUnknown {
			attrs["invalid"] = string(server.Reason)
		}
		attrs["hostIsIP"] = server.Endpoint.HostIsIP
		attrs["plainHTTP"] = plainMCPHTTP(server, applies)
		attrs["credentialEntries"] = credentialEntries(server.Env, "env", server.Headers, "headers", server.Credentials, "command-or-url")
		attrs["credentialBase"] = serverKey
		if server.Transport == "stdio" {
			in.noteUse(server.Command, server.Args, false, ls, managed, server.Env, server.WorkingDirectory, server.State == facts.StateUnknown)
			r := packageRunner(server.Command, server.Args, in.opt.PackageRunners)
			if r.recognised {
				attrs["runnerResult"], attrs["launcher"], attrs["package"] = r.result, r.launcher, r.pkg
			}
		}
		attrs["managedProvided"] = adminServer && !exclusive
		attrs["managedExclusive"] = exclusive
		attrs["session"] = string(ctx.Session)
		auto := "no"
		if source.Scope == facts.ScopeProject && ctx.Session == facts.SessionInteractive && approval != "no" {
			auto, autoRefs := projectAutoApproval(ctx, ls, trust)
			refs = append(refs, autoRefs...)
			if approval == "unknown" && auto != "no" {
				auto = "unknown"
			}
			if applies == "unknown" && auto == "yes" {
				auto = "unknown"
			}
			attrs["autoApproval"] = auto
		}
		if applies == "no" {
			auto = "no"
		}
		if _, ok := attrs["autoApproval"]; !ok || applies == "no" {
			attrs["autoApproval"] = auto
		}
		if trust != nil {
			attrs["recordedTrust"] = string(trust.State)
			attrs["trustAtProjectRoot"] = trust.State == claudecode.Trusted && trust.Key == ctx.Project
			refs = append(refs, facts.SourceRef{Source: trust.Source, Key: trustEvidenceKey(trust)})
		}
		if reason != "" {
			attrs["reason"] = string(reason)
		}
		evidence := facts.EvidenceConfigured
		if applies == "unknown" {
			evidence = facts.EvidenceUnknown
		}
		// A server of one name can be configured at several scopes of the same file, so the scope is
		// part of the identity.
		out = append(out, facts.NewFact(facts.KindMCPServer, ctx.ID, server.Source+":"+server.Name, attrs, in.evidence(evidence, refs, []string{"The configuration does not establish that a server connected or ran."})).Distinguished(server.Scope))
	}
	return out
}

func plainMCPHTTP(server claudecode.MCPServer, applies string) string {
	if applies == "no" {
		return "no"
	}
	if server.State == facts.StateUnknown {
		return "unknown"
	}
	if server.Transport != "http" && server.Transport != "sse" {
		return "no"
	}
	if server.Endpoint.State != facts.StatePresent {
		return "unknown"
	}
	if server.Endpoint.Scheme != "http" || server.Endpoint.Loopback {
		return "no"
	}
	if applies != "yes" {
		return "unknown"
	}
	return "yes"
}

func projectAutoApproval(ctx facts.Context, ls []layer, trust *claudecode.Trust) (string, []facts.SourceRef) {
	exactTrust := trust != nil && trust.State == claudecode.Trusted && trust.Key == ctx.Project
	unknown := false
	var refs []facts.SourceRef
	for _, l := range ls {
		p, v := approvalPlacement(l, ctx, trust), l.s.MCPAllowAll
		if p.place == placeWaiting || p.place == placeNever || v.State == facts.StateNotFound || v.State == "" {
			continue
		}
		refs = append(refs, facts.SourceRef{Source: l.s.Source, Key: "enableAllProjectMcpServers"})
		if p.place == placePending || v.State == facts.StateUnknown {
			unknown = true
			continue
		}
		if v.Bool {
			if unknown && exactTrust {
				return "unknown", refs
			}
			return "yes", refs
		}
		if exactTrust {
			if unknown {
				return "unknown", refs
			}
			return "no", refs
		}
	}
	if unknown {
		return "unknown", refs
	}
	return "no", refs
}

// resolveMCPPrecedence compares whole server entries by name inside one
// context. A higher undecidable entry makes the lower entry undecidable too.
func resolveMCPPrecedence(fs []facts.Fact) []facts.Fact {
	byName := make(map[string][]int)
	var unnamed []int
	for i, f := range fs {
		name, named := f.Attrs["name"].(string)
		if named {
			byName[name] = append(byName[name], i)
		} else {
			unnamed = append(unnamed, i)
		}
	}
	rank := func(f facts.Fact) int {
		if f.Attrs["managedProvided"] == true {
			return 5
		}
		if f.Attrs["managedExclusive"] == true {
			return 4
		}
		switch f.Attrs["scope"] {
		case facts.ScopeManaged, facts.ScopeManagedRemote:
			return 5
		case facts.ScopeProjectLocal:
			return 3
		case facts.ScopeProject:
			return 2
		case facts.ScopeUser:
			return 1
		}
		return 0
	}
	for i := range fs {
		name, ok := fs[i].Attrs["name"].(string)
		if !ok || name == "" || fs[i].Attrs["applies"] == "no" {
			continue
		}
		candidates := append(slices.Clone(byName[name]), unnamed...)
		slices.Sort(candidates)
		for _, j := range candidates {
			otherName, named := fs[j].Attrs["name"].(string)
			if i == j || named && otherName != name || rank(fs[j]) <= rank(fs[i]) || fs[j].Attrs["applies"] == "no" {
				continue
			}
			fs[i].Evidence.Sources = append(fs[i].Evidence.Sources, fs[j].Evidence.Sources...)
			if fs[j].Attrs["applies"] == "yes" {
				fs[i].Attrs["applies"], fs[i].Attrs["autoApproval"] = "no", "no"
				fs[i].Attrs["plainHTTP"] = "no"
				fs[i].Attrs["precedence"] = "shadowed"
				break
			}
			fs[i].Attrs["applies"], fs[i].Attrs["autoApproval"], fs[i].Attrs["reason"] = "unknown", "unknown", string(facts.ReasonUnsupported)
			if fs[i].Attrs["plainHTTP"] == "yes" {
				fs[i].Attrs["plainHTTP"] = "unknown"
			}
			fs[i].Evidence.State = facts.EvidenceUnknown
		}
	}
	return fs
}

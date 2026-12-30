// Package interpret turns Claude Code's collected configuration into facts per execution
// context: the starting permission mode and the shell result (spec FR-101, FR-104 to FR-107).
// It is pure: collected values in, facts out.
package interpret

import (
	"slices"
	"strings"
	"time"

	"github.com/volodymyrdovhan/abri/internal/agents/claudecode"
	"github.com/volodymyrdovhan/abri/internal/facts"
)

// Options carry what interpretation needs beyond the configuration.
type Options struct {
	// Version is Claude Code's version, or "" when unknown. Interpret sets it from the collected
	// version.
	Version              string
	Launchers            []string
	PackageRunners       []string
	FileReaders          []string
	FeatureFlagVariables []string
	Now                  time.Time
	// HostSandbox is the location table's flag of the same name.
	HostSandbox bool
}

// layer is one settings file that applies in a context, highest precedence first.
type layer struct {
	s       claudecode.Settings
	project bool
	local   bool
	managed bool
	// conflict is true for a managed layer whose documents disagree on the type of a key.
	conflict bool
	// dropped holds the permission rules allowManagedPermissionRulesOnly removed from this layer;
	// ignored says that happened. The rules stay listed as evidence.
	dropped claudecode.Settings
	ignored bool
	// exemptHooks marks a plugin whose managed force-enabling exempts its hooks from
	// allowManagedHooksOnly (accepted S46).
	exemptHooks bool
}

var sessions = []facts.Session{facts.SessionInteractive, facts.SessionHeadless}

// Interpret builds the contexts and their facts.
func Interpret(c claudecode.Collected, opt Options) facts.AgentResult {
	opt.Version = c.Version.Version
	res := facts.AgentResult{
		Sources:     c.Sources,
		Homes:       slices.Clone(c.Listed),
		Limitations: c.Limitations,
		Configured:  c.Configured,
	}
	res.Limitations = append(res.Limitations, "Plugin sources and component forms other than the hooks and MCP servers in a plugin manifest and default files inside its recorded location, and fetched connectors, are not assessed.")
	sources := map[string]facts.Source{}
	for _, s := range c.Sources {
		sources[s.ID] = s
	}
	for _, p := range c.Projects {
		res.Projects = append(res.Projects, p.Path)
	}
	in := interpreter{opt: opt, sources: sources, table: claudecode.Collected{Identities: c.Identities}, found: facts.Identities{}, agentPresent: agentPresent(c), uses: &[]facts.PackageUse{}}
	for i, listed := range res.Homes {
		for _, h := range c.Homes {
			if listed.Assessed && listed.Path == h.Path {
				res.Homes[i].Managed = in.managedPolicy(h.Managed)
			}
		}
	}
	if projectPluginServers(c) {
		res.Limitations = append(res.Limitations, "MCP servers from a plugin installed for a project need approval one by one; Abri does not read those approvals, so it does not report them as project servers.")
	}
	for _, h := range c.Homes {
		if h.State.Connectors.State == facts.StatePresent && h.State.Connectors.Bool {
			res.Limitations = append(res.Limitations, "Claude.ai connectors may be in use; fetched connector settings are not assessed.")
		} else if h.State.Connectors.State == facts.StateUnknown {
			res.Limitations = append(res.Limitations, "Claude.ai connector use could not be decided from the selected state file.")
		}
		base := slices.Concat(in.managedLayers(h.Managed), []layer{{s: h.Settings}})
		for _, s := range sessions {
			contextStart := len(res.Facts)
			ctx := facts.Context{ID: facts.ContextID(claudecode.Agent, h.Path, "", s), Agent: claudecode.Agent, ConfigHome: h.Path, Session: s}
			res.Contexts = append(res.Contexts, ctx)
			baseLayers := in.withRulesOnly(h.Managed, base)
			res.Facts = append(res.Facts, in.contextFacts(ctx, baseLayers, nil, h.Managed.Limitations, contextEnv{managed: h.Managed, sensitive: c.Sensitive, home: c.Home})...)
			strict := strictPolicy(baseLayers)
			plug := in.plugins(ctx, h, baseLayers, nil, serversOf(h.UserMCP, h.Managed.MCP, in.managedMCPServers(h.Managed)))
			frontmatter := in.frontmatterExtensions(ctx, h, nil, baseLayers, nil, plug)
			hooks := slices.Concat(strict.restrict(in.hookFacts(ctx, baseLayers, nil, h.Managed)), plug.hooks, frontmatter.hooks)
			res.Facts = append(res.Facts, hooks...)
			res.Facts = append(res.Facts, in.extensionCredentialFacts(ctx, hooks)...)
			res.Facts = append(res.Facts, supplyFacts(ctx, hooks)...)
			var servers []facts.Fact
			servers = append(servers, in.mcpSourceFacts(ctx, h.UserMCP, claudecode.ProjectMCPState{}, baseLayers, nil, h.Managed)...)
			servers = append(servers, in.mcpSourceFacts(ctx, h.Managed.MCP, claudecode.ProjectMCPState{}, baseLayers, nil, h.Managed)...)
			servers = append(servers, in.mcpSourceFacts(ctx, in.managedMCPServers(h.Managed), claudecode.ProjectMCPState{}, baseLayers, nil, h.Managed)...)
			servers = slices.Concat(strict.restrict(resolveMCPPrecedence(servers)), plug.servers, frontmatter.servers)
			res.Facts = append(res.Facts, servers...)
			res.Facts = append(res.Facts, in.referenceFacts(ctx, frontmatter.references, servers)...)
			res.Facts = append(res.Facts, in.extensionCredentialFacts(ctx, servers)...)
			res.Facts = append(res.Facts, supplyFacts(ctx, servers)...)
			res.Facts = append(res.Facts, extensionRoutes(ctx, slices.Concat(hooks, servers))...)
			res.Facts = append(res.Facts, exfilFacts(ctx, res.Facts[contextStart:])...)
			res.Facts = append(res.Facts, plug.inventory...)
			res.Facts = append(res.Facts, plug.credentials...)
			res.Facts = append(res.Facts, serverVersionFacts(ctx, servers)...)
			if s == facts.SessionInteractive {
				res.Facts = append(res.Facts, in.coverageFacts(c, h, ctx)...)
				res.Facts = append(res.Facts, in.instructionFacts(ctx, h, nil, baseLayers, plug)...)
			}
			res.Facts = append(res.Facts, capabilityFacts(ctx, res.Facts[contextStart:])...)
		}
		for i := range c.Projects {
			p := &c.Projects[i]
			trust := h.Trust[p.Path]
			ls := in.projectLayers(h, *p)
			for _, s := range sessions {
				contextStart := len(res.Facts)
				ctx := facts.Context{
					ID: facts.ContextID(claudecode.Agent, h.Path, p.Path, s), Agent: claudecode.Agent,
					ConfigHome: h.Path, Project: p.Path, Session: s, Trusted: trustAttr(trust, s),
				}
				if ctx.Trusted == "unknown" {
					ctx.TrustReason = trustReason(&trust)
				}
				res.Contexts = append(res.Contexts, ctx)
				res.Facts = append(res.Facts, in.contextFacts(ctx, ls, &trust, h.Managed.Limitations, contextEnv{managed: h.Managed, sensitive: slices.Concat(c.Sensitive, p.Sensitive), home: c.Home, project: p.Abs})...)
				projectState := h.State.MCPProjects[p.Path]
				if projectState.State == facts.StateUnknown && projectState.Servers.Source == "" {
					projectState.Servers = claudecode.MCPSource{State: facts.StateUnknown, Reason: projectState.Reason, Source: projectState.Source, Scope: facts.ScopeProjectLocal}
				}
				strict := strictPolicy(ls)
				others := serversOf(h.UserMCP, projectState.Servers, p.MCP, h.Managed.MCP, in.managedMCPServers(h.Managed))
				plug := in.plugins(ctx, h, ls, &trust, others)
				frontmatter := in.frontmatterExtensions(ctx, h, p, ls, &trust, plug)
				hooks := slices.Concat(strict.restrict(in.hookFacts(ctx, ls, &trust, h.Managed)), plug.hooks, frontmatter.hooks)
				res.Facts = append(res.Facts, hooks...)
				res.Facts = append(res.Facts, in.extensionCredentialFacts(ctx, hooks)...)
				res.Facts = append(res.Facts, supplyFacts(ctx, hooks)...)
				var servers []facts.Fact
				servers = append(servers, in.mcpSourceFacts(ctx, h.UserMCP, projectState, ls, &trust, h.Managed)...)
				servers = append(servers, in.mcpSourceFacts(ctx, projectState.Servers, projectState, ls, &trust, h.Managed)...)
				servers = append(servers, in.mcpSourceFacts(ctx, p.MCP, projectState, ls, &trust, h.Managed)...)
				servers = append(servers, in.mcpSourceFacts(ctx, h.Managed.MCP, projectState, ls, &trust, h.Managed)...)
				servers = append(servers, in.mcpSourceFacts(ctx, in.managedMCPServers(h.Managed), projectState, ls, &trust, h.Managed)...)
				servers = slices.Concat(strict.restrict(resolveMCPPrecedence(servers)), plug.servers, frontmatter.servers)
				res.Facts = append(res.Facts, servers...)
				res.Facts = append(res.Facts, in.referenceFacts(ctx, frontmatter.references, servers)...)
				res.Facts = append(res.Facts, in.extensionCredentialFacts(ctx, servers)...)
				res.Facts = append(res.Facts, supplyFacts(ctx, servers)...)
				res.Facts = append(res.Facts, extensionRoutes(ctx, slices.Concat(hooks, servers))...)
				res.Facts = append(res.Facts, repositoryFacts(ctx, res.Facts[contextStart:])...)
				res.Facts = append(res.Facts, exfilFacts(ctx, res.Facts[contextStart:])...)
				res.Facts = append(res.Facts, plug.inventory...)
				res.Facts = append(res.Facts, plug.credentials...)
				res.Facts = append(res.Facts, serverVersionFacts(ctx, servers)...)
				if s == facts.SessionInteractive {
					res.Facts = append(res.Facts, in.instructionFacts(ctx, h, p, ls, plug)...)
				}
				res.Facts = append(res.Facts, capabilityFacts(ctx, res.Facts[contextStart:])...)
			}
		}
	}
	res.Identities, res.IdentityScheme, res.NameList = in.found, c.IdentityScheme, c.NameList
	res.Packages = *in.uses
	return res
}

// projectLayers are the settings that apply to a named project, highest precedence first: the
// managed tier, the project's local files (the repository root's first), the shared file, and the
// user's settings (spec FR-204).
func (in interpreter) projectLayers(h claudecode.Home, p claudecode.Project) []layer {
	var ls []layer
	ls = append(ls, in.managedLayers(h.Managed)...)
	for _, local := range p.Locals {
		ls = append(ls, layer{s: local, project: true, local: true})
	}
	ls = append(ls, layer{s: p.Shared, project: true}, layer{s: h.Settings})
	return in.withRulesOnly(h.Managed, ls)
}

// trustAttr is a project context's trust attribute: the project's trust for interactive sessions
// and false for claude -p runs, which never show the dialog (spec FR-207.4).
func trustAttr(t claudecode.Trust, s facts.Session) string {
	switch {
	case s == facts.SessionHeadless, t.State == claudecode.NotTrusted:
		return "false"
	case t.State == claudecode.Trusted:
		return "true"
	default:
		return "unknown"
	}
}

// contextEnv is what a context needs besides its layers: the home's managed tier, whose lock keys
// come from every admin source, and the credential locations checked from metadata.
type contextEnv struct {
	managed   claudecode.Managed
	sensitive []claudecode.Sensitive
	// home is the user's home directory and project the named project's directory, empty in a
	// user context; both are compared with credential locations and never opened.
	home, project string
}

type interpreter struct {
	opt     Options
	sources map[string]facts.Source
	// table is the collector's identity table, which IdentityRef handles index into, and found
	// collects the identity of each fact that has one, keyed by fact id (spec FR-510, FR-511).
	table claudecode.Collected
	found facts.Identities
	// agentPresent says Claude Code is on this computer as far as the scan can tell (spec FR-6B06).
	agentPresent bool
	// uses collects the launch commands that name a package runner; nil collects nothing.
	uses *[]facts.PackageUse
}

// contextFacts are the shell and mode facts of one context. managedLimits are the statements the
// managed tier makes about its own result; they belong to every permission result.
func (in interpreter) contextFacts(ctx facts.Context, ls []layer, trust *claudecode.Trust, managedLimits []string, env contextEnv) []facts.Fact {
	mode := in.resolveMode(ls, ctx.Session)
	sb := in.resolveSandbox(sandboxInput{ls: ls, managed: env.managed, session: ctx.Session, trust: trust, mode: mode})
	shell := in.resolveShell(ls, ctx.Session, mode, trust, sb)
	net := in.resolveNetwork(ls, ctx.Session, mode, trust, shell, sb)
	fr := in.resolveFileRead(ls, ctx.Session, mode, trust, shell, sb)
	fe := in.resolveFileEdit(ls, ctx.Session, mode, trust)
	out := []facts.Fact{
		facts.NewFact(facts.KindCapabilityShell, ctx.ID, "shell", in.shellAttrs(shell, mode), in.evidence(shell.evidence, shell.refs, slices.Concat(shell.limitations, managedLimits))),
		facts.NewFact(facts.KindPermissionMode, ctx.ID, "mode", in.modeAttrs(mode), in.evidence(mode.evidence, mode.refs, slices.Concat(mode.limitations, managedLimits))),
		facts.NewFact(facts.KindSandbox, ctx.ID, "sandbox", in.sandboxAttrs(sb), in.evidence(in.stateEvidence(sb.state == sandboxUnknown, mode), sb.refs, managedLimits)),
		facts.NewFact(facts.KindCapabilityNetwork, ctx.ID, "network", networkAttrs(net, mode, sb), in.evidence(in.stateEvidence(net.result == resultUnknown, mode), net.refs, managedLimits)),
		facts.NewFact(facts.KindCapabilityFileRead, ctx.ID, "file-read", in.fileReadAttrs(fr, mode, ctx), in.evidence(in.stateEvidence(fr.unknown, mode), fr.refs, managedLimits)),
		facts.NewFact(facts.KindCapabilityFileEdit, ctx.ID, "file-edit", in.fileEditAttrs(fe, mode), in.evidence(in.stateEvidence(fe.result == resultUnknown, mode), fe.refs, managedLimits)),
	}
	out = append(out, in.directoryFacts(ctx, fr, mode)...)
	out = append(out, in.guardrailFacts(ctx, ls, mode, sb, shell)...)
	out = append(out, in.sensitiveContextFacts(ctx, ls, trust, mode, shell, sb, fr, env)...)
	return append(out, in.credentialFacts(ctx, ls)...)
}

func (in interpreter) evidence(state facts.EvidenceState, refs []facts.SourceRef, limitations []string) facts.Evidence {
	return facts.Evidence{
		State:       state,
		Sources:     refs,
		Method:      facts.MethodDerived,
		CollectedAt: in.opt.Now,
		Limitations: limitations,
	}
}

// credentialFacts records credential-named env entries written as literals (spec FR-107). No
// rule reads them before phase 3; the value is long gone.
func (in interpreter) credentialFacts(ctx facts.Context, ls []layer) []facts.Fact {
	var out []facts.Fact
	for _, l := range ls {
		for i, e := range l.s.Env {
			if e.CredentialNamed {
				out = append(out, in.credentialFact(ctx, l.s.Source, "env", e, i, "settings-env"))
			}
		}
	}
	return out
}

func (in interpreter) display(sourceID string) string {
	return in.sources[sourceID].Path
}

func scopeLabel(scope string) string {
	switch scope {
	case facts.ScopeManaged:
		return facts.ScopeLabelManaged
	case facts.ScopeManagedRemote:
		return facts.ScopeLabelManagedRemote
	case facts.ScopeManagedMDM:
		return facts.ScopeLabelManagedMDM
	case facts.ScopeProject:
		return facts.ScopeLabelProject
	case facts.ScopeProjectLocal:
		return facts.ScopeLabelProjectLocal
	default:
		return facts.ScopeLabelUser
	}
}

// stateEvidence is the evidence state of a derived fact: unknown when its result is, otherwise
// the permission mode's.
func (in interpreter) stateEvidence(unknown bool, mode modeResult) facts.EvidenceState {
	if unknown {
		return facts.EvidenceUnknown
	}
	return mode.evidenceOr()
}

// sandboxAttrs are the attributes of the sandbox fact.
func (in interpreter) sandboxAttrs(r sandboxResult) map[string]any {
	c := r.core
	a := map[string]any{
		"state":              string(r.state),
		"sandbox":            sandboxWords(r),
		"enabled":            c.enabled.String(),
		"autoAllow":          c.autoAllow.String(),
		"retry":              c.retry.String(),
		"adminRequired":      c.admin.String(),
		"filesystemDisabled": c.fsDisabled.String(),
		"strictAllowlist":    c.strict.String(),
		"excludedCommands":   c.excluded.String(),
		"failIfUnavailable":  c.failIfUnavailable.String(),
		"blockReads":         c.blockReads.String(),
	}
	if r.reason != "" {
		a["reason"] = string(r.reason)
	}
	return a
}

// directoryFacts are the additional directories of a context, each with where it applies.
func (in interpreter) directoryFacts(ctx facts.Context, fr fileRead, mode modeResult) []facts.Fact {
	var out []facts.Fact
	for _, d := range fr.dirs {
		attrs := map[string]any{
			"path": d.entry.Text, "class": d.entry.Class, "applies": d.applies,
			"scope": scopeLabel(d.layer.s.Scope), "source": in.display(d.layer.s.Source),
		}
		if d.reason != "" {
			attrs["reason"] = string(d.reason)
		}
		refs := []facts.SourceRef{{Source: d.layer.s.Source, Key: "permissions.additionalDirectories: " + d.entry.Text}}
		out = append(out, facts.NewFact(facts.KindDirectoryAdditional, ctx.ID, d.entry.Text+"@"+d.layer.s.Scope, attrs, in.evidence(in.stateEvidence(d.applies == appliesUnknown, mode), refs, nil)))
	}
	return out
}

// sensitiveContextFacts are the resource.sensitive facts of a context, one per category.
func (in interpreter) sensitiveContextFacts(ctx facts.Context, ls []layer, trust *claudecode.Trust, mode modeResult, shell shellResult, sb sandboxResult, fr fileRead, env contextEnv) []facts.Fact {
	x := sensitiveInput{locations: env.sensitive, home: env.home, project: env.project, ls: ls, session: ctx.Session, trust: trust, shell: shell, sb: sb, fr: fr, mode: mode}
	xs := x.branches()
	cats := in.sensitiveFacts(xs[0])
	if len(xs) == 2 {
		cats = joinCategories(cats, in.sensitiveFacts(xs[1]))
	}
	var reachable []string
	for _, c := range cats {
		if c.reachable.v == triYes {
			reachable = append(reachable, c.label)
		}
	}
	joined := strings.Join(reachable, ", ")
	var out []facts.Fact
	for _, c := range cats {
		readReach, shellReach := in.sensitiveRouteReach(c, xs[0])
		if len(xs) == 2 {
			offRead, offShell := in.sensitiveRouteReach(c, xs[1])
			readReach, shellReach = joinReach(readReach, offRead), joinReach(shellReach, offShell)
		}
		attrs := map[string]any{
			"category": c.category, "label": c.label,
			"exists": c.exists.String(), "userReadable": c.readable.String(), "reachable": c.reachable.v.String(),
			"categories": joined, "link": c.link, "sandbox": sandboxWords(sb),
		}
		attrs["readReach"], attrs["shellReach"] = readReach.v.String(), shellReach.v.String()
		// The possible results of each route and who stands in the way (spec FR-6B02), and the Read
		// deny rules that cover the category (spec FR-6B07).
		routes := in.sensitiveRoutes(c, xs[0])
		if len(xs) == 2 {
			routes = joinRoutes(routes, in.sensitiveRoutes(c, xs[1]))
		}
		attrs["routeTools"], attrs["routeReaders"], attrs["routeCommands"] = routes.tools.String(), routes.readers.String(), routes.commands.String()
		attrs["standsInWay"] = routes.stands
		attrs["standsText"], attrs["routesText"], attrs["agentPresent"] = standsText(routes.stands), routes.words(), in.agentPresent
		attrs["standsShort"] = standsShort(routes.stands)
		if _, set := attrs["reason"]; !set && routes.stands == standsUnknown {
			attrs["reason"] = string(guardReason(shell, mode))
		}
		attrs["blockedBy"] = in.blockedBy(c, x)
		if c.reachable.v == triYes {
			// What the explanation names is what makes the answer yes, not an undecided category's.
			attrs["route"], attrs["covering"], attrs["paths"] = c.reachable.route, strings.Join(c.reachable.covering, "; "), strings.Join(c.reachableAt, ", ")
		}
		if c.reachable.reason != "" {
			attrs["reason"] = string(c.reachable.reason)
		}
		var refs []facts.SourceRef
		for _, loc := range c.locations {
			refs = append(refs, facts.SourceRef{Source: loc.Source, Key: locationKey(loc)})
		}
		locationRefs := slices.Clone(refs)
		readRefs := append(slices.Clone(locationRefs), fr.refs...)
		shellRefs := append(slices.Clone(locationRefs), shell.refs...)
		shellRefs = append(shellRefs, sb.refs...)
		for _, rule := range rulesOf(ls, listDeny, "Read") {
			ref := facts.SourceRef{Source: rule.l.s.Source, Key: "permissions.deny: " + rule.text}
			readRefs = append(readRefs, ref)
			if shellReach.route == routeFileReader {
				shellRefs = append(shellRefs, ref)
			}
		}
		attrs["readRefs"], attrs["shellRefs"] = sourceRefValues(readRefs), sourceRefValues(shellRefs)
		// Only the settings behind the route that makes the answer yes or undecided are cited.
		switch c.reachable.route {
		case routeFileTools:
			refs = append(refs, fr.refs...)
		case routeShell, routeFileReader:
			refs = append(refs, shell.refs...)
			refs = append(refs, sb.refs...)
		}
		for _, r := range rulesOf(ls, listDeny, "Read") {
			refs = append(refs, facts.SourceRef{Source: r.l.s.Source, Key: "permissions.deny: " + r.text})
		}
		state := facts.EvidenceConfigured
		switch {
		case c.reachable.v == triUnknown && routes.stands == standsMaybeOpen:
			// Undecided only by whether auto mode is available: a known pair of outcomes.
			state = facts.EvidenceInferred
		case c.reachable.v == triUnknown:
			state = facts.EvidenceUnknown
		}
		ev := facts.Evidence{State: state, Sources: refs, Method: facts.MethodFileMetadata, CollectedAt: in.opt.Now, Limitations: []string{}}
		out = append(out, facts.NewFact(facts.KindResourceSensitive, ctx.ID, c.category, attrs, ev))
	}
	return out
}

func sourceRefValues(refs []facts.SourceRef) []any {
	out := make([]any, 0, len(refs))
	for _, ref := range refs {
		out = append(out, map[string]any{"source": ref.Source, "key": ref.Key, "decides": ref.Decides})
	}
	return out
}

// locationKey says what Abri found at a credential location, as the key of its evidence.
func locationKey(loc claudecode.Sensitive) string {
	switch {
	case loc.State == facts.StateNotFound:
		return "not found"
	case loc.Link:
		return "link"
	case loc.State == facts.StateUnknown || loc.Readable != claudecode.ReadableYes:
		return "unknown"
	default:
		return "exists"
	}
}

// projectPluginServers reports whether a plugin installed for a project provides MCP servers.
func projectPluginServers(c claudecode.Collected) bool {
	for _, h := range c.Homes {
		for _, rec := range h.Plugins.Plugins {
			if rec.Scope != "project" && rec.Scope != "local" {
				continue
			}
			if slices.ContainsFunc(rec.MCP, func(m claudecode.MCPSource) bool { return len(m.Servers) > 0 }) {
				return true
			}
		}
	}
	return false
}

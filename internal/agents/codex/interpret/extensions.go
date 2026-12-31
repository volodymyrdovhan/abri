package interpret

import (
	"cmp"
	"slices"
	"strconv"
	"strings"

	"github.com/volodymyrdovhan/abri/internal/agents/codex"
	"github.com/volodymyrdovhan/abri/internal/agents/mcpversion"
	"github.com/volodymyrdovhan/abri/internal/agents/reduce"
	"github.com/volodymyrdovhan/abri/internal/facts"
)

const (
	yes = "yes"
	no  = "no"
)

type extensionScan struct {
	add    adder
	record func(plugin string, launch mcpversion.Launch, o origin)
	c      codex.Collected
	layers []layer
	e      effective
	// identities collects the content identities of the facts, keyed by fact id.
	identities facts.Identities
}

// origin is where an entry is defined and whether it applies.
type origin struct {
	source  facts.Source
	applies string
	// reason says why it is not known whether the entry applies, when there is a special one.
	reason facts.Reason
	// launch is the file that sets a server's command or arguments, when a later one overrides
	// other keys of the entry.
	launch string
}

func (x extensionScan) emit(kind, subject string, attrs map[string]any, o origin, key string) string {
	attrs["source"] = o.source.Path
	state := facts.EvidenceConfigured
	if o.applies == unknown {
		state = facts.EvidenceUnknown
		if r, _ := attrs["reason"].(string); r == "" {
			attrs["reason"] = string(cmp.Or(o.reason, facts.ReasonApplicabilityUnknown))
		}
	}
	return x.add(kind, subject, attrs, state, facts.SourceRef{Source: o.source.ID, Key: key, Decides: true})
}

func (x extensionScan) literals(o origin, owner string, settings []string) {
	for _, setting := range settings {
		x.emit(facts.KindCredentialLiteral, o.source.Path+":"+owner+":"+setting, map[string]any{"name": setting, "owner": owner, "applies": o.applies}, o, setting)
	}
}

func (x extensionScan) runner(o origin, subject, launcher, result, pkg string) {
	if launcher == "" {
		return
	}
	switch o.applies {
	case no:
		return
	case unknown:
		if result == yes {
			result = unknown
		}
	}
	x.emit(facts.KindPackageRunner, subject, map[string]any{"result": result, "launcher": launcher, "package": pkg}, o, subject)
}

func applies(maybe bool) string {
	if maybe {
		return unknown
	}
	return yes
}

// unreadable says that a file or folder may define extensions that could not be read.
func (x extensionScan) unreadable(source facts.Source, kinds ...string) {
	o := origin{source: source, applies: unknown}
	for _, kind := range kinds {
		attrs := map[string]any{"name": unknown, "applies": unknown, "reason": string(source.Reason)}
		switch kind {
		case facts.KindMCPServer:
			attrs["plainHTTP"], attrs["unprompted"] = unknown, unknown
		case facts.KindHook:
			attrs["event"], attrs["handler"], attrs["command"] = unknown, unknown, ""
		}
		x.emit(kind, "file:"+source.Path, attrs, o, kind)
	}
}

type mergedServer struct {
	codex.Server
	origin origin
}

// servers merges the server tables key by key, from the lowest layer up.
func (x extensionScan) servers() {
	merged := map[string]*mergedServer{}
	var names []string
	for _, l := range slices.Backward(x.layers) {
		if !l.doc.Readable() {
			x.unreadable(l.doc.Source, facts.KindMCPServer, facts.KindHook)
			continue
		}
		for _, s := range l.doc.Extensions.Servers {
			m := merged[s.Name]
			if m == nil {
				m = &mergedServer{Server: s, origin: origin{source: l.doc.Source, applies: applies(l.maybe)}}
				if s.HasCommand || s.HasArgs {
					m.origin.launch = l.doc.Source.ID
				}
				merged[s.Name] = m
				names = append(names, s.Name)
				continue
			}
			overlay(&m.Server, s)
			if s.HasCommand || s.HasArgs {
				m.origin.launch = l.doc.Source.ID
			}
			m.origin.source = l.doc.Source
			if l.maybe {
				m.origin.applies = unknown
			}
		}
	}
	for _, name := range names {
		x.server(name, name, "", merged[name].Server, merged[name].origin)
	}
}

func overlay(base *codex.Server, over codex.Server) {
	mergeLaunch(base, over)
	for _, p := range []struct{ to, from *string }{
		{&base.Command, &over.Command},
		{&base.Scheme, &over.Scheme},
		{&base.Host, &over.Host},
		{&base.Approval, &over.Approval},
	} {
		if *p.from != "" {
			*p.to = *p.from
		}
	}
	if over.Enabled != nil {
		base.Enabled = over.Enabled
	}
	if over.Scheme != "" {
		base.Loopback = over.Loopback
	}
	base.ApprovedTools += over.ApprovedTools
	base.Literals = append(base.Literals, over.Literals...)
	// An override alone, such as enabled = false, is not a complete entry of its own.
	base.Invalid = base.Invalid && over.Invalid
}

// mergeLaunch keeps what a runner starts only while the command and the arguments come from the
// same file. A command of one file with the arguments of another was never read together, so
// what it starts is unknown rather than the reference of either file.
func mergeLaunch(base *codex.Server, over codex.Server) {
	command, args := over.HasCommand, over.HasArgs
	// A URL that cannot be read leaves it unknown what the entry starts.
	if over.HasURL && over.Scheme == "" && base.Runner != "" {
		base.RunnerResult, base.Package = unknown, unknown
		return
	}
	switch {
	case !command && !args:
		return
	case command && (args || !base.HasArgs):
		base.Runner, base.RunnerResult, base.Package = over.Runner, over.RunnerResult, over.Package
	case command:
		base.Runner = cmp.Or(over.Runner, base.Runner)
		if base.Runner != "" {
			base.RunnerResult, base.Package = unknown, unknown
		}
	case base.Runner != "":
		base.RunnerResult, base.Package = unknown, unknown
	}
	base.HasCommand, base.HasArgs = base.HasCommand || command, base.HasArgs || args
}

func (x extensionScan) server(subject, name, plugin string, s codex.Server, o origin) {
	switch {
	case s.Enabled != nil && !*s.Enabled:
		o.applies = no
	case o.applies == yes && (x.c.Requirements.Servers || x.c.Requirements.Source.State == facts.StateUnknown || x.c.Profile != facts.StateNotFound):
		o.applies = unknown
	}
	transport, plain := "stdio", no
	if s.Scheme != "" {
		transport = "http"
		if s.Scheme == "http" && !s.Loopback {
			plain = yes
		}
	}
	// Which tools ask depends on what each tool says about itself, which only the server knows
	// (research X19).
	unprompted := unknown
	switch {
	case o.applies == no:
		unprompted = no
	case s.Approval == "approve" || s.ApprovedTools > 0 || x.e.unprompted == unpromptedAny && x.e.approval.v == approvalNever:
		unprompted = yes
	case s.Approval == "prompt":
		unprompted = no
	}
	if o.applies == unknown && unprompted == yes {
		unprompted = unknown
	}
	if s.Invalid {
		transport, plain, unprompted = unknown, unknown, unknown
	}
	attrs := map[string]any{
		"name": name, "transport": transport, "command": s.Command, "host": s.Host, "applies": o.applies,
		"plainHTTP": plain, "unprompted": unprompted,
	}
	switch {
	case s.Invalid:
		attrs["reason"] = string(facts.ReasonUnsupported)
	case o.applies != unknown && unprompted == unknown:
		attrs["reason"] = string(facts.ReasonToolAnnotations)
	}
	key := "mcp_servers." + name
	// No plugin output holds a hash (ADR 0011).
	if plugin != "" {
		s.Package = reduce.ProtectIdentity(s.Package)
	}
	// A command beside a URL is not a launch that was read: which of the two is used is unknown.
	if s.Command != "" && s.Scheme != "" && s.Runner != "" {
		s.RunnerResult, s.Package = unknown, unknown
	}
	launch := mcpversion.Launch{Launcher: s.Runner, Result: s.RunnerResult, Package: s.Package}
	if s.Invalid || s.Command != "" && s.Scheme != "" {
		launch.Unreadable = facts.ReasonUnsupported
	}
	x.emit(facts.KindMCPServer, subject, attrs, o, key)
	x.record(plugin, launch, o)
	label := name + " (" + o.source.Path + ")"
	switch transport {
	case "stdio":
		x.capability(o, subject, "MCP server", label, capStartsProgram)
	case "http":
		x.capability(o, subject, "MCP server", label, capRemoteEndpoint)
		if s.HeadersHelper {
			x.capability(o, subject, "MCP server", label, capRunsHelper)
		}
		if !s.Loopback && o.applies != no {
			x.emit(facts.KindExtensionRoute, subject, map[string]any{"kind": "mcp-endpoint", "state": o.applies, "host": s.Host, "label": label}, o, key)
		}
	}
	x.literals(o, name, s.Literals)
	x.runner(o, "mcp:"+subject, s.Runner, s.RunnerResult, s.Package)
}

// hooks reports every hook a context loads. A hook that is not managed runs only after it was
// reviewed, which Abri cannot check, so whether it applies is unknown (research X20).
func (x extensionScan) hooks(h codex.Home, project *codex.Project) {
	var feature value
	for _, l := range x.layers {
		if v := l.doc.Extensions.HooksFeature; v != nil {
			feature = value{v: strconv.FormatBool(*v)}
			if l.maybe {
				feature.v = unknown
			}
			break
		}
	}
	list := func(source facts.Source, hooks []codex.Hook, managed, maybe, moved bool) {
		for _, hook := range hooks {
			o := origin{source: source, applies: unknown}
			if moved {
				o.reason = facts.ReasonGitfileMainCheckout
			}
			switch {
			case feature.v == "false" || !managed && x.c.Requirements.ManagedHooksOnly:
				o.applies = no
			case managed && !maybe:
				o.applies = yes
			}
			x.hook("", hook, o)
		}
	}
	for _, l := range slices.Backward(x.layers) {
		if l.doc.Readable() {
			scope := l.doc.Source.Scope
			list(l.doc.Source, l.doc.Extensions.Hooks, scope == facts.ScopeManaged || scope == facts.ScopeSystem, l.maybe, l.moved)
		}
	}
	files := func(all []codex.HookFile, managed, maybe, moved bool) {
		for _, f := range all {
			if f.Source.State == facts.StateUnknown {
				x.unreadable(f.Source, facts.KindHook)
				continue
			}
			list(f.Source, f.Hooks, managed, maybe, moved)
		}
	}
	files(x.c.SystemHooks, true, false, false)
	files(h.HookFiles, false, false, false)
	if project != nil {
		// The hooks of the main checkout are one entry, however many folders may take theirs from it.
		var elsewhere facts.Source
		for _, f := range project.Folders {
			if f.Trust != codex.TrustTrusted && f.Trust != codex.TrustUnknown {
				continue
			}
			files(f.HookFiles, false, f.Trust == codex.TrustUnknown, f.GitFile.ID != "")
			if f.GitFile.ID != "" {
				elsewhere = f.GitFile
			}
		}
		if elsewhere.ID != "" && feature.v != "false" && !x.c.Requirements.ManagedHooksOnly {
			x.unreadable(elsewhere, facts.KindHook)
		}
	}
	if x.c.Requirements.Hooks {
		x.unreadable(x.c.Requirements.Source, facts.KindHook)
	}
}

func (x extensionScan) hook(prefix string, h codex.Hook, o origin) {
	if h.Skipped {
		o.applies, o.reason = no, ""
	}
	at := h.Event + "[" + strconv.Itoa(h.Group) + "][" + strconv.Itoa(h.Index) + "]"
	subject := prefix + o.source.Path + ":" + at
	x.emit(facts.KindHook, subject, map[string]any{
		"name": at, "event": h.Event, "handler": h.Type, "command": h.Command, "applies": o.applies,
	}, o, "hooks."+h.Event)
	label := h.Event + " " + h.Command + " (" + o.source.Path + ")"
	switch h.Type {
	case "command":
		x.capability(o, subject, "hook", label, capRunsCommand)
	case "mcp_tool":
		x.capability(o, subject, "hook", label, capCallsTool)
	}
	x.literals(o, at, h.Literals)
	x.runner(o, "hook:"+subject, h.Runner, h.RunnerResult, h.Package)
}

// plugins reports each plugin a layer names with what its installed copy adds.
func (x extensionScan) plugins(h codex.Home) {
	for _, p := range h.Plugins {
		var o origin
		enabled, named := true, false
		for _, l := range x.layers {
			i := slices.IndexFunc(l.doc.Extensions.Plugins, func(e codex.PluginEntry) bool { return e.ID == p.ID })
			if i < 0 {
				continue
			}
			if !named {
				o, named = origin{source: l.doc.Source, applies: applies(l.maybe)}, true
			}
			if v := l.doc.Extensions.Plugins[i].Enabled; v != nil {
				enabled = *v
				break
			}
		}
		if !named {
			continue
		}
		if !enabled {
			o.applies = no
		}
		name, market, _ := strings.Cut(p.ID, "@")
		version := p.Version
		if version == "" {
			version = unknown
		}
		x.emit(facts.KindPlugin, p.ID, map[string]any{"name": name, "marketplace": market, "version": version, "applies": o.applies}, o, "plugins."+p.ID)
		// A plugin that is not installed adds nothing.
		if o.applies == no || p.Source.State == facts.StateNotFound {
			continue
		}
		if p.Source.State != facts.StatePresent {
			x.unreadable(p.Source, facts.KindMCPServer, facts.KindHook)
			continue
		}
		if p.ServerSource.State == facts.StateUnknown {
			x.unreadable(p.ServerSource, facts.KindMCPServer)
		}
		for _, s := range p.Servers {
			x.server("plugin:"+p.ID+":"+s.Name, s.Name, p.ID, s, origin{source: p.ServerSource, applies: o.applies})
		}
		for _, f := range p.HookFiles {
			if f.Source.State == facts.StateUnknown {
				x.unreadable(f.Source, facts.KindHook)
				continue
			}
			for _, hook := range f.Hooks {
				// A plugin's hook runs after review, like any other that is not managed.
				x.hook("plugin:"+p.ID+":", hook, origin{source: f.Source, applies: unknown})
			}
		}
	}
}

// Capabilities an extension's configuration shows, and what each says in plain words.
const (
	capStartsProgram  = "starts-program"
	capRemoteEndpoint = "remote-endpoint"
	capRunsCommand    = "runs-command"
	capCallsTool      = "calls-tool"
	capRunsHelper     = "runs-helper"
)

var capabilityWords = map[string]string{
	capStartsProgram:  "starts a program on this computer when it connects",
	capRemoteEndpoint: "connects to a remote endpoint",
	capRunsCommand:    "runs a command when its event happens",
	capCallsTool:      "calls a tool of a connected MCP server when its event happens",
	capRunsHelper:     "runs a local command when it connects",
}

// capability lists what an extension that applies, or may apply, can do.
func (x extensionScan) capability(o origin, subject, kind, extension, capability string) {
	if o.applies == no {
		return
	}
	x.emit(facts.KindExtensionCapability, kind+":"+subject+":"+capability, map[string]any{
		"extension": extension, "extensionKind": kind, "capability": capability,
		"capabilityText": capabilityWords[capability], "applies": o.applies,
	}, o, kind)
}

// notify reports the program Codex runs after each turn, from the highest layer that sets it. A
// project's file cannot set it (research X9), and it runs without review.
func (x extensionScan) notify() {
	for _, l := range x.layers {
		n := l.doc.Extensions.Notify
		if n == nil || l.doc.Source.Scope == facts.ScopeProject {
			continue
		}
		if n.Command == "" {
			return
		}
		o := origin{source: l.doc.Source, applies: yes}
		if x.c.Profile != facts.StateNotFound {
			o.applies = unknown
		}
		subject := o.source.Path + ":notify"
		x.emit(facts.KindHook, subject, map[string]any{
			"name": "notify", "event": "notify", "handler": "command", "command": n.Command, "applies": o.applies,
		}, o, "notify")
		x.capability(o, subject, "hook", "notify "+n.Command+" ("+o.source.Path+")", capRunsCommand)
		x.literals(o, "notify", n.Literals)
		x.runner(o, "hook:"+subject, n.Runner, n.RunnerResult, n.Package)
		return
	}
}

// literalSettings reports the credentials written outside servers and hooks, in every file of the
// context: a file holds them whether or not its value wins.
func (x extensionScan) literalSettings() {
	for _, l := range x.layers {
		for _, literal := range l.doc.Extensions.Literals {
			x.literals(origin{source: l.doc.Source, applies: applies(l.maybe)}, literal.Owner, literal.Settings)
		}
	}
}

func (x extensionScan) marketplaces() {
	seen := map[string]bool{}
	for _, l := range x.layers {
		for _, m := range l.doc.Extensions.Marketplaces {
			if !seen[m.Name] {
				seen[m.Name] = true
				x.emit(facts.KindMarketplace, m.Name, map[string]any{"name": m.Name, "kind": m.SourceType}, origin{source: l.doc.Source, applies: applies(l.maybe)}, "marketplaces."+m.Name)
			}
		}
	}
}

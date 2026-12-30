package interpret

import (
	"cmp"
	"path"
	"slices"
	"strconv"

	"github.com/volodymyrdovhan/abri/internal/agents/antigravity"
	"github.com/volodymyrdovhan/abri/internal/agents/hidden"
	"github.com/volodymyrdovhan/abri/internal/agents/mcpversion"
	"github.com/volodymyrdovhan/abri/internal/agents/reduce"
	"github.com/volodymyrdovhan/abri/internal/facts"
)

// origin is where an entry is defined and whether it applies.
type origin struct {
	source  facts.Source
	applies string
	reason  facts.Reason
}

func (s scan) emit(kind, subject string, attrs map[string]any, o origin, key string) string {
	attrs["source"] = o.source.Path
	state := facts.EvidenceConfigured
	if o.applies == unknown {
		state = facts.EvidenceUnknown
		if r, _ := attrs["reason"].(string); r == "" {
			attrs["reason"] = string(cmp.Or(o.reason, facts.ReasonApplicabilityUnknown))
		}
	}
	return s.add(kind, subject, attrs, state, facts.SourceRef{Source: o.source.ID, Key: key, Decides: true})
}

// extensions reports the servers, hooks, plugins, programs and instruction files of a context.
func (s scan) extensions(project *antigravity.Project) {
	shared := origin{applies: yes}
	places := []place{{folder: s.home.Shared, applies: shared}}
	if project != nil {
		// Only a trusted folder is known to load what runs a program (research G20, G21).
		o := origin{applies: unknown, reason: project.TrustReason}
		if project.Trust == antigravity.TrustTrusted {
			o.applies = yes
		}
		for _, f := range project.Folders {
			places = append(places, place{folder: f, applies: o})
		}
	}
	// Which of two servers with one name is used is not documented.
	names := map[string]int{}
	for _, p := range places {
		for _, server := range p.folder.Servers.Servers {
			names[server.Name]++
		}
	}
	seen := map[string]bool{}
	for i, p := range places {
		s.servers(p.folder.Servers, "", "", p.applies, names)
		s.hooks(p.folder.Hooks, "", p.applies)
		for _, plugin := range p.folder.Plugins {
			s.plugin(plugin, p.applies, i == 0, seen)
		}
		s.instructions(p.folder, p.applies, seen)
	}
	if !s.home.Settings.Readable() {
		s.unreadable(s.home.Settings.Source, facts.KindHook)
	}
	s.programs()
	s.literals(origin{source: s.home.Settings.Source, applies: yes}, "settings", s.home.Settings.Settings.Literals)
}

type place struct {
	folder  antigravity.Folder
	applies origin
}

// unreadable says that a file or folder may define extensions that could not be read.
func (s scan) unreadable(source facts.Source, kinds ...string) {
	o := origin{source: source, applies: unknown, reason: source.Reason}
	for _, kind := range kinds {
		attrs := map[string]any{"name": unknown, "applies": unknown}
		switch kind {
		case facts.KindMCPServer:
			attrs["plainHTTP"], attrs["unprompted"] = unknown, unknown
		case facts.KindHook:
			attrs["event"], attrs["handler"], attrs["command"] = unknown, unknown, ""
		}
		s.emit(kind, "file:"+source.Path, attrs, o, kind)
	}
}

func (s scan) literals(o origin, owner string, settings []string) {
	for _, setting := range settings {
		s.emit(facts.KindCredentialLiteral, o.source.Path+":"+owner+":"+setting, map[string]any{"name": setting, "owner": owner, "applies": o.applies}, o, setting)
	}
}

func (s scan) runner(o origin, subject, launcher, result, pkg string) {
	if launcher == "" || o.applies == no {
		return
	}
	if o.applies == unknown && result == yes {
		result = unknown
	}
	s.emit(facts.KindPackageRunner, subject, map[string]any{"result": result, "launcher": launcher, "package": pkg}, o, subject)
}

// Capabilities an extension's configuration shows, in plain words.
var capabilityWords = map[string]string{
	"starts-program":  "starts a program on this computer when it connects",
	"remote-endpoint": "connects to a remote endpoint",
	"runs-command":    "runs a command when its event happens",
}

func (s scan) capability(o origin, subject, kind, extension, capability string) {
	if o.applies == no {
		return
	}
	s.emit(facts.KindExtensionCapability, kind+":"+subject+":"+capability, map[string]any{
		"extension": extension, "extensionKind": kind, "capability": capability,
		"capabilityText": capabilityWords[capability], "applies": o.applies,
	}, o, kind)
}

// version adds the version record of the server fact added last.
func (s scan) version(plugin string, launch mcpversion.Launch) {
	ctx := facts.Context{ID: s.context, Session: facts.SessionInteractive}
	s.res.Facts = append(s.res.Facts, mcpversion.Record(ctx, s.res.Facts[len(s.res.Facts)-1], plugin, launch))
}

// servers reports the MCP servers of one file. title and id are those of the plugin that brings them.
func (s scan) servers(file antigravity.ServerFile, id, title string, where origin, names map[string]int) {
	where.source = file.Source
	if file.Source.State == facts.StateUnknown {
		if where.applies != no {
			s.unreadable(file.Source, facts.KindMCPServer)
		}
		return
	}
	for _, server := range file.Servers {
		o := where
		subject, called := server.Name, server.Name
		if id != "" {
			// The name that rules use for a plugin's server (research G28).
			subject, called = "plugin:"+id+":"+server.Name, title+"_"+server.Name
		} else if names[server.Name] > 1 {
			subject += "@" + file.Source.Path
			o.applies = unknown
		}
		if server.Disabled {
			o.applies = no
		}
		s.server(subject, called, title, server, o)
	}
}

// server reports one MCP server. called is its name in the permission rules.
func (s scan) server(subject, called, plugin string, server antigravity.Server, o origin) {
	transport, plain := "stdio", no
	if server.Scheme != "" {
		transport = "http"
		if server.Scheme == "http" && !server.Loopback {
			plain = yes
		}
	}
	unprompted := s.policy.tools(called)
	switch {
	case o.applies == no:
		unprompted = answer{v: no}
	case o.applies == unknown && unprompted.v == yes:
		unprompted = answer{unknown, o.reason}
	}
	if server.Invalid {
		transport, plain, unprompted = unknown, unknown, answer{unknown, facts.ReasonMalformed}
	}
	attrs := map[string]any{
		"name": server.Name, "transport": transport, "command": server.Command, "host": server.Host, "applies": o.applies,
		"plainHTTP": plain, "unprompted": unprompted.v,
	}
	if unprompted.v == unknown && unprompted.reason != "" {
		attrs["reason"] = string(unprompted.reason)
	}
	key := "mcpServers." + server.Name
	// No plugin output holds a hash (ADR 0011).
	if plugin != "" {
		server.Package = reduce.ProtectIdentity(server.Package)
	}
	launch := mcpversion.Launch{Launcher: server.Runner, Result: server.RunnerResult, Package: server.Package}
	if server.Invalid {
		launch.Unreadable = facts.ReasonMalformed
	}
	s.emit(facts.KindMCPServer, subject, attrs, o, key)
	s.version(plugin, launch)
	label := server.Name + " (" + o.source.Path + ")"
	switch transport {
	case "stdio":
		s.capability(o, subject, "MCP server", label, "starts-program")
	case "http":
		s.capability(o, subject, "MCP server", label, "remote-endpoint")
		if !server.Loopback && o.applies != no {
			s.emit(facts.KindExtensionRoute, subject, map[string]any{"kind": "mcp-endpoint", "state": o.applies, "host": server.Host, "label": label}, o, key)
		}
	}
	s.literals(o, server.Name, server.Literals)
	s.runner(o, "mcp:"+subject, server.Runner, server.RunnerResult, server.Package)
}

// hooks reports the hooks of one file. They run without a review (research G29).
func (s scan) hooks(file antigravity.HookFile, prefix string, o origin) {
	o.source = file.Source
	if file.Source.State == facts.StateUnknown {
		if o.applies != no {
			s.unreadable(file.Source, facts.KindHook)
		}
		return
	}
	for _, h := range file.Hooks {
		at, handler := h.Name+"."+h.Event+"["+strconv.Itoa(h.Index)+"]", "command"
		own := o
		if h.Disabled {
			own.applies = no
		}
		if h.Invalid {
			handler = unknown
			if own.applies == yes {
				own.applies, own.reason = unknown, facts.ReasonUnsupported
			}
		}
		s.hook(prefix+o.source.Path+":"+at, at, h.Event, handler, h.Command, own)
		s.literals(own, at, h.Literals)
		s.runner(own, "hook:"+prefix+o.source.Path+":"+at, h.Runner, h.RunnerResult, h.Package)
	}
}

func (s scan) hook(subject, name, event, handler, command string, o origin) {
	s.emit(facts.KindHook, subject, map[string]any{"name": name, "event": event, "handler": handler, "command": command, "applies": o.applies}, o, name)
	if handler == "command" {
		s.capability(o, subject, "hook", event+" "+command+" ("+o.source.Path+")", "runs-command")
	}
}

// programs reports the status line and title commands, which the CLI runs by itself (research G30).
func (s scan) programs() {
	for _, p := range s.home.Settings.Settings.Programs {
		o := origin{source: s.home.Settings.Source, applies: yes}
		if !p.Enabled {
			o.applies = no
		}
		subject := o.source.Path + ":" + p.Key
		s.hook(subject, p.Key, p.Key, "command", p.Command, o)
		s.literals(o, p.Key, p.Literals)
		s.runner(o, "hook:"+subject, p.Runner, p.RunnerResult, p.Package)
	}
}

// plugin reports one plugin and what it adds. The shared settings switch the user's own on and off, over
// what the manifest starts with (research G31). Whether they do so for a project's is not documented.
func (s scan) plugin(p antigravity.Plugin, o origin, own bool, seen map[string]bool) {
	o.source = p.Source
	enabled, named := s.home.Config.Plugins[p.Name]
	unread := s.home.Config.Source.State == facts.StateUnknown
	switch {
	case unread && (own || p.Disabled):
		o.applies, o.reason = unknown, s.home.Config.Source.Reason
	case p.Disabled && enabled && !own:
		o.applies = unknown
	case own && named && !enabled, p.Disabled && !enabled:
		o.applies = no
	}
	s.emit(facts.KindPlugin, p.Source.Path, map[string]any{"name": p.Title, "marketplace": "", "version": cmp.Or(p.Version, unknown), "applies": o.applies}, o, "plugins."+p.Name)
	if p.Source.State == facts.StateUnknown {
		if o.applies != no {
			s.unreadable(p.Source, facts.KindMCPServer, facts.KindHook)
		}
		return
	}
	s.servers(p.Folder.Servers, p.Source.Path, p.Title, o, nil)
	s.hooks(p.Folder.Hooks, "plugin:", o)
	// A plugin that may be off may bring no instructions either.
	p.Folder.Instructions = slices.Clone(p.Folder.Instructions)
	for i, in := range p.Folder.Instructions {
		if o.applies == no {
			p.Folder.Instructions[i].Loads = antigravity.LoadsNever
		} else if o.applies == unknown && in.Loads != antigravity.LoadsNever {
			p.Folder.Instructions[i].Loads = antigravity.LoadsUnclear
		}
	}
	s.instructions(p.Folder, o, seen)
}

// instructions reports the instruction files of a folder and what is hidden in them. Rules, skills and
// guidance load without trust; an agent file needs it (research G25).
func (s scan) instructions(f antigravity.Folder, o origin, seen map[string]bool) {
	for _, in := range f.Instructions {
		if seen[in.Source.ID] {
			continue
		}
		seen[in.Source.ID] = true
		own := origin{source: in.Source, applies: string(in.Loads), reason: in.Source.Reason}
		if in.Kind == antigravity.KindAgent && own.applies == yes {
			own.applies, own.reason = o.applies, cmp.Or(in.Source.Reason, o.reason)
		}
		attrs := map[string]any{"path": in.Source.Path, "kind": in.Kind, "applies": own.applies, "contentIdentity": string(facts.ContentIdentityUnknown)}
		if in.Identity != nil {
			attrs["contentIdentity"] = string(in.Identity.State())
		}
		id := s.emit(facts.KindInstruction, in.Source.Path, attrs, own, in.Kind)
		if in.Identity != nil {
			s.res.Identities[id] = *in.Identity
		}
		s.hiddenFact(in, own)
		// What an agent file sets for itself is listed as not worked out (research G37).
		unread := in.Source
		unread.Reason = facts.ReasonUnsupported
		if in.Servers && own.applies != no {
			s.unreadable(unread, facts.KindMCPServer)
		}
		if in.Hooks && own.applies != no {
			s.unreadable(unread, facts.KindHook)
		}
	}
	for _, source := range f.Elsewhere {
		if o.applies == no {
			continue
		}
		s.emit(facts.KindInstruction, source.Path, map[string]any{
			"path": source.Path, "kind": antigravity.KindManifest, "applies": unknown, "contentIdentity": string(facts.ContentIdentityUnknown),
		}, origin{source: source, applies: unknown, reason: source.Reason}, antigravity.KindManifest)
		if !slices.Contains([]string{"skills.json", "rules.json"}, path.Base(source.Path)) {
			s.unreadable(source, facts.KindMCPServer, facts.KindHook)
		}
	}
}

func (s scan) hiddenFact(in antigravity.Instruction, o origin) {
	attrs := map[string]any{"path": in.Source.Path, "applies": o.applies}
	var definite, uncertain int
	for _, c := range in.Classes {
		if c.Definite {
			definite += c.N
		} else {
			uncertain += c.N
		}
	}
	state := facts.EvidenceConfigured
	switch {
	case in.Source.State == facts.StateUnknown:
		attrs["hidden"], attrs["reason"], attrs["locations"] = unknown, string(in.Source.Reason), "not read"
		state = facts.EvidenceUnknown
	case definite+uncertain == 0:
		return
	default:
		attrs["hidden"] = yes
		if definite == 0 {
			attrs["hidden"], state = unknown, facts.EvidenceUnknown
		}
		attrs["locations"] = hidden.Locations(in.Found, definite+uncertain)
		attrs["definiteCount"], attrs["unknownCount"] = definite, uncertain
	}
	s.add(facts.KindInstructionHidden, in.Source.Path, attrs, state, facts.SourceRef{Source: in.Source.ID, Key: in.Kind, Decides: true})
}

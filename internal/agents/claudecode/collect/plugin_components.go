package collect

import (
	"encoding/json"
	"fmt"
	"path/filepath"
	"regexp"
	"slices"
	"strings"

	"github.com/volodymyrdovhan/abri/internal/agents/claudecode"
	"github.com/volodymyrdovhan/abri/internal/facts"
	"github.com/volodymyrdovhan/abri/internal/safefs"
)

// installation reads one installed plugin through a root of its own: a verified directory below
// the plugin root, held as one handle, so nothing in it can lead into a sibling plugin.
type installation struct {
	r    *pluginReader
	rec  *claudecode.PluginRecord
	root *safefs.VerifiedRoot
	dir  string
	// files are the JSON files read in the installation, kept until the aggregate identity is
	// computed from them (spec FR-510).
	files []pluginFile
}

// readInstallation fills a record's installation state, manifest and components. Only fixed
// default locations and manifest-declared paths inside the installation are read; a body of a
// skill, agent or command is never opened (spec FR-3B09).
func (r *pluginReader) readInstallation(rec *claudecode.PluginRecord, rel string) {
	dir := filepath.Join(r.dir, rel)
	fromRoot, err := filepath.Rel(r.c.platformRoot, dir)
	if err != nil {
		rec.InstallState, rec.InstallReason = facts.StateUnknown, facts.ReasonOutsideScope
		return
	}
	root, err := safefs.OpenVerifiedRoot(r.c.platformRoot, fromRoot, r.opts)
	if err != nil {
		rec.InstallState, rec.InstallReason = stateFor(err)
		return
	}
	defer func() { _ = root.Close() }()
	rec.InstallState = facts.StatePresent
	in := &installation{r: r, rec: rec, root: root, dir: dir}
	manifest := in.manifest()
	in.listDirectory(claudecode.PluginSkillsDir, claudecode.ComponentSkill, "", true)
	in.listDirectory(claudecode.PluginAgentsDir, claudecode.ComponentAgent, ".md", false)
	in.listDirectory(claudecode.PluginCommandsDir, claudecode.ComponentCommand, ".md", false)
	in.declaredPaths(manifest, "skills", claudecode.ComponentSkill)
	in.declaredPaths(manifest, "agents", claudecode.ComponentAgent)
	in.declaredPaths(manifest, "commands", claudecode.ComponentCommand)
	in.names(manifest, "lspServers", claudecode.PluginLSPFile, claudecode.ComponentLSP)
	in.names(manifest, "monitors", claudecode.PluginMonitorsFile, claudecode.ComponentMonitor)
	in.options(manifest)
	in.hooks(manifest)
	in.servers(manifest)
	in.instructions(manifest)
	r.setAggregate(rel, in.aggregate())
}

// names returns the credential-name patterns for this plugin's definitions: the rule pack's and
// every option the manifest declares sensitive, so a reference to such an option counts as a
// credential even when its name is not credential-like (spec FR-3B05).
func (in *installation) credentialNames() []string {
	names := slices.Clone(in.r.c.data.CredentialNames)
	for _, o := range in.rec.Options {
		if o.Sensitive.State == facts.StatePresent && o.Sensitive.Bool {
			names = append(names, globEscape(o.Name))
		}
	}
	return names
}

// userConfigReference matches the supported reference form; it is rewritten to a plain reference
// to the option name before reduction, so the existing form and credential rules apply to it.
var userConfigReference = regexp.MustCompile(`\$\{user_config\.([A-Za-z_][A-Za-z0-9_]*)\}`)

// resolveReferences rewrites supported ${user_config.KEY} references. A malformed or unsupported
// form is left as it is, which the reduction reports as unknown.
func resolveReferences(raw json.RawMessage) json.RawMessage {
	return userConfigReference.ReplaceAll(raw, []byte("$${$1}"))
}

// options reads the userConfig declarations of the manifest: each option's name, its declared
// sensitivity and the form of a declared default. Values are never kept.
func (in *installation) options(manifest map[string]json.RawMessage) {
	raw, ok := manifest["userConfig"]
	if !ok || string(raw) == "null" {
		return
	}
	err := eachPluginField(raw, func(_ int, name string, value json.RawMessage) error {
		opt := claudecode.PluginOption{
			Name: protectPluginIdentity(name), Key: "userConfig." + protectPluginIdentity(name), Sensitive: claudecode.Value{State: facts.StateNotFound},
			CredentialNamed: credentialNamed(normalise(name), in.r.c.data.CredentialNames),
		}
		var fields map[string]json.RawMessage
		if json.Unmarshal(value, &fields) != nil || fields == nil {
			opt.Sensitive = claudecode.Value{State: facts.StateUnknown}
		} else {
			opt.Sensitive = boolValue(nullAsAbsent(fields["sensitive"]), facts.StatePresent)
			if def, ok := fields["default"]; ok && string(def) != "null" {
				var text string
				isString := json.Unmarshal(def, &text) == nil
				opt.Default = formOf(def, text, isString)
			}
		}
		in.rec.Options = append(in.rec.Options, opt)
		return nil
	})
	if err != nil {
		in.rec.Options = append(in.rec.Options, claudecode.PluginOption{Name: "userConfig", Key: "userConfig", Sensitive: claudecode.Value{State: facts.StateUnknown}, Default: claudecode.FormUnknown})
	}
}

// source records a file inside the installation as a source. The position keeps two plugins whose
// protected paths are equal apart.
func (in *installation) source(rel string) facts.Source {
	shown := protectPluginIdentity(in.r.c.anchors.DisplayPath(filepath.Join(in.dir, rel)))
	src := facts.Source{
		ID:   facts.ShortID(rolePluginFile, fmt.Sprint(in.rec.Position), shown),
		Path: shown, Scope: facts.ScopeUser, Role: rolePluginFile,
	}
	return src
}

// manifest reads the optional plugin.json. It returns the top-level fields, or nil when the
// manifest is absent or unusable; the manifest's own state is recorded on the plugin.
func (in *installation) manifest() map[string]json.RawMessage {
	src := in.source(claudecode.PluginManifestFile)
	m := &in.rec.Manifest
	m.Source, m.Key = src.ID, claudecode.PluginManifestFile
	data, err := in.root.ReadFile(claudecode.PluginManifestFile)
	if err == nil {
		in.files = append(in.files, pluginFile{rel: claudecode.PluginManifestFile, data: data})
	}
	var fields map[string]json.RawMessage
	switch {
	case err != nil:
		m.State, m.Reason = stateFor(err)
	case checkDocument(data) != "":
		m.State, m.Reason = facts.StateUnknown, checkDocument(data)
	case json.Unmarshal(data, &fields) != nil || fields == nil:
		m.State, m.Reason = facts.StateUnknown, facts.ReasonMalformed
		fields = nil
	default:
		m.State = facts.StatePresent
	}
	src.State, src.Reason = m.State, m.Reason
	in.r.c.sources = append(in.r.c.sources, src)
	if fields == nil {
		return nil
	}
	m.Version, m.VersionWithheld, m.VersionMalformed = reduceVersion(fields["version"])
	return fields
}

// add appends a component, protecting its name.
func (in *installation) add(kind, name, source, key string, state facts.State, reason facts.Reason) {
	in.rec.Components = append(in.rec.Components, claudecode.PluginComponent{
		Kind: kind, Name: protectPluginIdentity(name), Source: source, Key: protectPluginIdentity(key), State: state, Reason: reason,
	})
}

// listDirectory inventories a default component directory by entry names alone. A missing
// directory is not an error: a plugin need not have that component kind.
func (in *installation) listDirectory(dir, kind, suffix string, directories bool) {
	entries, err := in.root.ReadDir(dir)
	if err != nil {
		if state, reason := stateFor(err); state != facts.StateNotFound {
			src := in.source(dir)
			src.State, src.Reason = state, reason
			in.r.c.sources = append(in.r.c.sources, src)
			in.add(kind, dir, src.ID, dir, state, reason)
		}
		return
	}
	src := in.source(dir)
	src.State = facts.StatePresent
	in.r.c.sources = append(in.r.c.sources, src)
	for _, e := range entries {
		name := e.Name()
		switch {
		case strings.HasPrefix(name, "."):
			continue
		case directories && !e.IsDir(), !directories && (!e.Type().IsRegular() || !strings.HasSuffix(name, suffix)):
			continue
		}
		in.add(kind, strings.TrimSuffix(name, suffix), src.ID, dir+"/"+name, facts.StatePresent, "")
	}
}

// declaredPath is a manifest-declared relative path that stays inside the installation.
func declaredPath(p string) (string, bool) {
	clean := filepath.Clean(strings.TrimPrefix(p, "./"))
	if p == "" || filepath.IsAbs(p) || clean == "." || clean == ".." || strings.HasPrefix(clean, ".."+string(filepath.Separator)) {
		return "", false
	}
	return clean, true
}

// pathList decodes a manifest field that is a path or an array of paths.
func pathList(raw json.RawMessage) ([]string, bool) {
	var one string
	if json.Unmarshal(raw, &one) == nil {
		return []string{one}, true
	}
	var many []string
	if json.Unmarshal(raw, &many) == nil {
		return many, true
	}
	return nil, false
}

// declaredPaths inventories the paths a manifest names for skills, agents or commands. Each is a
// declared component: whether the path exists is not decided and nothing under it is opened.
func (in *installation) declaredPaths(manifest map[string]json.RawMessage, field, kind string) {
	raw, ok := manifest[field]
	if !ok || string(raw) == "null" {
		return
	}
	paths, ok := pathList(raw)
	if !ok {
		in.add(kind, field, in.rec.Manifest.Source, field, facts.StateUnknown, facts.ReasonUnsupported)
		return
	}
	for i, p := range paths {
		key := fmt.Sprintf("%s[%d]", field, i)
		clean, contained := declaredPath(p)
		if !contained {
			in.add(kind, field, in.rec.Manifest.Source, key, facts.StateUnknown, facts.ReasonOutsideScope)
			continue
		}
		in.add(kind, strings.TrimSuffix(filepath.Base(clean), ".md"), in.rec.Manifest.Source, key, facts.StatePresent, "")
	}
}

// names inventories language servers or monitors: inline in the manifest, in a manifest-declared
// file inside the installation, or in the default file. Only the names are kept.
func (in *installation) names(manifest map[string]json.RawMessage, field, defaultFile, kind string) {
	if raw, ok := manifest[field]; ok && string(raw) != "null" {
		if names, ok := memberNames(raw); ok {
			for _, n := range names {
				in.add(kind, n, in.rec.Manifest.Source, field+"."+protectPluginIdentity(n), facts.StatePresent, "")
			}
			return
		}
		paths, ok := pathList(raw)
		if !ok {
			in.add(kind, field, in.rec.Manifest.Source, field, facts.StateUnknown, facts.ReasonUnsupported)
			return
		}
		for i, p := range paths {
			clean, contained := declaredPath(p)
			if !contained {
				in.add(kind, field, in.rec.Manifest.Source, fmt.Sprintf("%s[%d]", field, i), facts.StateUnknown, facts.ReasonOutsideScope)
				continue
			}
			in.fileNames(clean, field, kind, true)
		}
		return
	}
	in.fileNames(defaultFile, field, kind, false)
}

// memberNames reads the names of an inline definition: an object's keys, or the name of each
// object of an array.
func memberNames(raw json.RawMessage) ([]string, bool) {
	var names []string
	if err := eachPluginField(raw, func(_ int, name string, _ json.RawMessage) error {
		names = append(names, name)
		return nil
	}); err == nil {
		return names, true
	}
	var items []map[string]json.RawMessage
	if json.Unmarshal(raw, &items) != nil {
		return nil, false
	}
	for _, item := range items {
		var name string
		if json.Unmarshal(item["name"], &name) != nil || name == "" {
			return nil, false
		}
		names = append(names, name)
	}
	return names, true
}

// fileNames reads the names from a definitions file inside the installation. A missing default
// file is no component; a declared file that is missing or unreadable is unknown.
func (in *installation) fileNames(rel, field, kind string, declared bool) {
	data, err := in.root.ReadFile(rel)
	state, reason := facts.StatePresent, facts.Reason("")
	var names []string
	switch {
	case err != nil:
		state, reason = stateFor(err)
		if state == facts.StateNotFound && !declared {
			return
		}
		if state == facts.StateNotFound {
			state, reason = facts.StateUnknown, facts.ReasonUnreadable
		}
	case checkDocument(data) != "":
		state, reason = facts.StateUnknown, checkDocument(data)
	default:
		var top map[string]json.RawMessage
		wrapped := data
		if json.Unmarshal(data, &top) == nil && top[field] != nil {
			wrapped = top[field]
		}
		var ok bool
		if names, ok = memberNames(wrapped); !ok {
			state, reason = facts.StateUnknown, facts.ReasonMalformed
		}
	}
	src := in.source(rel)
	src.State, src.Reason = state, reason
	in.r.c.sources = append(in.r.c.sources, src)
	if state != facts.StatePresent {
		in.add(kind, field, src.ID, rel, state, reason)
		return
	}
	for _, n := range names {
		in.add(kind, n, src.ID, rel+": "+protectPluginIdentity(n), facts.StatePresent, "")
	}
}

// definition is one place a plugin's hook or server definitions were found: the raw definitions
// (object-valued, reduced immediately by the caller) or the reason they could not be read.
type definition struct {
	source, key string
	raw         json.RawMessage
	state       facts.State
	reason      facts.Reason
}

// definitions finds where a plugin supplies one component form: inline in the manifest, in files
// the manifest declares inside the installation, and in the default file. wrapper is the key a
// definitions file wraps them in.
func (in *installation) definitions(manifest map[string]json.RawMessage, field, defaultFile, wrapper string) []definition {
	var out []definition
	if raw, ok := manifest[field]; ok && string(raw) != "null" {
		if kindOf(raw) == claudecode.KindObject {
			out = append(out, definition{source: in.rec.Manifest.Source, key: field, raw: raw, state: facts.StatePresent})
		} else if paths, ok := pathList(raw); ok {
			for i, p := range paths {
				key := fmt.Sprintf("%s[%d]", field, i)
				clean, contained := declaredPath(p)
				if !contained {
					out = append(out, definition{source: in.rec.Manifest.Source, key: key, state: facts.StateUnknown, reason: facts.ReasonOutsideScope})
					continue
				}
				out = append(out, in.definitionFile(clean, wrapper, true))
			}
		} else {
			out = append(out, definition{source: in.rec.Manifest.Source, key: field, state: facts.StateUnknown, reason: facts.ReasonUnsupported})
		}
	}
	if d := in.definitionFile(defaultFile, wrapper, false); d.state != facts.StateNotFound {
		out = append(out, d)
	}
	return out
}

// definitionFile reads a definitions file inside the installation. A missing default file is
// not-found; a declared file that is missing is unknown.
func (in *installation) definitionFile(rel, wrapper string, declared bool) definition {
	d := definition{key: protectPluginIdentity(rel)}
	data, err := in.root.ReadFile(rel)
	if err == nil {
		in.files = append(in.files, pluginFile{rel: rel, data: data})
	}
	switch {
	case err != nil:
		d.state, d.reason = stateFor(err)
		if d.state == facts.StateNotFound && declared {
			d.state, d.reason = facts.StateUnknown, facts.ReasonUnreadable
		}
	case checkDocument(data) != "":
		d.state, d.reason = facts.StateUnknown, checkDocument(data)
	default:
		var top map[string]json.RawMessage
		if json.Unmarshal(data, &top) != nil || top == nil || top[wrapper] == nil {
			d.state, d.reason = facts.StateUnknown, facts.ReasonUnsupported
		} else {
			d.state, d.raw = facts.StatePresent, top[wrapper]
		}
	}
	if d.state == facts.StateNotFound {
		return d
	}
	src := in.source(rel)
	src.State, src.Reason = d.state, d.reason
	in.r.c.sources = append(in.r.c.sources, src)
	d.source = src.ID
	return d
}

// hooks reduces the plugin's hook definitions. More than one source is not modelled: the merge
// of manifest and file forms has no in-range basis, so every hook is then unknown.
func (in *installation) hooks(manifest map[string]json.RawMessage) {
	defs := in.definitions(manifest, "hooks", claudecode.PluginHooksFile, "hooks")
	for _, d := range defs {
		src := claudecode.HookSource{State: d.state, Reason: d.reason, Source: d.source, Key: d.key}
		if d.state == facts.StatePresent {
			reduced := decodeHooks(resolveReferences(d.raw), d.source, facts.ScopePlugin, in.credentialNames())
			reduced.Source, reduced.Key = d.source, d.key
			src = reduced
			for i := range src.Items {
				protectHook(&src.Items[i])
				src.Items[i].Key = d.key + ": " + src.Items[i].Key
			}
		}
		if len(defs) > 1 {
			src = unmodelledHooks(src)
		}
		in.rec.Hooks = append(in.rec.Hooks, src)
	}
}

func unmodelledHooks(s claudecode.HookSource) claudecode.HookSource {
	if s.State == facts.StatePresent {
		for i := range s.Items {
			s.Items[i].State, s.Items[i].Reason = facts.StateUnknown, facts.ReasonUnsupported
		}
	}
	return s
}

// servers reduces the plugin's MCP server definitions the same way.
func (in *installation) servers(manifest map[string]json.RawMessage) {
	defs := in.definitions(manifest, "mcpServers", claudecode.PluginMCPFile, "mcpServers")
	for _, d := range defs {
		src := claudecode.MCPSource{Source: d.source, Key: d.key, Scope: facts.ScopePlugin, State: d.state, Reason: d.reason}
		if d.state == facts.StatePresent {
			src = decodeMCPMap(resolveReferences(d.raw), d.source, facts.ScopePlugin, in.credentialNames())
			src.Key = d.key
			for i := range src.Servers {
				protectServer(&src.Servers[i])
				src.Servers[i].Key = d.key + "." + src.Servers[i].Name
				src.Servers[i].Name = "plugin:" + in.rec.Name + ":" + src.Servers[i].Name
				if len(defs) > 1 {
					src.Servers[i].State, src.Servers[i].Reason = facts.StateUnknown, facts.ReasonUnsupported
				}
			}
		}
		in.rec.MCP = append(in.rec.MCP, src)
	}
}

// globEscape makes an option name match itself exactly as a credential-name pattern.
func globEscape(name string) string {
	return strings.NewReplacer(`\`, `\\`, "*", `\*`, "?", `\?`, "[", `\[`).Replace(name)
}

// protectEntries reduces the names and keys of credential entries, which come from the plugin.
func protectEntries(entries []claudecode.EnvEntry) {
	for i := range entries {
		entries[i].Name, entries[i].Key = protectPluginIdentity(entries[i].Name), protectPluginIdentity(entries[i].Key)
	}
}

// protectHook reduces every plugin-derived label of a hook. A hook whose event name held a
// hash-shaped value cannot be compared with the known events: it is unknown.
func protectHook(h *claudecode.Hook) {
	event := protectPluginIdentity(h.Event)
	if event != h.Event {
		h.State, h.Reason = facts.StateUnknown, facts.ReasonIdentityWithheld
	}
	h.Event, h.Key = event, protectPluginIdentity(h.Key)
	h.Server, h.Tool = protectPluginIdentity(h.Server), protectPluginIdentity(h.Tool)
	protectEntries(h.Headers)
	protectEntries(h.Credentials)
	for i := range h.AllowedEnvVars {
		h.AllowedEnvVars[i] = protectPluginIdentity(h.AllowedEnvVars[i])
	}
}

// protectServer reduces every plugin-derived label of a server. A server whose name held a
// hash-shaped value cannot be matched against name-based policy: it is unknown.
func protectServer(s *claudecode.MCPServer) {
	name := protectPluginIdentity(s.Name)
	if name != s.Name {
		s.State, s.Reason = facts.StateUnknown, facts.ReasonIdentityWithheld
	}
	s.Name = name
	protectEntries(s.Env)
	protectEntries(s.Headers)
	protectEntries(s.Credentials)
}

// reduceVersion reads a version field: protected text, whether it was withheld, and whether the field
// is present but not a string. An absent or null field is none of these, so a malformed one is never
// mistaken for an absent one.
func reduceVersion(raw json.RawMessage) (version string, withheld, malformed bool) {
	if len(raw) == 0 || string(raw) == "null" {
		return "", false, false
	}
	var text string
	if json.Unmarshal(raw, &text) != nil {
		return "", false, true
	}
	version = protectPluginIdentity(text)
	return version, version != text, false
}

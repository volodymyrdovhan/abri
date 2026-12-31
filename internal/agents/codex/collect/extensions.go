package collect

import (
	"cmp"
	"encoding/json"
	"errors"
	"io/fs"
	"maps"
	"net/netip"
	"net/url"
	"path/filepath"
	"regexp"
	"slices"
	"strings"

	"github.com/volodymyrdovhan/abri/internal/agents/codex"
	"github.com/volodymyrdovhan/abri/internal/agents/reduce"
	"github.com/volodymyrdovhan/abri/internal/facts"
	"github.com/volodymyrdovhan/abri/internal/safefs"
)

// maxEntries bounds the servers, hooks, arguments or plugins taken from one file.
const maxEntries = 256

// Names inside a home's plugin cache (research X21) and inside a plugin.
const (
	pluginCache   = "plugins/cache"
	pluginServers = ".mcp.json"
	pluginHooks   = "hooks/hooks.json"
	hooksFile     = "hooks.json"
	// migratedSkills holds the skills Codex made from a plugin's commands when it installed it.
	migratedSkills = ".codex-plugin/migrated-command-skills"
	// agentManifest at a plugin's root, with this schema, selects a format Abri does not read.
	agentManifest = "plugin.json"
	agentSchema   = "https://agent-plugins.org/schemas/"
	// localVersion is the version folder Codex prefers over every other.
	localVersion = "local"
)

// pluginManifests are the places of a plugin's manifest, the first that exists being the one read.
var pluginManifests = []string{".codex-plugin/plugin.json", ".claude-plugin/plugin.json", ".cursor-plugin/plugin.json"}

var (
	// pluginPart is one half of a plugin id, and versionName a version folder: nothing that can
	// leave the cache.
	pluginPart  = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._+-]*$`)
	versionName = regexp.MustCompile(`^[A-Za-z0-9._+-]+$`)
	semantic    = regexp.MustCompile(`^(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)(?:-([0-9A-Za-z.-]+))?(?:\+[0-9A-Za-z.-]+)?$`)
)

var hookEvents = []string{
	"SessionStart", "SessionEnd", "PreToolUse", "PermissionRequest", "PostToolUse", "UserPromptSubmit", "Stop",
	"PreCompact", "PostCompact", "SubagentStart", "SubagentStop", "PreModelRequest", "PostModelRequest", "Interrupt",
}

func (c *collector) decodeExtensions(data []byte) (codex.Extensions, error) {
	var out codex.Extensions
	doc, err := table(data)
	if err != nil {
		return out, err
	}
	d := &decoder{}
	if servers, ok := d.sub(doc, "mcp_servers"); ok {
		out.Servers = c.servers(d, servers)
	}
	if hooks, ok := d.sub(doc, "hooks"); ok {
		// The state table records which hooks were reviewed; it is not an event.
		delete(hooks, "state")
		out.Hooks = c.hooks(d, hooks)
	}
	if features, ok := d.sub(doc, "features"); ok {
		for _, key := range []string{"codex_hooks", "hooks"} {
			if v, set := features[key]; set {
				b, isBool := v.(bool)
				d.bad = d.bad || !isBool
				out.HooksFeature = &b
			}
		}
	}
	if plugins, ok := d.sub(doc, "plugins"); ok {
		for _, id := range slices.Sorted(maps.Keys(plugins)) {
			entry, ok := d.sub(plugins, id)
			if ok && strings.Contains(id, "@") {
				out.Plugins = append(out.Plugins, codex.PluginEntry{ID: id, Enabled: d.enabled(entry)})
			}
		}
	}
	if markets, ok := d.sub(doc, "marketplaces"); ok {
		for _, name := range slices.Sorted(maps.Keys(markets)) {
			if entry, ok := d.sub(markets, name); ok {
				m := codex.Marketplace{Name: name}
				if t := d.word(entry, "source_type"); t != nil && (*t == "git" || *t == "local") {
					m.SourceType = *t
				}
				out.Marketplaces = append(out.Marketplaces, m)
			}
		}
	}
	if _, ok := doc["notify"]; ok {
		out.Notify = c.notify(d.words(doc, "notify"))
	}
	out.Literals = c.literals(d, doc)
	out.EnvNames = shellEnvNames(doc)
	if d.bad || len(out.Servers) > maxEntries || len(out.Hooks) > maxEntries || len(out.Plugins) > maxEntries {
		return codex.Extensions{}, errMalformed
	}
	return out, nil
}

// notify reduces the argument list of the notify program.
func (c *collector) notify(argv []string) *codex.Notify {
	n := &codex.Notify{}
	if len(argv) == 0 || argv[0] == "" {
		return n
	}
	// The program's name alone: a path with spaces is one argument, not a command line.
	n.Command = reduce.Program(argv[0], c.names)
	if literalIn(reduce.Arguments(argv[1:], c.names)) {
		n.Literals = []string{"args"}
	}
	if r := reduce.PackageRunner(argv[0], argv[1:], c.runners); r.Recognised {
		n.Runner, n.RunnerResult, n.Package = r.Launcher, r.Result, reduce.Command(r.Pkg, c.names)
	}
	return n
}

// literals are the credentials of the model providers, the shell environment policy and the
// telemetry exporters.
func (c *collector) literals(d *decoder, doc map[string]any) []codex.Literal {
	var out []codex.Literal
	add := func(owner string, table map[string]any, keys ...string) {
		var settings []string
		for _, key := range keys {
			settings = append(settings, c.literalValues(d, table, key)...)
		}
		if token, ok := table["experimental_bearer_token"].(string); ok && literalValue(token) {
			settings = append(settings, "experimental_bearer_token")
		}
		if len(settings) > 0 && len(out) < maxEntries {
			out = append(out, codex.Literal{Owner: owner, Settings: settings})
		}
	}
	if providers, ok := d.sub(doc, "model_providers"); ok {
		for _, id := range slices.Sorted(maps.Keys(providers)) {
			if provider, ok := d.sub(providers, id); ok {
				add("model_providers."+id, provider, "http_headers", "query_params")
			}
		}
	}
	if policy, ok := d.sub(doc, "shell_environment_policy"); ok {
		add("shell_environment_policy", policy, "set")
	}
	if otel, ok := d.sub(doc, "otel"); ok {
		// An exporter is a word or a table naming its kind.
		for _, key := range []string{"exporter", "trace_exporter", "metrics_exporter"} {
			kinds, ok := otel[key].(map[string]any)
			if !ok {
				continue
			}
			for _, kind := range slices.Sorted(maps.Keys(kinds)) {
				if exporter, ok := kinds[kind].(map[string]any); ok {
					add("otel."+key, exporter, "headers")
				}
			}
		}
	}
	return out
}

// literalValues names the credential-named entries of a table that hold a value as written.
func (c *collector) literalValues(d *decoder, entry map[string]any, key string) []string {
	values, ok := d.sub(entry, key)
	if !ok {
		return nil
	}
	var out []string
	for _, field := range slices.Sorted(maps.Keys(values)) {
		value, ok := values[field].(string)
		named := reduce.CredentialNamed(reduce.Normalise(field), c.names) || strings.EqualFold(field, "authorization")
		if ok && named && literalValue(value) {
			out = append(out, key+"."+field)
		}
	}
	return out
}

func literalValue(value string) bool {
	form, _ := reduce.ValueForm(value)
	return form == reduce.FormLiteral && !reduce.ShellReference.MatchString(value)
}

// enabled is the switch of an entry, nil when it sets none.
func (d *decoder) enabled(m map[string]any) *bool {
	v, ok := m["enabled"]
	if !ok {
		return nil
	}
	b, ok := v.(bool)
	if !ok {
		d.bad = true
		return nil
	}
	return &b
}

func (c *collector) servers(d *decoder, m map[string]any) []codex.Server {
	var out []codex.Server
	for _, name := range slices.Sorted(maps.Keys(m)) {
		entry, ok := m[name].(map[string]any)
		if !ok {
			out = append(out, codex.Server{Name: name, Invalid: true})
			continue
		}
		out = append(out, c.server(d, name, entry))
	}
	return out
}

func (c *collector) server(parent *decoder, name string, entry map[string]any) codex.Server {
	d := &decoder{}
	s := codex.Server{Name: name, Enabled: d.enabled(entry)}
	if w := d.word(entry, "default_tools_approval_mode"); w != nil {
		s.Approval = *w
	}
	if tools, ok := d.sub(entry, "tools"); ok {
		for _, tool := range tools {
			if t, ok := tool.(map[string]any); ok && t["approval_mode"] == "approve" {
				s.ApprovedTools++
			}
		}
	}
	var args []string
	if _, ok := entry["args"]; ok {
		args, s.HasArgs = d.words(entry, "args"), true
	}
	_, s.HasCommand = entry["command"]
	if command := d.word(entry, "command"); command != nil {
		s.Command = reduce.Program(*command, c.names)
		if strings.Contains(reduce.Command(*command, c.names), "<literal>") {
			s.Literals = append(s.Literals, "command")
		}
		if slices.Contains(reduce.Arguments(args, c.names), "<literal>") || literalIn(reduce.Arguments(args, c.names)) {
			s.Literals = append(s.Literals, "args")
		}
		if r := reduce.PackageRunner(*command, args, c.runners); r.Recognised {
			s.Runner, s.RunnerResult, s.Package = r.Launcher, r.Result, reduce.Command(r.Pkg, c.names)
		}
		s.Use = c.lookup(*command, args, false)
	} else {
		s.ArgWords = reduce.Arguments(args, c.names)
	}
	s.EnvNames, s.WorkingDirectory = entryEnv(entry)
	_, s.HasURL = entry["url"]
	if raw := d.word(entry, "url"); raw != nil {
		u, err := url.Parse(*raw)
		if err != nil || u.Hostname() == "" || strings.Contains(*raw, "${") {
			s.Invalid = true
		} else {
			s.Scheme, s.Host = strings.ToLower(u.Scheme), strings.ToLower(u.Hostname())
			s.Loopback = loopback(s.Host)
			if u.User != nil || literalIn([]string{reduce.Command("?"+u.RawQuery, c.names)}) {
				s.Literals = append(s.Literals, "url")
			}
		}
	}
	for _, key := range []string{"env", "http_headers"} {
		s.Literals = append(s.Literals, c.literalValues(d, entry, key)...)
	}
	if helper := d.word(entry, "http_headers_helper"); helper != nil && strings.TrimSpace(*helper) != "" {
		s.HeadersHelper = true
		if strings.Contains(reduce.Command(*helper, c.names), "<literal>") {
			s.Literals = append(s.Literals, "http_headers_helper")
		}
	}
	s.Literals = append(s.Literals, clientSecrets(d, entry)...)
	s.Invalid = s.Invalid || d.bad || (s.Command == "") == (s.Scheme == "")
	parent.bad = parent.bad || len(args) > maxEntries
	return s
}

// clientSecrets names the OAuth client secrets written as values. A plugin's file may spell the key
// in camel case, which Codex renames.
func clientSecrets(d *decoder, entry map[string]any) []string {
	oauth, ok := d.sub(entry, "oauth")
	if !ok {
		return nil
	}
	var out []string
	for _, key := range []string{"client_secret", "clientSecret"} {
		if value, ok := oauth[key].(string); ok && literalValue(value) {
			out = append(out, "oauth."+key)
		}
	}
	return out
}

func literalIn(words []string) bool {
	return slices.ContainsFunc(words, func(w string) bool { return strings.Contains(w, "<literal>") })
}

func loopback(host string) bool {
	ip, err := netip.ParseAddr(host)
	return host == "localhost" || err == nil && ip.IsLoopback()
}

// hooks reads the event tables of hooks.json or of [hooks].
func (c *collector) hooks(d *decoder, events map[string]any) []codex.Hook {
	var out []codex.Hook
	for _, event := range slices.Sorted(maps.Keys(events)) {
		groups, ok := events[event].([]any)
		if !ok || !slices.Contains(hookEvents, event) {
			d.bad = d.bad || !ok
			continue
		}
		for g, raw := range groups {
			group, ok := raw.(map[string]any)
			handlers, listed := group["hooks"].([]any)
			if !ok || !listed || len(out)+len(handlers) > maxEntries {
				d.bad = true
				return nil
			}
			for i, raw := range handlers {
				out = append(out, c.hook(event, g, i, raw))
			}
		}
	}
	return out
}

func (c *collector) hook(event string, group, index int, raw any) codex.Hook {
	h := codex.Hook{Event: event, Group: group, Index: index}
	entry, ok := raw.(map[string]any)
	if !ok {
		h.Invalid = true
		return h
	}
	h.Type, _ = entry["type"].(string)
	switch h.Type {
	case "command":
		command, ok := entry["command"].(string)
		if !ok {
			h.Invalid = true
			return h
		}
		reduced := reduce.Command(command, c.names)
		h.Command = reduce.ShellProgram(command, c.names)
		if strings.Contains(reduced, "<literal>") {
			h.Literals = []string{"command"}
		}
		if r := reduce.HookPackageRunner(command, nil, c.runners); r.Recognised {
			h.Runner, h.RunnerResult, h.Package = r.Launcher, r.Result, reduce.Command(r.Pkg, c.names)
		}
		h.Use = c.lookup(command, nil, true)
	case "mcp_tool":
		server, hasServer := entry["server"].(string)
		tool, hasTool := entry["tool"].(string)
		if !hasServer || !hasTool {
			h.Invalid = true
			return h
		}
		// Codex skips these with a warning.
		h.Skipped = event == "SessionEnd" || strings.TrimSpace(server) == "" || strings.TrimSpace(tool) == ""
		// The handler's kind stands where a command hook names its program; the server and tool
		// are not kept.
		h.Command = h.Type
	case "prompt", "agent":
	default:
		h.Type, h.Invalid = "unknown", true
	}
	return h
}

// jsonObject reads one JSON file below dir as an object.
func (c *collector) jsonObject(dir, name string) (map[string]any, error) {
	data, err := c.read(dir, name)
	if err != nil {
		return nil, err
	}
	var doc map[string]any
	if json.Unmarshal(data, &doc) != nil || doc == nil {
		return nil, errMalformed
	}
	return doc, nil
}

func (c *collector) hooksJSON(dir, name string) ([]codex.Hook, error) {
	doc, err := c.jsonObject(dir, name)
	if err != nil {
		return nil, err
	}
	d := &decoder{}
	var hooks []codex.Hook
	if events, ok := d.sub(doc, "hooks"); ok {
		hooks = c.hooks(d, events)
	}
	if d.bad {
		return nil, errMalformed
	}
	return hooks, nil
}

// hookFiles is the hooks.json of one configuration folder, when there is one.
func (c *collector) hookFiles(configDir, shownDir, scope string) []codex.HookFile {
	hooks, err := c.hooksJSON(configDir, hooksFile)
	if errors.Is(err, safefs.ErrNotFound) {
		return nil
	}
	shown := ""
	if shownDir != "" {
		shown = shownDir + "/" + hooksFile
	}
	return []codex.HookFile{{Source: c.source(filepath.Join(configDir, hooksFile), shown, scope, err), Hooks: hooks}}
}

// plugins reads the installed copy of every plugin a configuration file names.
func (c *collector) plugins(home string, h codex.Home) []codex.Plugin {
	docs := []codex.Document{h.User}
	for _, p := range h.Profiles {
		docs = append(docs, p.Document)
	}
	for _, projects := range append([][]codex.Project{h.Projects}, profileProjects(h)...) {
		for _, p := range projects {
			for _, f := range p.Folders {
				docs = append(docs, f.Config)
			}
		}
	}
	var ids []string
	for _, doc := range docs {
		for _, p := range doc.Extensions.Plugins {
			ids = append(ids, p.ID)
		}
	}
	slices.Sort(ids)
	ids = slices.Compact(ids)
	if len(ids) > maxEntries {
		ids = ids[:maxEntries]
	}
	var out []codex.Plugin
	for _, id := range ids {
		out = append(out, c.plugin(home, id))
	}
	return out
}

func profileProjects(h codex.Home) [][]codex.Project {
	var out [][]codex.Project
	for _, p := range h.Profiles {
		out = append(out, p.Projects)
	}
	return out
}

func (c *collector) plugin(home, id string) codex.Plugin {
	p := codex.Plugin{ID: id}
	name, market, _ := strings.Cut(id, "@")
	base := filepath.Join(home, filepath.FromSlash(pluginCache), market, name)
	var err error
	if !pluginPart.MatchString(name) || !pluginPart.MatchString(market) {
		base, err = filepath.Join(home, filepath.FromSlash(pluginCache)), safefs.ErrOutsideScope
	}
	var versions []string
	if err == nil {
		versions, err = c.folders(base)
	}
	version := activeVersion(versions)
	if err == nil && version == "" {
		err = safefs.ErrNotFound
	}
	if err != nil {
		p.Source = c.source(base, "", scopePlugin, err)
		return p
	}
	dir := filepath.Join(base, version)
	manifest, err := c.pluginManifest(dir)
	if errors.Is(err, safefs.ErrNotFound) {
		// Codex loads nothing of a plugin without a manifest.
		p.Source = c.source(dir, "", scopePlugin, safefs.ErrNotFound)
		return p
	}
	p.Version = version
	p.Source = c.source(dir, "", scopePlugin, err)
	if err != nil {
		return p
	}
	p.ServerSource, p.Servers = c.pluginServerList(dir, manifest)
	p.HookFiles = c.pluginHookFiles(dir, manifest)
	// Codex names a plugin's skill after the plugin too, which is how a setting turns it off.
	space, _ := manifest["name"].(string)
	if strings.TrimSpace(space) == "" {
		space = version
	}
	for _, skills := range append(manifestPaths(manifest["skills"], skillsDir), migratedSkills) {
		for _, s := range c.tree(filepath.Join(dir, filepath.FromSlash(skills)), "", scopePlugin, skillTree) {
			s.Name = space + ":" + s.Name
			p.Instructions = append(p.Instructions, s)
		}
	}
	return p
}

// activeVersion picks the installed copy Codex loads: "local" when there is one, else the highest
// version (research X21).
func activeVersion(versions []string) string {
	versions = slices.DeleteFunc(slices.Clone(versions), func(v string) bool {
		return v == "." || v == ".." || !versionName.MatchString(v)
	})
	switch {
	case len(versions) == 0:
		return ""
	case slices.Contains(versions, localVersion):
		return localVersion
	default:
		return slices.MaxFunc(versions, compareVersions)
	}
}

// compareVersions orders two semantic versions by precedence, and anything else as text.
func compareVersions(a, b string) int {
	left, right := semantic.FindStringSubmatch(a), semantic.FindStringSubmatch(b)
	if left == nil || right == nil {
		return strings.Compare(a, b)
	}
	for i := 1; i <= 3; i++ {
		if c := compareNumbers(left[i], right[i]); c != 0 {
			return c
		}
	}
	// A release is above its pre-releases.
	switch {
	case left[4] == right[4]:
		return strings.Compare(a, b)
	case left[4] == "":
		return 1
	case right[4] == "":
		return -1
	}
	return slices.CompareFunc(strings.Split(left[4], "."), strings.Split(right[4], "."), func(x, y string) int {
		numeric := func(s string) bool { return strings.Trim(s, "0123456789") == "" }
		switch {
		case numeric(x) && numeric(y):
			return compareNumbers(x, y)
		case numeric(x):
			return -1
		case numeric(y):
			return 1
		}
		return strings.Compare(x, y)
	})
}

// compareNumbers orders two decimal numbers of any length.
func compareNumbers(a, b string) int {
	a, b = strings.TrimLeft(a, "0"), strings.TrimLeft(b, "0")
	return cmp.Or(cmp.Compare(len(a), len(b)), strings.Compare(a, b))
}

// pluginManifest reads the manifest Codex would read. ErrNotFound means there is none.
func (c *collector) pluginManifest(dir string) (map[string]any, error) {
	root, err := c.jsonObject(dir, agentManifest)
	switch {
	case err == nil:
		if schema, _ := root["$schema"].(string); strings.HasPrefix(schema, agentSchema) {
			return nil, errUnsupported
		}
	case !errors.Is(err, safefs.ErrNotFound):
		return nil, err
	}
	for _, path := range pluginManifests {
		manifest, err := c.jsonObject(filepath.Join(dir, filepath.Dir(path)), filepath.Base(path))
		if !errors.Is(err, safefs.ErrNotFound) {
			return manifest, err
		}
	}
	return nil, safefs.ErrNotFound
}

// manifestPath is a path a manifest names: it starts with "./" and stays inside the plugin. Codex
// ignores any other.
func manifestPath(v any) (string, bool) {
	s, ok := v.(string)
	rest, relative := strings.CutPrefix(s, "./")
	if !ok || !relative || !fs.ValidPath(strings.TrimSuffix(rest, "/")) || strings.TrimSuffix(rest, "/") == "." {
		return "", false
	}
	return strings.TrimSuffix(rest, "/"), true
}

// manifestPaths are the paths a manifest key names, a string or a list, else the default.
func manifestPaths(v any, def string) []string {
	list, ok := v.([]any)
	if !ok {
		list = []any{v}
	}
	var out []string
	for _, item := range list {
		if path, ok := manifestPath(item); ok && len(out) < maxEntries {
			out = append(out, path)
		}
	}
	if len(out) == 0 {
		return []string{def}
	}
	return out
}

// pluginJSON reads one file a plugin names, by its path inside the plugin.
func (c *collector) pluginJSON(dir, path string) (map[string]any, error) {
	full := filepath.Join(dir, filepath.FromSlash(path))
	return c.jsonObject(filepath.Dir(full), filepath.Base(full))
}

// pluginServerList reads the MCP servers of a plugin: the object the manifest holds, else the file
// it names, else the default file (research X21).
func (c *collector) pluginServerList(dir string, manifest map[string]any) (facts.Source, []codex.Server) {
	// Servers the manifest holds are told with the plugin's folder as their source.
	path := "."
	doc, inline := manifest["mcpServers"].(map[string]any)
	var err error
	if !inline {
		path = pluginServers
		if named, ok := manifestPath(manifest["mcpServers"]); ok {
			path = named
		}
		doc, err = c.pluginJSON(dir, path)
	}
	full := filepath.Join(dir, filepath.FromSlash(path))
	var servers []codex.Server
	if err == nil {
		d := &decoder{}
		if wrapped, ok := doc["mcpServers"].(map[string]any); ok {
			doc = wrapped
		}
		servers = c.servers(d, doc)
		if d.bad || len(servers) > maxEntries {
			servers, err = nil, errMalformed
		}
	}
	if errors.Is(err, safefs.ErrNotFound) {
		err = nil
	}
	return c.source(full, "", scopePlugin, err), servers
}

// pluginHookFiles reads the hooks of a plugin: the objects the manifest holds, else the files it
// names, else the default file. A missing default file is no hook.
func (c *collector) pluginHookFiles(dir string, manifest map[string]any) []codex.HookFile {
	var inline []map[string]any
	switch v := manifest["hooks"].(type) {
	case map[string]any:
		inline = []map[string]any{v}
	case []any:
		for _, item := range v {
			if m, ok := item.(map[string]any); ok {
				inline = append(inline, m)
			}
		}
	}
	var out []codex.HookFile
	if len(inline) > 0 {
		var hooks []codex.Hook
		d := &decoder{}
		for i, file := range inline {
			events, ok := d.sub(file, "hooks")
			if !ok {
				continue
			}
			for _, h := range c.hooks(d, events) {
				// Each inline object numbers its groups from 0.
				h.Group += i * maxEntries
				hooks = append(hooks, h)
			}
		}
		var err error
		if d.bad || len(hooks) > maxEntries {
			hooks, err = nil, errMalformed
		}
		return []codex.HookFile{{Source: c.source(dir, "", scopePlugin, err), Hooks: hooks}}
	}
	for _, path := range manifestPaths(manifest["hooks"], pluginHooks) {
		full := filepath.Join(dir, filepath.FromSlash(path))
		hooks, err := c.hooksJSON(filepath.Dir(full), filepath.Base(full))
		if errors.Is(err, safefs.ErrNotFound) {
			continue
		}
		out = append(out, codex.HookFile{Source: c.source(full, "", scopePlugin, err), Hooks: hooks})
	}
	return out
}

// folders names the directories of a directory.
func (c *collector) folders(dir string) ([]string, error) {
	root, err := c.dir(dir)
	if err != nil {
		return nil, err
	}
	defer func() { _ = root.Close() }()
	entries, err := root.ReadDir(".")
	if err != nil {
		return nil, err
	}
	var names []string
	for _, e := range entries {
		if e.IsDir() && !strings.HasPrefix(e.Name(), ".") {
			names = append(names, e.Name())
		}
	}
	return names, nil
}

// lookup judges a command for the latest version check from its words as written, and keeps the
// reduced form of what it names.
func (c *collector) lookup(command string, args []string, shell bool) *facts.PackageUse {
	use, ok := reduce.Lookup(command, args, c.runners, shell)
	if !ok {
		return nil
	}
	use.Reference = reduce.Command(use.Reference, c.names)
	use.Words = reduce.Arguments(use.Words, c.names)
	return &use
}

// entryEnv names the variables a server entry sets or forwards, never their values, and says
// whether it starts in a folder of its own.
func entryEnv(entry map[string]any) ([]string, bool) {
	var names []string
	if env, ok := entry["env"].(map[string]any); ok {
		names = slices.Sorted(maps.Keys(env))
	}
	forwarded, _ := entry["env_vars"].([]any)
	for _, item := range forwarded {
		if name, ok := item.(string); ok {
			names = append(names, name)
		} else if table, ok := item.(map[string]any); ok {
			if name, ok := table["name"].(string); ok {
				names = append(names, name)
			}
		}
	}
	_, cwd := entry["cwd"]
	return names, cwd
}

// shellEnvNames names the variables that shell_environment_policy.set gives to commands.
func shellEnvNames(doc map[string]any) []string {
	policy, _ := doc["shell_environment_policy"].(map[string]any)
	set, _ := policy["set"].(map[string]any)
	if len(set) == 0 {
		return nil
	}
	return slices.Sorted(maps.Keys(set))
}

package collect

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"maps"
	"net/netip"
	"net/url"
	"path"
	"regexp"
	"slices"
	"strings"
	"unicode"

	"github.com/volodymyrdovhan/abri/internal/agents/antigravity"
	"github.com/volodymyrdovhan/abri/internal/agents/reduce"
	"github.com/volodymyrdovhan/abri/internal/facts"
)

const (
	// maxFileBytes bounds one file.
	maxFileBytes = 1 << 20
	// maxEntries bounds the servers, hooks, rules, plugins or files taken from one place.
	maxEntries = 256
	// maxDepth bounds the walk of a decoded document.
	maxDepth = 64

	keyURL     = "url"
	keyCommand = "command"
	keyHooks   = "hooks"
)

var (
	errMalformed   = errors.New("malformed")
	errUnsupported = errors.New("unsupported")
	errHardLinked  = errors.New("hard linked")
)

// permissionRule is action(target), with no space before the parenthesis.
var permissionRule = regexp.MustCompile(`^(read_file|write_file|read_url|execute_url|command|unsandboxed|mcp)\((.+)\)$`)

// object decodes one JSON object. The decoder's error quotes the file, so it is never passed on.
func object(data []byte) (map[string]any, error) {
	var doc map[string]any
	if json.Unmarshal(bytes.TrimPrefix(data, []byte("\xef\xbb\xbf")), &doc) != nil || doc == nil {
		return nil, errMalformed
	}
	return doc, nil
}

// repeated says whether an object gives a key twice: only the last is decoded, and which one
// Antigravity takes is not known. The data must already have been decoded.
func repeated(data []byte) bool {
	dec := json.NewDecoder(bytes.NewReader(bytes.TrimPrefix(data, []byte("\xef\xbb\xbf"))))
	// One entry for each open object or array: the keys seen, nil for an array, and whether a key is next.
	type level struct {
		keys map[string]bool
		key  bool
	}
	var open []level
	for {
		t, err := dec.Token()
		if err != nil {
			return !errors.Is(err, io.EOF)
		}
		if n := len(open) - 1; n >= 0 && open[n].key {
			if name, ok := t.(string); ok {
				// Keys are compared without case, as some decoders do.
				name = strings.ToLower(name)
				if open[n].keys[name] {
					return true
				}
				open[n].keys[name], open[n].key = true, false
				continue
			}
		}
		switch t {
		case json.Delim('{'):
			open = append(open, level{map[string]bool{}, true})
			continue
		case json.Delim('['):
			open = append(open, level{})
			continue
		case json.Delim('}'), json.Delim(']'):
			open = open[:len(open)-1]
		}
		// A value has ended.
		if n := len(open) - 1; n >= 0 {
			open[n].key = open[n].keys != nil
		}
	}
}

// decoder records that some key had a type the documentation does not give it.
type decoder struct{ bad bool }

func value[T any](d *decoder, m map[string]any, key string) *T {
	v, ok := m[key]
	if !ok {
		return nil
	}
	t, ok := v.(T)
	if !ok {
		d.bad = true
		return nil
	}
	return &t
}

func (d *decoder) sub(m map[string]any, key string) map[string]any {
	if v := value[map[string]any](d, m, key); v != nil {
		return *v
	}
	return nil
}

func (d *decoder) list(m map[string]any, key string) []any {
	if v := value[[]any](d, m, key); v != nil {
		return *v
	}
	return nil
}

func (d *decoder) on(m map[string]any, key string) bool {
	v := value[bool](d, m, key)
	return v != nil && *v
}

func (d *decoder) words(m map[string]any, key string) []string {
	var out []string
	for _, item := range d.list(m, key) {
		s, ok := item.(string)
		if !ok {
			d.bad = true
			return nil
		}
		out = append(out, s)
	}
	return out
}

// settings keeps the keys Abri reads. A key of the wrong type makes the file malformed: the CLI asks
// what to do with such a file, so what applies is not known.
func (c *collector) settings(data []byte) (antigravity.Settings, error) {
	doc, err := object(data)
	if err != nil {
		return antigravity.Settings{}, err
	}
	d := &decoder{}
	s := antigravity.Settings{
		Mode: value[string](d, doc, "agentMode"), Permission: value[string](d, doc, "toolPermission"),
		Sandbox: value[bool](d, doc, "enableTerminalSandbox"), NonWorkspace: value[bool](d, doc, "allowNonWorkspaceAccess"),
		Trusted: d.words(doc, "trustedWorkspaces"),
	}
	permissions := d.sub(doc, "permissions")
	for _, decision := range []string{antigravity.DecisionDeny, antigravity.DecisionAsk, antigravity.DecisionAllow} {
		for _, text := range d.words(permissions, decision) {
			if r, ok := rule(text, decision, c.readers); ok {
				s.Rules = append(s.Rules, r)
			}
		}
	}
	for _, key := range []string{"statusLine", "title"} {
		// A boolean switches the built-in one, and runs no program.
		if _, isSwitch := doc[key].(bool); isSwitch {
			continue
		}
		entry := d.sub(doc, key)
		command := value[string](d, entry, keyCommand)
		if command == nil || strings.TrimSpace(*command) == "" {
			continue
		}
		enabled := value[bool](d, entry, "enabled")
		p := antigravity.Program{Key: key, Enabled: enabled == nil || *enabled}
		p.Command, p.Literals, p.Runner, p.RunnerResult, p.Package = c.shell(*command)
		s.Programs = append(s.Programs, p)
	}
	if proxy := d.sub(d.sub(doc, "sandboxProxy"), "http"); proxy != nil {
		if password := value[string](d, proxy, "password"); password != nil && literalValue(*password) {
			s.Literals = append(s.Literals, "sandboxProxy.http.password")
		}
	}
	if d.bad || len(s.Rules) > maxRules {
		return antigravity.Settings{}, errMalformed
	}
	return s, nil
}

// maxRules bounds the permission rules, which are compared with each other.
const maxRules = 1000

// rule reads one permission rule, reduced. readers are the programs that print files. The CLI ignores
// what it cannot parse, and so does this.
func rule(text, decision string, readers []string) (antigravity.Rule, bool) {
	m := permissionRule.FindStringSubmatch(text)
	if m == nil {
		return antigravity.Rule{}, false
	}
	r := antigravity.Rule{Action: m[1], Decision: decision}
	target := strings.TrimSpace(m[2])
	switch {
	case target == "*":
		r.All = true
	case r.Action == antigravity.ActionCommand || r.Action == antigravity.ActionUnsandboxed:
		if text, ok := strings.CutPrefix(target, "regex:"); ok {
			p := newPattern(text)
			r.Regex, r.Prints = true, p.prints(readers)
			// A rule that restricts must take in every command to count as one for all of them; for a
			// rule that allows, taking in commands nobody would name is enough.
			r.All = p.every() || decision == antigravity.DecisionAllow && p.anyName()
			break
		}
		r.Words = reduce.Words(strings.Fields(target))
		// The first word is kept as the program, so it must not be able to hold a value.
		if len(r.Words) > 0 && strings.ContainsAny(r.Words[0], "=:@") {
			r.Words[0] = reduce.Reduced
		}
		r.Prints = wordsPrint(r.Words, readers)
	case r.Action == antigravity.ActionReadURL || r.Action == antigravity.ActionExecuteURL:
		r.Target = host(target)
	default:
		r.Target = target
	}
	return r, r.All || r.Regex || len(r.Words) > 0 || r.Target != ""
}

// host is the host name of a domain target, which may be written as a URL.
func host(target string) string {
	if !strings.Contains(target, "://") {
		target = "https://" + target
	}
	u, err := url.Parse(target)
	if err != nil {
		return ""
	}
	return strings.ToLower(u.Hostname())
}

// configKeys are the entries of the shared config.json that the documentation describes.
var configKeys = []string{"$schema", "plugins", "sidecars"}

// shape is the form of a JSON value that is known to hold no permission: a type, or the only keys an
// object may have.
type shape func(any) bool

func is[T any](v any) bool {
	_, ok := v.(T)
	return ok
}

// migrated is a flag that says older grants were moved. False leaves open where they are.
func migrated(v any) bool { return v == true }

func only(keys map[string]shape) shape {
	return func(v any) bool {
		m, ok := v.(map[string]any)
		if !ok {
			return false
		}
		for key, item := range m {
			if fits := keys[key]; fits == nil || !fits(item) {
				return false
			}
		}
		return true
	}
}

// with is a shape that must also have a key.
func with(key string, fits shape) shape {
	return func(v any) bool {
		m, _ := v.(map[string]any)
		_, ok := m[key]
		return ok && fits(v)
	}
}

// userSettings is what agy 1.6.2 writes beside the plugins. The documentation does not describe it.
var userSettings = with("permissionGrantsV2Migrated", only(map[string]shape{
	"conversationWidth":           is[string],
	"permissionGrantsV2Migrated":  migrated,
	"remoteControlHostname":       is[string],
	"sandboxEnabledAtV2Migration": is[bool],
}))

// config reads which plugins the shared config.json turns on or off, and whether it may hold permission
// rules. Their layout is not documented, so any other entry that is not empty may be one, except the
// user settings in the one form that was seen.
func (c *collector) config(data []byte) (plugins map[string]bool, rules bool, err error) {
	doc, err := object(data)
	if err != nil {
		return nil, false, err
	}
	d := &decoder{}
	plugins = map[string]bool{}
	entries := d.sub(doc, "plugins")
	for name := range entries {
		if enabled := value[bool](d, d.sub(entries, name), "enabled"); enabled != nil {
			plugins[name] = *enabled
		}
	}
	if d.bad {
		return nil, false, errMalformed
	}
	// Beside the user settings no unknown entry passes, empty or not: the file is then not as seen.
	settings, seen := doc["userSettings"]
	rules = seen && !userSettings(settings)
	for key, v := range doc {
		if key != "userSettings" && !slices.Contains(configKeys, key) {
			rules = rules || seen || !empty(v)
		}
	}
	return plugins, rules || repeated(data) || holdsRule(doc, 0), nil
}

func empty(v any) bool {
	switch x := v.(type) {
	case nil:
		return true
	case string:
		return x == ""
	case []any:
		return len(x) == 0
	case map[string]any:
		return len(x) == 0
	}
	return false
}

func holdsRule(v any, depth int) bool {
	if depth > maxDepth {
		return true
	}
	switch x := v.(type) {
	case string:
		return permissionRule.MatchString(x)
	case []any:
		return slices.ContainsFunc(x, func(item any) bool { return holdsRule(item, depth+1) })
	case map[string]any:
		for key, item := range x {
			if permissionRule.MatchString(key) || holdsRule(item, depth+1) {
				return true
			}
		}
	}
	return false
}

// projectFile reads one file of the projects folder, and returns the folders it lists. Anything but
// the form agy 1.6.2 writes for a project without permissions may hold rules.
func projectFile(data []byte) ([]string, error) {
	doc, err := object(data)
	if err != nil {
		return nil, err
	}
	var folders []string
	folder := func(v any) bool {
		uri, _ := v.(string)
		u, err := url.Parse(uri)
		// A name beyond ASCII can be written in more than one way.
		if err != nil || u.Scheme != "file" || u.Host != "" || !path.IsAbs(u.Path) || strings.ContainsFunc(u.Path, func(r rune) bool { return r > unicode.MaxASCII }) {
			return false
		}
		folders = append(folders, path.Clean(u.Path))
		return true
	}
	resource := with("folderUri", only(map[string]shape{"folderUri": folder}))
	fits := only(map[string]shape{
		"id": is[string], "name": is[string], "isWorkspaceOnly": is[bool],
		"projectResources": only(map[string]shape{"resources": func(v any) bool {
			list, ok := v.([]any)
			return ok && len(list) <= maxEntries && !slices.ContainsFunc(list, func(item any) bool { return !resource(item) })
		}}),
		"permissionGrants": with("v2Migrated", only(map[string]shape{"v2Migrated": migrated})),
		"settings":         only(nil),
	})
	if !fits(doc) || holdsRule(doc, 0) || repeated(data) {
		return nil, errUnsupported
	}
	return folders, nil
}

// shell reduces a command line that a shell runs.
func (c *collector) shell(command string) (program string, literals []string, runner, result, pkg string) {
	reduced := reduce.Command(command, c.names)
	program = reduce.ShellProgram(command, c.names)
	if strings.Contains(reduced, "<literal>") {
		literals = []string{keyCommand}
	}
	if r := reduce.HookPackageRunner(command, nil, c.runners); r.Recognised {
		runner, result, pkg = r.Launcher, r.Result, reduce.Command(r.Pkg, c.names)
	}
	return program, literals, runner, result, pkg
}

// servers reads an mcp_config.json.
func (c *collector) servers(data []byte) ([]antigravity.Server, error) {
	// agy creates the file empty.
	if len(data) == 0 {
		return nil, nil
	}
	doc, err := object(data)
	if err != nil {
		return nil, err
	}
	d := &decoder{}
	entries := d.sub(doc, "mcpServers")
	if d.bad || len(entries) > maxEntries {
		return nil, errMalformed
	}
	var out []antigravity.Server
	for _, name := range slices.Sorted(maps.Keys(entries)) {
		entry, ok := entries[name].(map[string]any)
		if !ok {
			out = append(out, antigravity.Server{Name: name, Invalid: true})
			continue
		}
		out = append(out, c.server(name, entry))
	}
	return out, nil
}

func (c *collector) server(name string, entry map[string]any) antigravity.Server {
	d := &decoder{}
	s := antigravity.Server{Name: name, Disabled: d.on(entry, "disabled")}
	args := d.words(entry, "args")
	if command := value[string](d, entry, keyCommand); command != nil {
		reduced := reduce.Command(*command, c.names)
		s.Command = reduce.Program(*command, c.names)
		if strings.Contains(reduced, "<literal>") {
			s.Literals = append(s.Literals, keyCommand)
		}
		if literalIn(reduce.Arguments(args, c.names)) {
			s.Literals = append(s.Literals, "args")
		}
		if r := reduce.PackageRunner(*command, args, c.runners); r.Recognised {
			s.Runner, s.RunnerResult, s.Package = r.Launcher, r.Result, reduce.Command(r.Pkg, c.names)
		}
		s.Use = c.lookup(*command, args, false)
	}
	raw, key := value[string](d, entry, "serverUrl"), "serverUrl"
	if raw == nil {
		raw, key = value[string](d, entry, keyURL), keyURL
	}
	if raw != nil {
		u, err := url.Parse(*raw)
		if err != nil || u.Hostname() == "" || strings.Contains(*raw, "${") {
			d.bad = true
		} else {
			s.Scheme, s.Host = strings.ToLower(u.Scheme), strings.ToLower(u.Hostname())
			ip, err := netip.ParseAddr(s.Host)
			s.Loopback = s.Host == "localhost" || err == nil && ip.IsLoopback()
			if u.User != nil || literalIn([]string{reduce.Command("?"+u.RawQuery, c.names)}) {
				s.Literals = append(s.Literals, key)
			}
		}
	}
	for _, key := range []string{"env", "headers"} {
		s.Literals = append(s.Literals, c.literalValues(d, entry, key)...)
	}
	if secret := value[string](d, d.sub(entry, "oauth"), "clientSecret"); secret != nil && literalValue(*secret) {
		s.Literals = append(s.Literals, "oauth.clientSecret")
	}
	s.Invalid = d.bad || (s.Command == "") == (s.Scheme == "") || len(args) > maxEntries
	if env, ok := entry["env"].(map[string]any); ok {
		s.EnvNames = slices.Sorted(maps.Keys(env))
	}
	_, s.WorkingDirectory = entry["cwd"]
	return s
}

// literalValues names the credential-named entries of a table that hold a value as written.
func (c *collector) literalValues(d *decoder, entry map[string]any, key string) []string {
	values := d.sub(entry, key)
	var out []string
	for _, field := range slices.Sorted(maps.Keys(values)) {
		text, ok := values[field].(string)
		named := reduce.CredentialNamed(reduce.Normalise(field), c.names) || strings.EqualFold(field, "authorization")
		if ok && named && literalValue(text) {
			out = append(out, key+"."+field)
		}
	}
	return out
}

func literalValue(text string) bool {
	form, _ := reduce.ValueForm(text)
	return form == reduce.FormLiteral && !reduce.ShellReference.MatchString(text)
}

func literalIn(words []string) bool {
	return slices.ContainsFunc(words, func(w string) bool { return strings.Contains(w, "<literal>") })
}

// Events of hooks.json (research G29). The handlers of a tool event sit below a matcher.
var (
	toolEvents   = []string{antigravity.EventPreToolUse, "PostToolUse"}
	simpleEvents = []string{"SessionStart", "PreInvocation", "PostInvocation", "Stop"}
)

// hooks reads a hooks.json: named groups, each with its events. A handler in a place or under an event
// the documentation does not give is kept as one that is not decided.
func (c *collector) hooks(data []byte) ([]antigravity.Hook, error) {
	doc, err := object(data)
	if err != nil {
		return nil, err
	}
	d := &decoder{}
	var out []antigravity.Hook
	for _, name := range slices.Sorted(maps.Keys(doc)) {
		if _, text := doc[name].(string); text && strings.HasPrefix(name, "$") {
			// A note such as $schema.
			continue
		}
		group := d.sub(doc, name)
		enabled := value[bool](d, group, "enabled")
		add := func(event string, documented bool, handlers []any) {
			for _, raw := range handlers {
				h := antigravity.Hook{Name: name, Event: event, Index: len(out), Disabled: enabled != nil && !*enabled}
				entry, _ := raw.(map[string]any)
				kind, typed := entry["type"].(string)
				command, ok := entry[keyCommand].(string)
				if !documented || !ok || typed && kind != keyCommand {
					h.Invalid = true
				} else {
					h.Command, h.Literals, h.Runner, h.RunnerResult, h.Package = c.shell(command)
					h.Use = c.lookup(command, nil, true)
				}
				out = append(out, h)
			}
		}
		for _, event := range toolEvents {
			for _, raw := range d.list(group, event) {
				matcher, ok := raw.(map[string]any)
				if !ok {
					d.bad = true
					continue
				}
				add(event, true, d.list(matcher, keyHooks))
				for key := range matcher {
					if key != "matcher" && key != keyHooks {
						add(event, false, []any{matcher})
						break
					}
				}
			}
		}
		for _, event := range simpleEvents {
			add(event, true, d.list(group, event))
		}
		for _, event := range slices.Sorted(maps.Keys(group)) {
			if handlers, ok := group[event].([]any); ok && !slices.Contains(toolEvents, event) && !slices.Contains(simpleEvents, event) {
				add(event, false, handlers)
			}
		}
	}
	if d.bad || len(out) > maxEntries {
		return nil, errMalformed
	}
	return out, nil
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

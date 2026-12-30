package collect

import (
	"bytes"
	"encoding/json"
	"errors"
	"slices"

	"github.com/volodymyrdovhan/abri/internal/agents/claudecode"
	"github.com/volodymyrdovhan/abri/internal/facts"
	"github.com/volodymyrdovhan/abri/internal/safefs"
)

// settingsFile is the result of reading one settings file.
type settingsFile struct {
	settings claudecode.Settings
	source   facts.Source
	// configDir is the absolute CLAUDE_CONFIG_DIR value of the env block, kept only for user
	// settings (spec FR-107 exception); configDirSet says the variable was there at all.
	configDir    string
	configDirSet bool
}

// decodeOptions are the inputs the parse boundary needs besides the document.
type decodeOptions struct {
	credentialNames []string
	// updateVariables are the env names that turn automatic updates off (spec FR-211).
	updateVariables       []string
	pluginUpdateVariables []string
	// keepConfigDir keeps CLAUDE_CONFIG_DIR from the env block (user settings only).
	keepConfigDir bool
	// bases says what the file's relative paths are relative to (spec FR-223).
	bases claudecode.PathBases
}

// readSettings reads one settings file and decodes it.
func readSettings(fsys *safefs.FS, abs, display, scope string, opt decodeOptions) settingsFile {
	data, err := fsys.ReadFile(abs)
	return settingsFromRead(data, err, display, scope, opt)
}

// settingsFromRead turns the result of reading one settings file into the file's source and
// decoded keys.
func settingsFromRead(data []byte, err error, display, scope string, opt decodeOptions) settingsFile {
	src := facts.Source{ID: facts.ShortID(facts.RoleSettings, display), Path: display, Scope: scope, Role: facts.RoleSettings}
	if err != nil {
		state, reason := stateFor(err)
		src.State, src.Reason = state, reason
		return settingsFile{
			settings: claudecode.Settings{Source: src.ID, Scope: scope, State: state, Reason: reason},
			source:   src,
		}
	}
	out := decodeSettings(data, src.ID, scope, opt)
	src.State, src.Reason = out.settings.State, out.settings.Reason
	out.source = src
	return out
}

// Keys that make a managed document a policy source only when they are the policy; the others
// are about how sources combine (spec FR-202).
const (
	keyManagedBehaviour = "managedSourcesBehavior"
	keyManagedRulesOnly = "allowManagedPermissionRulesOnly"
)

// decodeSettings decodes one settings document and keeps only the keys of spec FR-102 and
// FR-203. A key of the wrong type is unknown (malformed); the rest of the document still counts.
// A key set to null counts as not set and is recorded in Nulls. Secret-bearing values are reduced
// here, so the decoded value holds none (ADR 0002). Of the managed-only keys, the managed scopes
// read them and every other scope ignores them.
func decodeSettings(data []byte, id, scope string, opt decodeOptions) settingsFile {
	out := settingsFile{settings: claudecode.Settings{Source: id, Scope: scope}}
	if nestsDeeperThan(data) {
		out.settings.State, out.settings.Reason = facts.StateUnknown, facts.ReasonOverLimit
		return out
	}
	var top map[string]json.RawMessage
	if err := json.Unmarshal(data, &top); err != nil || top == nil {
		out.settings.State, out.settings.Reason = facts.StateUnknown, facts.ReasonMalformed
		return out
	}
	s := &out.settings
	s.State = facts.StatePresent
	managed := scope == facts.ScopeManaged || scope == facts.ScopeManagedRemote
	d := &decoder{kinds: map[string]claudecode.Kind{}, nulls: map[string]bool{}}

	s.PolicyKeys = make(map[string]claudecode.Kind, len(top))
	for name, raw := range top {
		s.PolicyKeys[name] = kindOf(raw)
	}

	perms, permsState := object(d.note("permissions", top["permissions"]))
	s.DefaultMode = stringValue(d.note("permissions.defaultMode", perms["defaultMode"]), permsState)
	s.DisableBypass = stringValue(d.note("permissions.disableBypassPermissionsMode", perms["disableBypassPermissionsMode"]), permsState)
	nested := stringValue(d.note("permissions.disableAutoMode", perms["disableAutoMode"]), permsState)
	topLevel := stringValue(d.note("disableAutoMode", top["disableAutoMode"]), facts.StatePresent)
	s.DisableAutoTop, s.DisableAutoNested = topLevel, nested
	deriveDisableAuto(s)
	s.DenyInsteadOfPrompting = scopedBool(d, "permissions.denyInsteadOfPrompting", perms["denyInsteadOfPrompting"], permsState,
		scope == facts.ScopeUser || managed)
	s.AutoDuringPlan = scopedBool(d, "useAutoModeDuringPlan", top["useAutoModeDuringPlan"], facts.StatePresent,
		scope == facts.ScopeUser || scope == facts.ScopeProjectLocal || managed)
	s.Allow = reduceRules(stringList(d.note("permissions.allow", perms["allow"]), permsState), opt.credentialNames)
	s.Ask = reduceRules(stringList(d.note("permissions.ask", perms["ask"]), permsState), opt.credentialNames)
	s.Deny = reduceRules(stringList(d.note("permissions.deny", perms["deny"]), permsState), opt.credentialNames)

	s.Bases = opt.bases
	decodeSandbox(s, d, top, opt, managed)
	s.AdditionalDirs = reducePaths(
		stringList(d.note("permissions.additionalDirectories", perms["additionalDirectories"]), permsState),
		opt.credentialNames, opt.bases.Directory)
	s.BlockReads = boolValue(d.note("permissions.blockReadsOutsideWorkingDirectories", perms["blockReadsOutsideWorkingDirectories"]), permsState)
	s.SkipDangerous = boolValue(d.note("skipDangerousModePermissionPrompt", top["skipDangerousModePermissionPrompt"]), facts.StatePresent)
	s.MCPAllowAll = boolValue(d.note("enableAllProjectMcpServers", top["enableAllProjectMcpServers"]), facts.StatePresent)
	s.MCPEnabled = extensionNames(d.note("enabledMcpjsonServers", top["enabledMcpjsonServers"]))
	s.MCPDisabled = extensionNames(d.note("disabledMcpjsonServers", top["disabledMcpjsonServers"]))
	s.MCPAllowed = decodeMCPPolicy(d.note("allowedMcpServers", top["allowedMcpServers"]), opt.credentialNames)
	s.MCPDenied = decodeMCPPolicy(d.note("deniedMcpServers", top["deniedMcpServers"]), opt.credentialNames)
	s.MCPServers = claudecode.MCPSource{Source: id, Scope: scope, State: facts.StateNotFound}
	s.MCPManagedOnly = claudecode.Value{State: facts.StateNotFound}
	if managed {
		s.MCPServers = decodeMCPMap(d.note("managedMcpServers", top["managedMcpServers"]), id, scope, opt.credentialNames)
		s.MCPServers.Key = "managedMcpServers"
		for i := range s.MCPServers.Servers {
			s.MCPServers.Servers[i].Key = "managedMcpServers." + s.MCPServers.Servers[i].Name
		}
		s.MCPManagedOnly = boolValue(d.note("allowManagedMcpServersOnly", top["allowManagedMcpServersOnly"]), facts.StatePresent)
	}
	s.Hooks = decodeHooks(d.note("hooks", top["hooks"]), id, scope, opt.credentialNames)
	s.DisableHooks = boolValue(d.note("disableAllHooks", top["disableAllHooks"]), facts.StatePresent)
	s.HTTPHookURLs = decodeHTTPHookPolicy(d.note("allowedHttpHookUrls", top["allowedHttpHookUrls"]))
	s.HTTPHookEnv = extensionNames(d.note("httpHookAllowedEnvVars", top["httpHookAllowedEnvVars"]))
	s.Plugins = decodePluginSettings(d, top, id, managed, opt.credentialNames)
	s.DisableSkillShell = boolValue(d.note(claudecode.DisableSkillShellKey, top[claudecode.DisableSkillShellKey]), facts.StatePresent)
	s.ClaudeMdExcludes = decodeExcludes(d.note(claudecode.ClaudeMdExcludesKey, top[claudecode.ClaudeMdExcludesKey]))
	if managed {
		s.ClaudeMd = decodeClaudeMd(d.note(claudecode.ClaudeMdKey, top[claudecode.ClaudeMdKey]), id)
	}
	if managed {
		s.ManagedHooksOnly = boolValue(d.note("allowManagedHooksOnly", top["allowManagedHooksOnly"]), facts.StatePresent)
	} else {
		s.ManagedHooksOnly = claudecode.Value{State: facts.StateNotFound}
	}

	channel := stringValue(d.note("autoUpdatesChannel", top["autoUpdatesChannel"]), facts.StatePresent)
	channel.Text = reduceCommand(channel.Text, opt.credentialNames)
	s.ChannelKey = channel
	s.ManagedRulesOnly = claudecode.Value{State: facts.StateNotFound}
	s.ManagedBehaviour = claudecode.Value{State: facts.StateNotFound}
	if managed {
		s.ManagedRulesOnly = boolValue(d.note(keyManagedRulesOnly, top[keyManagedRulesOnly]), facts.StatePresent)
		s.ManagedBehaviour = stringValue(d.note(keyManagedBehaviour, top[keyManagedBehaviour]), facts.StatePresent)
	}

	env, envState := object(d.note("env", top["env"]))
	s.EnvState = envState
	s.Env, out.configDir, out.configDirSet = reduceEnv(env, opt.credentialNames, opt.keepConfigDir)
	s.UpdateFlags = updateFlags(env, opt.updateVariables)
	if scope == facts.ScopeUser || managed {
		s.PluginUpdateFlags = updateFlags(env, opt.pluginUpdateVariables)
	}
	for name, raw := range env {
		if kindOf(raw) == claudecode.KindNull {
			d.nulls["env."+name] = true
		}
	}
	s.KeptKinds, s.Nulls = d.kinds, d.nulls
	return out
}

// decodeSandbox decodes the sandbox block of spec FR-220 and FR-229. A key of the wrong type is
// unknown for that key; in a managed document it also marks the whole block invalid, because
// before 2.1.283 Claude Code drops every sandbox field but the credentials for one invalid field
// (research S42). Command patterns, domains and paths pass the parse-boundary reduction, and a
// credentials.files entry keeps its path and mode only: the mask fields are discarded here.
func decodeSandbox(s *claudecode.Settings, d *decoder, top map[string]json.RawMessage, opt decodeOptions, managed bool) {
	box, boxState := object(d.note("sandbox", top["sandbox"]))
	sb := &s.Sandbox
	sb.Enabled = boolValue(d.note("sandbox.enabled", box["enabled"]), boxState)
	sb.FailIfUnavailable = boolValue(d.note("sandbox.failIfUnavailable", box["failIfUnavailable"]), boxState)
	sb.AutoAllow = boolValue(d.note("sandbox.autoAllowBashIfSandboxed", box["autoAllowBashIfSandboxed"]), boxState)
	sb.Retry = boolValue(d.note("sandbox.allowUnsandboxedCommands", box["allowUnsandboxedCommands"]), boxState)
	excluded := stringList(d.note("sandbox.excludedCommands", box["excludedCommands"]), boxState)
	for i, item := range excluded.Items {
		excluded.Items[i] = reduceCommand(item, opt.credentialNames)
	}
	sb.Excluded = excluded

	fs, fsState := object(d.note("sandbox.filesystem", box["filesystem"]))
	fsState = worse(fsState, boxState)
	sb.FilesystemDisabled = boolValue(d.note("sandbox.filesystem.disabled", fs["disabled"]), fsState)
	sb.ManagedReadPathsOnly = boolValue(d.note("sandbox.filesystem.allowManagedReadPathsOnly", fs["allowManagedReadPathsOnly"]), fsState)
	sb.DenyRead = reducePaths(stringList(d.note("sandbox.filesystem.denyRead", fs["denyRead"]), fsState), opt.credentialNames, opt.bases.Sandbox)
	sb.AllowRead = reducePaths(stringList(d.note("sandbox.filesystem.allowRead", fs["allowRead"]), fsState), opt.credentialNames, opt.bases.Sandbox)

	net, netState := object(d.note("sandbox.network", box["network"]))
	netState = worse(netState, boxState)
	sb.StrictAllowlist = boolValue(d.note("sandbox.network.strictAllowlist", net["strictAllowlist"]), netState)
	sb.ManagedDomainsOnly = boolValue(d.note("sandbox.network.allowManagedDomainsOnly", net["allowManagedDomainsOnly"]), netState)
	sb.AllowedDomains = reduceList(stringList(d.note("sandbox.network.allowedDomains", net["allowedDomains"]), netState), opt.credentialNames)
	sb.DeniedDomains = reduceList(stringList(d.note("sandbox.network.deniedDomains", net["deniedDomains"]), netState), opt.credentialNames)

	sb.Credentials = decodeCredentialFiles(d, box, boxState, opt)

	if managed {
		sb.Invalid = boxState == facts.StateUnknown || fsState == facts.StateUnknown || netState == facts.StateUnknown ||
			slices.ContainsFunc([]claudecode.Value{
				sb.Enabled, sb.FailIfUnavailable, sb.AutoAllow, sb.Retry, sb.FilesystemDisabled,
				sb.ManagedReadPathsOnly, sb.StrictAllowlist, sb.ManagedDomainsOnly,
			}, func(v claudecode.Value) bool { return v.State == facts.StateUnknown }) ||
			slices.ContainsFunc([]claudecode.List{sb.Excluded, sb.AllowedDomains, sb.DeniedDomains}, func(l claudecode.List) bool { return l.State == facts.StateUnknown }) ||
			slices.ContainsFunc([]claudecode.Paths{sb.DenyRead, sb.AllowRead}, func(p claudecode.Paths) bool { return p.State == facts.StateUnknown })
	}
}

// worse is the weaker of two container states: an unknown parent makes its keys unknown.
func worse(a, b facts.State) facts.State {
	if a == facts.StateUnknown || b == facts.StateUnknown {
		return facts.StateUnknown
	}
	return a
}

// reduceList reduces every string of a list at the parse boundary.
func reduceList(l claudecode.List, credentialNames []string) claudecode.List {
	for i, item := range l.Items {
		l.Items[i] = reduceCommand(item, credentialNames)
	}
	return l
}

// decodeCredentialFiles reads sandbox.credentials.files: an array of objects, of which only the
// path and a mode of deny or mask are kept. A mask entry's other fields (extract, decode,
// injectHosts and the rest) are never kept. An entry of the wrong shape makes the list unknown.
func decodeCredentialFiles(d *decoder, box map[string]json.RawMessage, boxState facts.State, opt decodeOptions) claudecode.Paths {
	creds, credsState := object(d.note("sandbox.credentials", box["credentials"]))
	credsState = worse(credsState, boxState)
	raw := d.note("sandbox.credentials.files", creds["files"])
	switch {
	case credsState == facts.StateUnknown:
		return claudecode.Paths{State: facts.StateUnknown}
	case raw == nil:
		return claudecode.Paths{State: facts.StateNotFound}
	}
	var entries []struct {
		Path string `json:"path"`
		Mode string `json:"mode"`
	}
	if err := json.Unmarshal(raw, &entries); err != nil {
		return claudecode.Paths{State: facts.StateUnknown}
	}
	out := claudecode.Paths{State: facts.StatePresent}
	for _, e := range entries {
		if e.Path == "" || (e.Mode != "deny" && e.Mode != "mask") {
			return claudecode.Paths{State: facts.StateUnknown}
		}
		entry := opt.bases.Sandbox(reduceCommand(e.Path, opt.credentialNames))
		entry.Mode = e.Mode
		out.Items = append(out.Items, entry)
	}
	return out
}

// decoder records the kind of every kept key it meets and which of them were null.
type decoder struct {
	kinds map[string]claudecode.Kind
	nulls map[string]bool
}

// note records the kind of the key at path and returns the raw value, or nil when the key is
// absent or null: a null counts as not set.
func (d *decoder) note(path string, raw json.RawMessage) json.RawMessage {
	if raw == nil {
		return nil
	}
	k := kindOf(raw)
	d.kinds[path] = k
	if k == claudecode.KindNull {
		d.nulls[path] = true
		return nil
	}
	return raw
}

// kindOf is the JSON kind of a raw value, from its first byte alone.
func kindOf(raw json.RawMessage) claudecode.Kind {
	trimmed := bytes.TrimLeft(raw, " \t\r\n")
	if len(trimmed) == 0 {
		return claudecode.KindNull
	}
	switch trimmed[0] {
	case '{':
		return claudecode.KindObject
	case '[':
		return claudecode.KindArray
	case '"':
		return claudecode.KindString
	case 't', 'f':
		return claudecode.KindBool
	case 'n':
		return claudecode.KindNull
	default:
		return claudecode.KindNumber
	}
}

// deriveDisableAuto sets DisableAuto and its key from the two forms of the key.
func deriveDisableAuto(s *claudecode.Settings) {
	s.DisableAuto, s.DisableAutoKey = disableAuto(s.DisableAutoTop, s.DisableAutoNested)
}

// disableAuto combines the top-level and the nested form of disableAutoMode (research S19): a
// "disable" from either form wins, then an undecidable form, then the top-level form. It also
// returns the key path the value was read from.
func disableAuto(topLevel, nested claudecode.Value) (claudecode.Value, string) {
	const topKey, nestedKey = "disableAutoMode", "permissions.disableAutoMode"
	for _, f := range []struct {
		v   claudecode.Value
		key string
	}{{topLevel, topKey}, {nested, nestedKey}} {
		if f.v.State == facts.StatePresent && f.v.Text == "disable" {
			return f.v, f.key
		}
	}
	for _, f := range []struct {
		v   claudecode.Value
		key string
	}{{topLevel, topKey}, {nested, nestedKey}} {
		if f.v.State == facts.StateUnknown {
			return f.v, f.key
		}
	}
	if topLevel.State == facts.StatePresent {
		return topLevel, topKey
	}
	return nested, nestedKey
}

// object decodes an optional nested object: not found when absent, unknown when not an object.
func object(raw json.RawMessage) (map[string]json.RawMessage, facts.State) {
	if raw == nil {
		return nil, facts.StateNotFound
	}
	var m map[string]json.RawMessage
	if err := json.Unmarshal(raw, &m); err != nil || m == nil {
		return nil, facts.StateUnknown
	}
	return m, facts.StatePresent
}

func stringValue(raw json.RawMessage, parent facts.State) claudecode.Value {
	if parent == facts.StateUnknown {
		return claudecode.Value{State: facts.StateUnknown}
	}
	if raw == nil {
		return claudecode.Value{State: facts.StateNotFound}
	}
	var s string
	if err := json.Unmarshal(raw, &s); err != nil {
		return claudecode.Value{State: facts.StateUnknown}
	}
	return claudecode.Value{State: facts.StatePresent, Text: s}
}

// scopedBool decodes a boolean key that Claude Code reads from some scopes only. In any other
// scope the key is ignored: it counts as not set and its kind is not recorded.
func scopedBool(d *decoder, path string, raw json.RawMessage, parent facts.State, applies bool) claudecode.Value {
	if !applies {
		return claudecode.Value{State: facts.StateNotFound}
	}
	return boolValue(d.note(path, raw), parent)
}

func boolValue(raw json.RawMessage, parent facts.State) claudecode.Value {
	if parent == facts.StateUnknown {
		return claudecode.Value{State: facts.StateUnknown}
	}
	if raw == nil {
		return claudecode.Value{State: facts.StateNotFound}
	}
	var b bool
	if err := json.Unmarshal(raw, &b); err != nil {
		return claudecode.Value{State: facts.StateUnknown}
	}
	return claudecode.Value{State: facts.StatePresent, Bool: b}
}

// reduceRules drops the secret-bearing parts of every rule at the parse boundary (research R15),
// so no later stage holds them.
func reduceRules(l claudecode.List, credentialNames []string) claudecode.List {
	for i, rule := range l.Items {
		l.Items[i] = reduceRule(rule, credentialNames)
	}
	return l
}

func stringList(raw json.RawMessage, parent facts.State) claudecode.List {
	if parent == facts.StateUnknown {
		return claudecode.List{State: facts.StateUnknown}
	}
	if raw == nil {
		return claudecode.List{State: facts.StateNotFound}
	}
	var items []string
	if err := json.Unmarshal(raw, &items); err != nil {
		return claudecode.List{State: facts.StateUnknown}
	}
	return claudecode.List{State: facts.StatePresent, Items: items}
}

// stateFor maps a safefs error to the FR-014 state and reason.
func stateFor(err error) (facts.State, facts.Reason) {
	switch {
	case errors.Is(err, safefs.ErrNotFound):
		return facts.StateNotFound, ""
	case errors.Is(err, safefs.ErrOutsideScope):
		return facts.StateUnknown, facts.ReasonOutsideScope
	case errors.Is(err, safefs.ErrSymlinkLoop):
		return facts.StateUnknown, facts.ReasonSymlinkLoop
	case errors.Is(err, safefs.ErrOverLimit):
		return facts.StateUnknown, facts.ReasonOverLimit
	case errors.Is(err, safefs.ErrProtected):
		return facts.StateUnknown, facts.ReasonProtectedTarget
	case errors.Is(err, safefs.ErrHardLinked):
		return facts.StateUnknown, facts.ReasonHardLinked
	default:
		return facts.StateUnknown, facts.ReasonUnreadable
	}
}

// decodeExcludes reduces claudeMdExcludes to whether it is set and how many patterns it holds.
// The patterns are globs over file paths and are dropped.
func decodeExcludes(raw json.RawMessage) claudecode.ExcludesSetting {
	if raw == nil {
		return claudecode.ExcludesSetting{State: facts.StateNotFound}
	}
	var items []string
	if json.Unmarshal(raw, &items) != nil {
		return claudecode.ExcludesSetting{State: facts.StateUnknown}
	}
	return claudecode.ExcludesSetting{State: facts.StatePresent, Count: len(items)}
}

// decodeClaudeMd scans the claudeMd string of a managed document for hidden characters and keeps
// only the reduced result (spec FR-3C09): the string is instruction text and is dropped here.
func decodeClaudeMd(raw json.RawMessage, source string) claudecode.Instruction {
	if raw == nil {
		return claudecode.Instruction{}
	}
	in := claudecode.Instruction{
		Kind: claudecode.InstructionMemory, Origin: claudecode.OriginManagedInline,
		Path: claudecode.ClaudeMdKey, Source: source, Key: claudecode.ClaudeMdKey,
	}
	var text string
	if json.Unmarshal(raw, &text) != nil {
		in.State, in.Reason = facts.StateUnknown, facts.ReasonMalformed
		return in
	}
	return reduceBody(in, scanBody([]byte(text), bodyRequest{}))
}

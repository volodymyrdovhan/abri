package collect

import (
	"maps"
	"slices"
	"strings"

	"github.com/volodymyrdovhan/abri/internal/agents/claudecode"
	"github.com/volodymyrdovhan/abri/internal/facts"
)

// scalarField is one scalar key of the settings and the key paths it is read from.
type scalarField struct {
	paths []string
	get   func(*claudecode.Settings) *claudecode.Value
}

var scalarFields = []scalarField{
	{[]string{"permissions.defaultMode"}, func(s *claudecode.Settings) *claudecode.Value { return &s.DefaultMode }},
	{[]string{"permissions.disableBypassPermissionsMode"}, func(s *claudecode.Settings) *claudecode.Value { return &s.DisableBypass }},
	{[]string{"disableAutoMode"}, func(s *claudecode.Settings) *claudecode.Value { return &s.DisableAutoTop }},
	{[]string{"permissions.disableAutoMode"}, func(s *claudecode.Settings) *claudecode.Value { return &s.DisableAutoNested }},
	{[]string{"sandbox.enabled"}, func(s *claudecode.Settings) *claudecode.Value { return &s.Sandbox.Enabled }},
	{[]string{"sandbox.failIfUnavailable"}, func(s *claudecode.Settings) *claudecode.Value { return &s.Sandbox.FailIfUnavailable }},
	{[]string{"sandbox.autoAllowBashIfSandboxed"}, func(s *claudecode.Settings) *claudecode.Value { return &s.Sandbox.AutoAllow }},
	{[]string{"sandbox.allowUnsandboxedCommands"}, func(s *claudecode.Settings) *claudecode.Value { return &s.Sandbox.Retry }},
	{[]string{"sandbox.filesystem.disabled"}, func(s *claudecode.Settings) *claudecode.Value { return &s.Sandbox.FilesystemDisabled }},
	{[]string{"sandbox.filesystem.allowManagedReadPathsOnly"}, func(s *claudecode.Settings) *claudecode.Value { return &s.Sandbox.ManagedReadPathsOnly }},
	{[]string{"sandbox.network.strictAllowlist"}, func(s *claudecode.Settings) *claudecode.Value { return &s.Sandbox.StrictAllowlist }},
	{[]string{"sandbox.network.allowManagedDomainsOnly"}, func(s *claudecode.Settings) *claudecode.Value { return &s.Sandbox.ManagedDomainsOnly }},
	{[]string{"permissions.blockReadsOutsideWorkingDirectories"}, func(s *claudecode.Settings) *claudecode.Value { return &s.BlockReads }},
	{[]string{"skipDangerousModePermissionPrompt"}, func(s *claudecode.Settings) *claudecode.Value { return &s.SkipDangerous }},
	{[]string{"permissions.denyInsteadOfPrompting"}, func(s *claudecode.Settings) *claudecode.Value { return &s.DenyInsteadOfPrompting }},
	{[]string{"useAutoModeDuringPlan"}, func(s *claudecode.Settings) *claudecode.Value { return &s.AutoDuringPlan }},
	{[]string{keyManagedRulesOnly}, func(s *claudecode.Settings) *claudecode.Value { return &s.ManagedRulesOnly }},
	{[]string{keyManagedBehaviour}, func(s *claudecode.Settings) *claudecode.Value { return &s.ManagedBehaviour }},
	{[]string{"autoUpdatesChannel"}, func(s *claudecode.Settings) *claudecode.Value { return &s.ChannelKey }},
	{[]string{"enableAllProjectMcpServers"}, func(s *claudecode.Settings) *claudecode.Value { return &s.MCPAllowAll }},
	{[]string{"allowManagedMcpServersOnly"}, func(s *claudecode.Settings) *claudecode.Value { return &s.MCPManagedOnly }},
	{[]string{"disableAllHooks"}, func(s *claudecode.Settings) *claudecode.Value { return &s.DisableHooks }},
	{[]string{"allowManagedHooksOnly"}, func(s *claudecode.Settings) *claudecode.Value { return &s.ManagedHooksOnly }},
}

// listField is one list key of the settings.
type listField struct {
	path string
	get  func(*claudecode.Settings) *claudecode.List
}

var listFields = []listField{
	{"permissions.allow", func(s *claudecode.Settings) *claudecode.List { return &s.Allow }},
	{"permissions.ask", func(s *claudecode.Settings) *claudecode.List { return &s.Ask }},
	{"permissions.deny", func(s *claudecode.Settings) *claudecode.List { return &s.Deny }},
	{"sandbox.excludedCommands", func(s *claudecode.Settings) *claudecode.List { return &s.Sandbox.Excluded }},
	{"sandbox.network.allowedDomains", func(s *claudecode.Settings) *claudecode.List { return &s.Sandbox.AllowedDomains }},
	{"sandbox.network.deniedDomains", func(s *claudecode.Settings) *claudecode.List { return &s.Sandbox.DeniedDomains }},
	{"enabledMcpjsonServers", func(s *claudecode.Settings) *claudecode.List { return &s.MCPEnabled }},
	{"disabledMcpjsonServers", func(s *claudecode.Settings) *claudecode.List { return &s.MCPDisabled }},
	{"httpHookAllowedEnvVars", func(s *claudecode.Settings) *claudecode.List { return &s.HTTPHookEnv }},
}

// pathField is one key that holds path entries.
type pathField struct {
	path string
	get  func(*claudecode.Settings) *claudecode.Paths
}

var pathFields = []pathField{
	{"permissions.additionalDirectories", func(s *claudecode.Settings) *claudecode.Paths { return &s.AdditionalDirs }},
	{"sandbox.filesystem.denyRead", func(s *claudecode.Settings) *claudecode.Paths { return &s.Sandbox.DenyRead }},
	{"sandbox.filesystem.allowRead", func(s *claudecode.Settings) *claudecode.Paths { return &s.Sandbox.AllowRead }},
	{"sandbox.credentials.files", func(s *claudecode.Settings) *claudecode.Paths { return &s.Sandbox.Credentials }},
}

// newSettings is the empty document a merge starts from: present, with every key not set.
func newSettings(source string) claudecode.Settings {
	unset := claudecode.Value{State: facts.StateNotFound}
	none := claudecode.List{State: facts.StateNotFound}
	return claudecode.Settings{
		Source: source, Scope: facts.ScopeManaged, State: facts.StatePresent, BlockReads: unset,
		Sandbox: claudecode.SandboxSettings{
			Enabled: unset, FailIfUnavailable: unset, AutoAllow: unset, Retry: unset, FilesystemDisabled: unset,
			StrictAllowlist: unset, ManagedDomainsOnly: unset, ManagedReadPathsOnly: unset,
			Excluded: none, AllowedDomains: none, DeniedDomains: none,
			DenyRead: claudecode.Paths{State: facts.StateNotFound}, AllowRead: claudecode.Paths{State: facts.StateNotFound},
			Credentials: claudecode.Paths{State: facts.StateNotFound},
		},
		AdditionalDirs: claudecode.Paths{State: facts.StateNotFound},
		DefaultMode:    unset, DisableBypass: unset, DisableAuto: unset,
		DisableAutoTop: unset, DisableAutoNested: unset, SkipDangerous: unset, DenyInsteadOfPrompting: unset, AutoDuringPlan: unset, ManagedRulesOnly: unset, ManagedBehaviour: unset, ChannelKey: unset,
		Allow: none, Ask: none, Deny: none, EnvState: facts.StateNotFound,
		MCPAllowAll: unset, MCPManagedOnly: unset, DisableHooks: unset, ManagedHooksOnly: unset,
		MCPEnabled: none, MCPDisabled: none, HTTPHookEnv: none,
		MCPServers: claudecode.MCPSource{State: facts.StateNotFound},
		MCPAllowed: claudecode.PolicyList{State: facts.StateNotFound}, MCPDenied: claudecode.PolicyList{State: facts.StateNotFound},
		Hooks: claudecode.HookSource{State: facts.StateNotFound}, HTTPHookURLs: claudecode.PolicyList{State: facts.StateNotFound},
	}
}

// mergeSettings merges the later document b over the earlier a as Claude Code merges managed
// drop-ins (spec FR-202.3, research S17), working on decoded, already reduced values only (ADR
// 0002), so no raw value exists to merge or compare. Scalars of b replace those of a; lists are
// concatenated in document order with a later element equal to an earlier one dropped; env
// entries are keyed by name; a null in b clears what a set under that key and everything below
// it. A kept key whose two values differ in kind (object, array, scalar) takes the later value
// and is unknown; the returned conflicts name those key paths.
func mergeSettings(a, b claudecode.Settings) (claudecode.Settings, []string) {
	out := claudecode.Settings{
		Source: a.Source, Scope: a.Scope, State: facts.StatePresent,
		DefaultMode: a.DefaultMode, DisableBypass: a.DisableBypass,
		DisableAutoTop: a.DisableAutoTop, DisableAutoNested: a.DisableAutoNested,
		Sandbox: a.Sandbox, AdditionalDirs: a.AdditionalDirs, BlockReads: a.BlockReads, SkipDangerous: a.SkipDangerous,
		DenyInsteadOfPrompting: a.DenyInsteadOfPrompting, AutoDuringPlan: a.AutoDuringPlan,
		ManagedRulesOnly: a.ManagedRulesOnly, ManagedBehaviour: a.ManagedBehaviour, ChannelKey: a.ChannelKey,
		Allow: a.Allow, Ask: a.Ask, Deny: a.Deny,
		MCPAllowAll: a.MCPAllowAll, MCPManagedOnly: a.MCPManagedOnly, DisableHooks: a.DisableHooks, ManagedHooksOnly: a.ManagedHooksOnly,
		MCPEnabled: a.MCPEnabled, MCPDisabled: a.MCPDisabled, HTTPHookEnv: a.HTTPHookEnv,
		MCPServers: a.MCPServers, MCPAllowed: a.MCPAllowed, MCPDenied: a.MCPDenied, Hooks: a.Hooks, HTTPHookURLs: a.HTTPHookURLs,
		Env: slices.Clone(a.Env), EnvState: a.EnvState, UpdateFlags: slices.Clone(a.UpdateFlags), PluginUpdateFlags: slices.Clone(a.PluginUpdateFlags),
		PolicyKeys: maps.Clone(a.PolicyKeys), KeptKinds: maps.Clone(a.KeptKinds),
	}
	if out.PolicyKeys == nil {
		out.PolicyKeys = map[string]claudecode.Kind{}
	}
	if out.KeptKinds == nil {
		out.KeptKinds = map[string]claudecode.Kind{}
	}
	cleared := func(path string) bool { return isCleared(b.Nulls, path) }

	var conflicts []string
	for path, kind := range b.KeptKinds {
		if kind == claudecode.KindNull {
			continue
		}
		if prior, ok := out.KeptKinds[path]; ok && !cleared(path) && category(prior) != category(kind) {
			conflicts = append(conflicts, path)
		}
	}
	for path := range out.KeptKinds {
		if cleared(path) {
			delete(out.KeptKinds, path)
		}
	}
	for path, kind := range b.KeptKinds {
		if kind != claudecode.KindNull {
			out.KeptKinds[path] = kind
		}
	}

	clearIn(&out, cleared)
	out.MCPAllowed = mergePolicyLists(out.MCPAllowed, b.MCPAllowed)
	out.MCPDenied = mergePolicyLists(out.MCPDenied, b.MCPDenied)
	out.HTTPHookURLs = mergePolicyLists(out.HTTPHookURLs, b.HTTPHookURLs)
	if b.Hooks.State == facts.StateUnknown || out.Hooks.State == facts.StateUnknown {
		out.Hooks = claudecode.HookSource{State: facts.StateUnknown, Reason: facts.ReasonMalformed}
	} else if b.Hooks.State == facts.StatePresent {
		out.Hooks.State = facts.StatePresent
		out.Hooks.Items = append(slices.Clone(out.Hooks.Items), b.Hooks.Items...)
	}
	if b.MCPServers.State == facts.StateUnknown {
		out.MCPServers = b.MCPServers
	} else if b.MCPServers.State == facts.StatePresent && out.MCPServers.State != facts.StateUnknown {
		out.MCPServers.State = facts.StatePresent
		out.MCPServers.Servers = slices.Clone(out.MCPServers.Servers)
		for _, server := range b.MCPServers.Servers {
			out.MCPServers.Servers = slices.DeleteFunc(out.MCPServers.Servers, func(s claudecode.MCPServer) bool { return s.Name == server.Name })
			out.MCPServers.Servers = append(out.MCPServers.Servers, server)
		}
	}
	for _, f := range scalarFields {
		if bv := *f.get(&b); bv.State != facts.StateNotFound {
			*f.get(&out) = bv
		}
	}
	for _, f := range listFields {
		l := f.get(&out)
		*l = mergeLists(*l, *f.get(&b))
	}
	for _, f := range pathFields {
		p := f.get(&out)
		*p = mergePaths(*p, *f.get(&b))
	}
	out.Sandbox.Invalid = a.Sandbox.Invalid || b.Sandbox.Invalid
	mergeEnv(&out, b)
	deriveDisableAuto(&out)

	for name, kind := range b.PolicyKeys {
		if kind == claudecode.KindNull {
			delete(out.PolicyKeys, name)
			continue
		}
		out.PolicyKeys[name] = kind
	}

	slices.Sort(conflicts)
	conflicts = slices.Compact(conflicts)
	for _, p := range conflicts {
		markUnknown(&out, p)
	}
	return out, conflicts
}

func mergePolicyLists(a, b claudecode.PolicyList) claudecode.PolicyList {
	if a.State == facts.StateUnknown {
		return a
	}
	if b.State == facts.StateUnknown {
		return b
	}
	if b.State != facts.StatePresent {
		return a
	}
	return claudecode.PolicyList{State: facts.StatePresent, Items: append(slices.Clone(a.Items), b.Items...)}
}

// category groups kinds the way a type conflict is judged: object, array or scalar.
func category(k claudecode.Kind) string {
	if k == claudecode.KindObject || k == claudecode.KindArray {
		return string(k)
	}
	return "scalar"
}

// mergeLists concatenates two lists, dropping a later element equal to an earlier one. A list
// that is unknown on either side is unknown.
func mergeLists(a, b claudecode.List) claudecode.List {
	switch {
	case a.State == facts.StateUnknown || b.State == facts.StateUnknown:
		return claudecode.List{State: facts.StateUnknown}
	case b.State == facts.StateNotFound:
		return a
	case a.State == facts.StateNotFound:
		return b
	}
	items := slices.Clone(a.Items)
	seen := make(map[string]bool, len(items)+len(b.Items))
	for _, item := range items {
		seen[item] = true
	}
	for _, item := range b.Items {
		if !seen[item] {
			seen[item] = true
			items = append(items, item)
		}
	}
	return claudecode.List{State: facts.StatePresent, Items: items}
}

// mergePaths concatenates two path lists as mergeLists does lists, comparing entries as written.
func mergePaths(a, b claudecode.Paths) claudecode.Paths {
	switch {
	case a.State == facts.StateUnknown || b.State == facts.StateUnknown:
		return claudecode.Paths{State: facts.StateUnknown}
	case b.State == facts.StateNotFound:
		return a
	case a.State == facts.StateNotFound:
		return b
	}
	items := slices.Clone(a.Items)
	seen := make(map[claudecode.PathEntry]bool, len(items)+len(b.Items))
	for _, item := range items {
		seen[item] = true
	}
	for _, item := range b.Items {
		if !seen[item] {
			seen[item] = true
			items = append(items, item)
		}
	}
	return claudecode.Paths{State: facts.StatePresent, Items: items}
}

// mergeEnv merges the env blocks and the update flags read from them.
func mergeEnv(out *claudecode.Settings, b claudecode.Settings) {
	byName := map[string]claudecode.EnvEntry{}
	for _, e := range out.Env {
		byName[e.Name] = e
	}
	flags := map[string]bool{}
	pluginFlags := map[string]bool{}
	for _, name := range out.UpdateFlags {
		flags[name] = true
	}
	for _, name := range out.PluginUpdateFlags {
		pluginFlags[name] = true
	}
	for _, e := range b.Env {
		if b.Nulls["env."+e.Name] {
			delete(byName, e.Name)
		} else {
			byName[e.Name] = e
		}
		delete(flags, e.Name)
		delete(pluginFlags, e.Name)
	}
	for _, name := range b.UpdateFlags {
		flags[name] = true
	}
	for _, name := range b.PluginUpdateFlags {
		pluginFlags[name] = true
	}
	out.Env = nil
	for _, name := range slices.Sorted(maps.Keys(byName)) {
		out.Env = append(out.Env, byName[name])
	}
	out.UpdateFlags = slices.Sorted(maps.Keys(flags))
	out.PluginUpdateFlags = slices.Sorted(maps.Keys(pluginFlags))
	switch {
	case out.EnvState == facts.StateUnknown || b.EnvState == facts.StateUnknown:
		out.EnvState = facts.StateUnknown
	case b.EnvState == facts.StatePresent:
		out.EnvState = facts.StatePresent
	}
}

// markUnknown makes every kept key at or below path unknown.
func markUnknown(s *claudecode.Settings, path string) {
	under := func(p string) bool { return p == path || strings.HasPrefix(p, path+".") }
	for _, f := range scalarFields {
		for _, p := range f.paths {
			if under(p) {
				*f.get(s) = claudecode.Value{State: facts.StateUnknown}
			}
		}
	}
	for _, f := range listFields {
		if under(f.path) {
			*f.get(s) = claudecode.List{State: facts.StateUnknown}
		}
	}
	for _, f := range pathFields {
		if under(f.path) {
			*f.get(s) = claudecode.Paths{State: facts.StateUnknown}
		}
	}
	if under("env") {
		s.EnvState = facts.StateUnknown
	}
	deriveDisableAuto(s)
}

// isCleared reports whether a null in nulls clears the key at path: a null at the key or at any
// object above it.
func isCleared(nulls map[string]bool, path string) bool {
	for p := range nulls {
		if path == p || strings.HasPrefix(path, p+".") {
			return true
		}
	}
	return false
}

// clearIn removes from s every kept key that cleared reports, as a later document's null does.
func clearIn(s *claudecode.Settings, cleared func(string) bool) {
	for _, f := range scalarFields {
		for _, p := range f.paths {
			if cleared(p) {
				*f.get(s) = claudecode.Value{State: facts.StateNotFound}
			}
		}
	}
	for _, f := range listFields {
		if cleared(f.path) {
			*f.get(s) = claudecode.List{State: facts.StateNotFound}
		}
	}
	for _, f := range pathFields {
		if cleared(f.path) {
			*f.get(s) = claudecode.Paths{State: facts.StateNotFound}
		}
	}
	if cleared("sandbox") {
		s.Sandbox.Invalid = false
	}
	if cleared("env") {
		s.Env, s.EnvState, s.UpdateFlags, s.PluginUpdateFlags = nil, facts.StateNotFound, nil, nil
	}
	if cleared("managedMcpServers") {
		s.MCPServers = claudecode.MCPSource{State: facts.StateNotFound}
	}
	if cleared("allowedMcpServers") {
		s.MCPAllowed = claudecode.PolicyList{State: facts.StateNotFound}
	}
	if cleared("deniedMcpServers") {
		s.MCPDenied = claudecode.PolicyList{State: facts.StateNotFound}
	}
	if cleared("allowedHttpHookUrls") {
		s.HTTPHookURLs = claudecode.PolicyList{State: facts.StateNotFound}
	}
	if cleared("hooks") {
		s.Hooks = claudecode.HookSource{State: facts.StateNotFound}
	}
	deriveDisableAuto(s)
}

// dropSuperseded removes from s the environment variables a later document sets or nulls: env is
// keyed by name, and the later entry replaces the earlier one.
func dropSuperseded(s *claudecode.Settings, later claudecode.Settings) {
	set := map[string]bool{}
	for _, e := range later.Env {
		set[e.Name] = true
	}
	if len(set) == 0 || len(s.Env) == 0 {
		return
	}
	s.Env = slices.DeleteFunc(slices.Clone(s.Env), func(e claudecode.EnvEntry) bool { return set[e.Name] })
	s.UpdateFlags = slices.DeleteFunc(slices.Clone(s.UpdateFlags), func(name string) bool { return set[name] })
	s.PluginUpdateFlags = slices.DeleteFunc(slices.Clone(s.PluginUpdateFlags), func(name string) bool { return set[name] })
}

// dropRepeatedRules removes from each document the rules an earlier document already holds, as
// the merge drops a later element equal to an earlier one (spec FR-202.3): the rule stays
// attributed to the earlier file.
func dropRepeatedRules(docs []claudecode.Settings) {
	for _, f := range listFields {
		seen := map[string]bool{}
		for i := range docs {
			l := f.get(&docs[i])
			if l.State != facts.StatePresent {
				continue
			}
			kept := make([]string, 0, len(l.Items))
			for _, item := range l.Items {
				if !seen[item] {
					seen[item] = true
					kept = append(kept, item)
				}
			}
			l.Items = kept
		}
	}
}

// effectiveDocuments returns the decoded documents as the layers they are, in document order: a
// key that a later document clears with a null is removed from the earlier ones, and a key with
// a type conflict is unknown in every document. Resolved layer by layer, the later document
// first, they give what mergeSettings gives for the scalars and lists; each rule and value stays
// attributed to the file that holds it.
func effectiveDocuments(docs []claudecode.Settings, conflicts []string) []claudecode.Settings {
	out := slices.Clone(docs)
	for i := range out {
		for _, later := range docs[i+1:] {
			clearIn(&out[i], func(p string) bool { return isCleared(later.Nulls, p) })
			dropSuperseded(&out[i], later)
		}
		for _, path := range conflicts {
			markUnknown(&out[i], path)
		}
	}
	dropRepeatedRules(out)
	return out
}

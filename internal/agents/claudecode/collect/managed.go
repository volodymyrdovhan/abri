package collect

import (
	"errors"
	"io/fs"
	"path/filepath"
	"slices"
	"strings"

	"github.com/volodymyrdovhan/abri/internal/agents/claudecode"
	"github.com/volodymyrdovhan/abri/internal/facts"
	"github.com/volodymyrdovhan/abri/internal/platform"
	"github.com/volodymyrdovhan/abri/internal/safefs"
)

// defaultManagedBytes caps the managed documents read together (NFR-004).
const defaultManagedBytes = 64 << 20

// Limitations a managed result states.
const (
	limitProfileEnv  = "A managed configuration profile is present. Abri does not read it, so its settings and environment variables are not included."
	limitLowerTiers  = "Server-managed settings supply the policy. Lower managed sources count only for the keys Claude Code reads from every source; Abri reads their environment variables and sandbox locks."
	limitRefuseStart = "Claude Code refuses to start when a managed settings source cannot be parsed, so no session runs until it is fixed."
	limitFilesEnv    = "The managed files could not be read, so their environment variables are not included."
)

// policyExempt are top-level keys that say how sources combine; a document that holds only these
// is not a policy source (spec FR-202).
var policyExempt = []string{keyManagedBehaviour, "wslInheritsWindowsSettings"}

// readTopLevelKeys are the top-level keys Abri reads; a cache that holds none of them is not
// recognised (spec FR-202.1).
var readTopLevelKeys = []string{
	"permissions", "sandbox", "skipDangerousModePermissionPrompt", "env", "disableAutoMode",
	keyManagedRulesOnly, "autoUpdatesChannel", keyManagedBehaviour,
	"managedMcpServers", "allowManagedMcpServersOnly", "allowedMcpServers", "deniedMcpServers", "hooks", "allowedHttpHookUrls", "httpHookAllowedEnvVars", "disableAllHooks", "allowManagedHooksOnly",
}

// managedFiles is the managed directory's documents, read once per scan (spec FR-201). state is
// not-found when no document exists, present when all were read and merged, and unknown (with
// reason) when any could not be.
type managedFiles struct {
	state  facts.State
	reason facts.Reason
	mcp    claudecode.MCPSource
	// settings is the merged document, valid when state is present.
	settings claudecode.Settings
	// documents are the decoded documents as layers, in document order (see effectiveDocuments).
	documents []claudecode.Settings
	// sources are the ids of the sources that exist.
	sources   []string
	conflicts []string
}

// profileTier is the macOS profile's presence; its content is never read (research R13).
type profileTier struct {
	state facts.State
	id    string
}

// filesReader reads the documents of one verified managed directory in order.
type filesReader struct {
	c      *collector
	root   *safefs.VerifiedRoot
	dir    string
	out    managedFiles
	merged claudecode.Settings
	docs   []claudecode.Settings
	total  int
	// capped is true once a document did not fit in what was left of the total.
	capped bool
}

// readManagedFiles reads managed-settings.json and the drop-ins of managed-settings.d through a
// verified root, merges them in order and records every document as a source.
func (c *collector) readManagedFiles(row claudecode.Table) managedFiles {
	dir, ok := anchorPath(c.anchors, row.ManagedDir)
	if !ok {
		return managedFiles{state: facts.StateNotFound}
	}
	platformRoot, _ := c.anchors.Anchor(platform.AnchorRoot)
	rel, err := filepath.Rel(platformRoot, dir)
	if err != nil {
		rel = ".."
	}
	root, err := safefs.OpenVerifiedRoot(platformRoot, rel, c.opts)
	mcpDisplay := c.anchors.DisplayPath(filepath.Join(dir, claudecode.ManagedMCPFile))
	mcpSource := facts.Source{ID: facts.ShortID("mcp-config", mcpDisplay), Path: mcpDisplay, Scope: facts.ScopeManaged, Role: "mcp-config"}
	if err != nil {
		state, reason := stateFor(err)
		out := managedFiles{state: state, reason: reason, mcp: claudecode.MCPSource{Source: mcpSource.ID, Scope: mcpSource.Scope, State: state, Reason: reason}}
		mcpSource.State, mcpSource.Reason = state, reason
		c.sources = append(c.sources, mcpSource)
		for _, name := range []string{claudecode.ManagedSettingsFile, claudecode.ManagedDropInDir} {
			src := c.managedSource(filepath.Join(dir, name))
			src.State, src.Reason = state, reason
			c.sources = append(c.sources, src)
			if state != facts.StateNotFound {
				out.sources = append(out.sources, src.ID)
			}
		}
		return out
	}
	defer func() { _ = root.Close() }()

	r := &filesReader{c: c, root: root, dir: dir, out: managedFiles{state: facts.StateNotFound}, merged: newSettings("")}
	r.out.mcp = readManagedMCP(root, mcpSource.ID, mcpSource.Scope, c.data.CredentialNames)
	mcpSource.State, mcpSource.Reason = r.out.mcp.State, r.out.mcp.Reason
	c.sources = append(c.sources, mcpSource)
	r.document(claudecode.ManagedSettingsFile, true)

	entries, err := root.ReadDir(claudecode.ManagedDropInDir)
	if err != nil {
		src := c.managedSource(filepath.Join(dir, claudecode.ManagedDropInDir))
		src.State, src.Reason = stateFor(err)
		c.sources = append(c.sources, src)
		if src.State != facts.StateNotFound {
			r.fail(src.Reason)
			r.out.sources = append(r.out.sources, src.ID)
		}
	}
	for _, e := range entries {
		name := e.Name()
		if strings.HasPrefix(name, ".") || !strings.HasSuffix(name, ".json") || (!e.Type().IsRegular() && e.Type()&fs.ModeSymlink == 0) {
			continue
		}
		r.document(filepath.Join(claudecode.ManagedDropInDir, name), false)
	}
	slices.Sort(r.out.conflicts)
	r.out.conflicts = slices.Compact(r.out.conflicts)
	r.out.settings = r.merged
	r.out.documents = effectiveDocuments(r.docs, r.out.conflicts)
	return r.out
}

// document reads, decodes and merges one document. The main file may be absent; a drop-in that
// was listed and is gone is unreadable. After a failure later documents are still read so each
// source records its own state, but they are not merged. Once the merged size passes the cap they
// are not opened at all.
func (r *filesReader) document(rel string, optional bool) {
	src := r.c.managedSource(filepath.Join(r.dir, rel))
	var data []byte
	var err error
	if r.capped {
		// The budget ran out: nothing more is opened, whatever the number of documents.
		err = safefs.ErrOverLimit
	} else {
		// A document may use only what is left of the total, so the cap bounds what is read.
		data, err = r.root.ReadFileUpTo(rel, int64(r.c.managedBytes()-r.total))
		r.capped = errors.Is(err, safefs.ErrOverLimit)
	}
	if err == nil {
		r.total += len(data)
		if nestsDeeperThan(data) {
			err = safefs.ErrOverLimit
		}
	}
	var doc claudecode.Settings
	if err == nil {
		doc = decodeSettings(data, src.ID, facts.ScopeManaged, r.c.decodeOptions(false, r.c.managedPaths())).settings
		src.State, src.Reason = doc.State, doc.Reason
	} else {
		src.State, src.Reason = stateFor(err)
		if src.State == facts.StateNotFound && !optional {
			src.State, src.Reason = facts.StateUnknown, facts.ReasonUnreadable
		}
	}
	r.c.sources = append(r.c.sources, src)
	switch src.State {
	case facts.StateNotFound:
		return
	case facts.StateUnknown:
		r.fail(src.Reason)
		r.out.sources = append(r.out.sources, src.ID)
		return
	case facts.StatePresent:
		// Merged below.
	}
	r.out.sources = append(r.out.sources, src.ID)
	if r.out.state == facts.StateUnknown {
		return
	}
	var conflicts []string
	r.merged, conflicts = mergeSettings(r.merged, doc)
	r.docs = append(r.docs, doc)
	// A conflict is over when a later document clears the key with a null.
	r.out.conflicts = slices.DeleteFunc(r.out.conflicts, func(path string) bool { return isCleared(doc.Nulls, path) })
	r.out.conflicts = append(r.out.conflicts, conflicts...)
	r.out.state = facts.StatePresent
}

// fail makes the files tier unknown, keeping the first reason.
func (r *filesReader) fail(reason facts.Reason) {
	if r.out.state != facts.StateUnknown {
		r.out.state, r.out.reason = facts.StateUnknown, reason
	}
}

// managedBytes is the cap on the managed documents read together; tests lower managedLimit.
func (c *collector) managedBytes() int {
	if c.managedLimit > 0 {
		return c.managedLimit
	}
	return defaultManagedBytes
}

// managedSource builds the source record of a managed path; its state is set by the caller.
func (c *collector) managedSource(abs string) facts.Source {
	display := c.anchors.DisplayPath(abs)
	return facts.Source{ID: facts.ShortID(facts.RoleSettings, display), Path: display, Scope: facts.ScopeManaged, Role: facts.RoleSettings}
}

// readProfile notes whether a configuration profile exists, from metadata alone.
func (c *collector) readProfile(row claudecode.Table) profileTier {
	if row.PolicyStore.Kind == platform.PolicyNone {
		return profileTier{state: facts.StateNotFound}
	}
	state := c.anchors.PolicyStorePresent(row.PolicyStore)
	src := facts.Source{
		ID: facts.ShortID(facts.RoleSettings, row.PolicyStore.Name), Path: row.PolicyStore.Name,
		Scope: facts.ScopeManagedMDM, Role: facts.RoleSettings, State: state,
	}
	if state == facts.StateUnknown {
		src.Reason = facts.ReasonUnreadable
	}
	c.sources = append(c.sources, src)
	return profileTier{state: state, id: src.ID}
}

// cacheTier is a home's server-managed settings cache.
type cacheTier struct {
	state    facts.State
	reason   facts.Reason
	id       string
	settings claudecode.Settings
}

// readCache reads <home>/remote-settings.json. A cache that is unreadable, malformed or whose
// shape Abri does not recognise is unknown (spec FR-202.1, research S27).
func (c *collector) readCache(home string) cacheTier {
	abs := filepath.Join(home, claudecode.RemoteSettingsFile)
	display := c.anchors.DisplayPath(abs)
	src := facts.Source{
		ID: facts.ShortID(facts.RoleSettings, display), Path: display,
		Scope: facts.ScopeManagedRemote, Role: facts.RoleSettings,
	}
	out := cacheTier{id: src.ID}
	data, err := c.fs.ReadFile(abs)
	if err == nil && nestsDeeperThan(data) {
		err = safefs.ErrOverLimit
	}
	if err != nil {
		src.State, src.Reason = stateFor(err)
	} else {
		out.settings = decodeSettings(data, src.ID, facts.ScopeManagedRemote, c.decodeOptions(false, c.managedPaths())).settings
		src.State, src.Reason = out.settings.State, out.settings.Reason
		if src.State == facts.StatePresent && !recognisedShape(out.settings) {
			src.State, src.Reason = facts.StateUnknown, facts.ReasonManagedCacheUnrecognised
		}
	}
	c.sources = append(c.sources, src)
	out.state, out.reason = src.State, src.Reason
	return out
}

// recognisedShape is false for a non-empty document that holds none of the keys Abri reads and
// at least one object-valued key: it may wrap the policy, and reading it as empty would be wrong.
func recognisedShape(s claudecode.Settings) bool {
	object := false
	for name, kind := range s.PolicyKeys {
		if kind == claudecode.KindNull {
			continue
		}
		if slices.Contains(readTopLevelKeys, name) {
			return true
		}
		object = object || kind == claudecode.KindObject
	}
	return !object
}

// carriesPolicy says whether a document holds at least one policy key: a top-level key with a
// non-null value other than the keys that only say how sources combine.
func carriesPolicy(s claudecode.Settings) bool {
	for name, kind := range s.PolicyKeys {
		if kind != claudecode.KindNull && !slices.Contains(policyExempt, name) {
			return true
		}
	}
	return false
}

// managedForHome decides the managed tier for one home as Claude Code does (spec FR-202,
// research S17): the highest ranked of the server cache, the profile and the files that carries a
// policy key supplies the policy. The files and the profile are read once per scan; the cache
// belongs to the home.
func (c *collector) managedForHome(home string, files managedFiles, profile profileTier) claudecode.Managed {
	cache := c.readCache(home)
	m := c.managedTier(cache, files, profile)
	m.Locks = managedLocks(cache, files, profile)
	m.MCP = files.mcp
	if cache.state == facts.StatePresent {
		m.MCPAdminDocuments = append(m.MCPAdminDocuments, cache.settings)
	}
	if cache.state == facts.StateUnknown {
		m.MCPAdminReason = cache.reason
	}
	switch profile.state {
	case facts.StatePresent:
		m.MCPAdminReason = facts.ReasonManagedProfile
	case facts.StateUnknown:
		m.MCPAdminReason = facts.ReasonUnreadable
	case facts.StateNotFound:
	}
	if files.state == facts.StateUnknown {
		m.MCPAdminReason = files.reason
	}
	for _, doc := range slices.Backward(files.documents) {
		m.MCPAdminDocuments = append(m.MCPAdminDocuments, doc)
	}
	return m
}

// managedTier chooses the supplier of the policy among the cache, the profile and the files.
func (c *collector) managedTier(cache cacheTier, files managedFiles, profile profileTier) claudecode.Managed {
	m := claudecode.Managed{State: facts.StateNotFound, Supplier: claudecode.SupplierNone}
	if cache.state != facts.StateNotFound {
		m.Sources = append(m.Sources, cache.id)
	}
	if profile.state != facts.StateNotFound {
		m.Sources = append(m.Sources, profile.id)
	}
	m.Sources = append(m.Sources, files.sources...)

	unknown := func(reason facts.Reason) claudecode.Managed {
		m.State, m.Reason = facts.StateUnknown, reason
		if reason == facts.ReasonMalformed {
			m.Limitations = append(m.Limitations, limitRefuseStart)
		}
		return m
	}
	supply := func(supplier claudecode.Supplier, s claudecode.Settings) claudecode.Managed {
		if reason, bad := behaviourReason(s); bad {
			return unknown(reason)
		}
		m.State, m.Supplier, m.Settings = facts.StatePresent, supplier, s
		return m
	}

	switch {
	case cache.state == facts.StateUnknown:
		return unknown(cache.reason)
	case cache.state == facts.StatePresent && carriesPolicy(cache.settings):
		if files.state == facts.StateUnknown && files.reason == facts.ReasonMalformed {
			return unknown(files.reason)
		}
		m.Lower = append(m.Lower, files.sources...)
		if profile.state != facts.StateNotFound {
			m.Lower = append(m.Lower, profile.id)
			m.Limitations = append(m.Limitations, limitProfileEnv)
			m.EnvUnread = true
		}
		if len(m.Lower) > 0 {
			m.Limitations = append(m.Limitations, limitLowerTiers)
		}
		settings := fillEnv(cache.settings, files)
		if files.state == facts.StateUnknown {
			settings.EnvState = facts.StateUnknown
			m.EnvReason = files.reason
			m.Limitations = append(m.Limitations, limitFilesEnv)
			m.EnvUnread = true
		}
		m.Documents = []claudecode.Settings{cache.settings}
		return supply(claudecode.SupplierCache, settings)
	case profile.state == facts.StateUnknown:
		return unknown(facts.ReasonUnreadable)
	case profile.state == facts.StatePresent:
		return unknown(facts.ReasonManagedProfile)
	case files.state == facts.StateUnknown:
		return unknown(files.reason)
	case files.state == facts.StatePresent && carriesPolicy(files.settings):
		m.Conflicts = files.conflicts
		m.Documents = files.documents
		return supply(claudecode.SupplierFiles, files.settings)
	}
	if len(m.Sources) > 0 {
		m.State = facts.StatePresent
	}
	return m
}

// behaviourReason checks managedSourcesBehavior on the supplier's document: absent or
// first-wins is fine, merge is not modelled, anything else is invalid.
func behaviourReason(s claudecode.Settings) (facts.Reason, bool) {
	b := s.ManagedBehaviour
	switch {
	case b.State == facts.StateNotFound:
		return "", false
	case b.State == facts.StateUnknown:
		return facts.ReasonManagedBehaviourInvalid, true
	case b.Text == "first-wins":
		return "", false
	case b.Text == "merge":
		return facts.ReasonManagedMerge, true
	default:
		return facts.ReasonManagedBehaviourInvalid, true
	}
}

// fillEnv adds the managed files' environment variables that the cache leaves unset: env merges
// per variable across the admin sources (research S17, 2.1.223 and later), the cache winning.
func fillEnv(cache claudecode.Settings, files managedFiles) claudecode.Settings {
	if files.state != facts.StatePresent {
		return cache
	}
	set := map[string]bool{}
	for _, e := range cache.Env {
		set[e.Name] = true
	}
	env, flags := slices.Clone(cache.Env), slices.Clone(cache.UpdateFlags)
	pluginFlags := slices.Clone(cache.PluginUpdateFlags)
	for _, e := range files.settings.Env {
		if !set[e.Name] {
			env = append(env, e)
		}
	}
	for _, name := range files.settings.UpdateFlags {
		if !set[name] {
			flags = append(flags, name)
		}
	}
	for _, name := range files.settings.PluginUpdateFlags {
		if !set[name] {
			pluginFlags = append(pluginFlags, name)
		}
	}
	slices.SortFunc(env, func(a, b claudecode.EnvEntry) int { return strings.Compare(a.Name, b.Name) })
	slices.Sort(flags)
	slices.Sort(pluginFlags)
	cache.Env, cache.UpdateFlags = env, slices.Compact(flags)
	cache.PluginUpdateFlags = slices.Compact(pluginFlags)
	if len(cache.Env) > 0 && cache.EnvState != facts.StateUnknown {
		cache.EnvState = facts.StatePresent
	}
	return cache
}

// managedLocks reads the four lock keys Claude Code takes from every admin source, not only the
// supplier (spec FR-220.6, research S42): a true in any source turns a lock on; otherwise a lock
// is unknown when any source cannot be read or is not interpreted, or when a document's sandbox
// block holds a wrong-typed field. While a domain or read lock is on its list is the union across
// the sources.
func managedLocks(cache cacheTier, files managedFiles, profile profileTier) claudecode.ManagedLocks {
	var docs []claudecode.Settings
	var cause facts.Reason
	note := func(r facts.Reason) {
		if cause == "" {
			cause = r
		}
	}
	switch cache.state {
	case facts.StatePresent:
		docs = append(docs, cache.settings)
	case facts.StateUnknown:
		note(cache.reason)
	case facts.StateNotFound:
	}
	switch files.state {
	case facts.StateUnknown:
		note(files.reason)
	case facts.StatePresent, facts.StateNotFound:
	}
	docs = append(docs, files.documents...)
	switch profile.state {
	case facts.StatePresent:
		note(facts.ReasonManagedProfile)
	case facts.StateUnknown:
		note(facts.ReasonUnreadable)
	case facts.StateNotFound:
	}

	out := claudecode.ManagedLocks{}
	keys := []struct {
		into *claudecode.Value
		get  func(claudecode.Settings) claudecode.Value
	}{
		{&out.DomainsOnly, func(s claudecode.Settings) claudecode.Value { return s.Sandbox.ManagedDomainsOnly }},
		{&out.ReadPathsOnly, func(s claudecode.Settings) claudecode.Value { return s.Sandbox.ManagedReadPathsOnly }},
		{&out.FilesystemDisabled, func(s claudecode.Settings) claudecode.Value { return s.Sandbox.FilesystemDisabled }},
		{&out.StrictAllowlist, func(s claudecode.Settings) claudecode.Value { return s.Sandbox.StrictAllowlist }},
	}
	for _, k := range keys {
		on, unknown, sawFalse := false, cause != "", false
		for _, doc := range docs {
			v := k.get(doc)
			switch {
			case doc.Sandbox.Invalid:
				unknown = true
				note(facts.ReasonMalformed)
			case v.State == facts.StatePresent && v.Bool:
				on = true
			case v.State == facts.StatePresent:
				sawFalse = true
			case v.State == facts.StateUnknown:
				unknown = true
				note(facts.ReasonMalformed)
			case v.State == facts.StateNotFound:
			}
		}
		switch {
		case on:
			*k.into = claudecode.Value{State: facts.StatePresent, Bool: true}
		case unknown:
			*k.into = claudecode.Value{State: facts.StateUnknown}
		case sawFalse:
			*k.into = claudecode.Value{State: facts.StatePresent}
		default:
			*k.into = claudecode.Value{State: facts.StateNotFound}
		}
	}
	for _, doc := range docs {
		anySet := doc.Sandbox.ManagedDomainsOnly.State != facts.StateNotFound || doc.Sandbox.ManagedReadPathsOnly.State != facts.StateNotFound ||
			doc.Sandbox.FilesystemDisabled.State != facts.StateNotFound || doc.Sandbox.StrictAllowlist.State != facts.StateNotFound
		if anySet {
			out.Sources = append(out.Sources, doc.Source)
		}
		out.Domains = append(out.Domains, doc.Sandbox.AllowedDomains.Items...)
		out.Domains = append(out.Domains, webFetchDomains(doc)...)
		out.ReadPaths = append(out.ReadPaths, doc.Sandbox.AllowRead.Items...)
		out.DomainsUnknown = out.DomainsUnknown || doc.Sandbox.AllowedDomains.State == facts.StateUnknown || doc.Sandbox.Invalid || doc.Allow.State == facts.StateUnknown
		out.ReadPathsUnknown = out.ReadPathsUnknown || doc.Sandbox.AllowRead.State == facts.StateUnknown || doc.Sandbox.Invalid
	}
	if cause != "" {
		out.DomainsUnknown, out.ReadPathsUnknown = true, true
	}
	out.Reason = cause
	slices.Sort(out.Domains)
	out.Domains = slices.Compact(out.Domains)
	return out
}

// webFetchDomains are the hosts named by a document's WebFetch(domain:...) allow rules.
func webFetchDomains(s claudecode.Settings) []string {
	var hosts []string
	for _, rule := range s.Allow.Items {
		if inner, ok := strings.CutPrefix(rule, "WebFetch(domain:"); ok && strings.HasSuffix(inner, ")") {
			hosts = append(hosts, strings.TrimSuffix(inner, ")"))
		}
	}
	return hosts
}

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

// maxPluginDepth is the most directory levels below a plugin root that Abri descends (NFR-3B02).
const maxPluginDepth = 8

// Source roles of the plugin records and of the files inside an installed plugin.
const (
	rolePluginRecord = "plugin-record"
	rolePluginFile   = "plugin-file"
)

// pluginProject is a selected project as plugin records can name it: its display path and every
// form of its path the state-file matching accepts.
type pluginProject struct {
	display string
	forms   []string
}

// readPlugins reads one assessed home's plugin and marketplace records. When a cache override was
// observed it opens nothing: neither record file, nor the default tree, nor the override itself,
// and the recorded inventory is unknown (spec FR-3B02). A record naming a project that was not
// selected contributes its protected display path to Unassessed and nothing else.
func (c *collector) readPlugins(home string, override bool, projects []pluginProject) claudecode.PluginInventory {
	dir := filepath.Join(home, claudecode.PluginDir)
	var inv claudecode.PluginInventory
	files := []struct {
		name string
		dst  *claudecode.RecordFile
		src  facts.Source
	}{
		{name: claudecode.InstalledPluginsFile, dst: &inv.Installed},
		{name: claudecode.KnownMarketplacesFile, dst: &inv.Known},
	}
	for i := range files {
		files[i].src = c.pluginRecordSource(filepath.Join(dir, files[i].name))
		*files[i].dst = claudecode.RecordFile{Source: files[i].src.ID}
		if override {
			files[i].dst.State, files[i].dst.Reason = facts.StateUnknown, facts.ReasonPluginCacheOverride
		}
	}
	inv.Override = override
	record := func() {
		for _, f := range files {
			f.src.State, f.src.Reason = f.dst.State, f.dst.Reason
			c.sources = append(c.sources, f.src)
		}
	}
	if override {
		record()
		return inv
	}
	rel, err := filepath.Rel(c.platformRoot, dir)
	if err != nil {
		rel = ".."
	}
	opts := c.opts
	opts.Limits.MaxDepth = maxPluginDepth
	root, err := safefs.OpenVerifiedRoot(c.platformRoot, rel, opts)
	if err != nil {
		state, reason := stateFor(err)
		for _, f := range files {
			f.dst.State, f.dst.Reason = state, reason
		}
		record()
		return inv
	}
	defer func() { _ = root.Close() }()

	r := &pluginReader{c: c, dir: dir, root: root, opts: opts, projects: projects}
	inv.Plugins = r.installed(&inv.Installed)
	inv.Marketplaces = r.known(&inv.Known)
	record()
	slices.Sort(r.unassessed)
	inv.Unassessed = slices.Compact(r.unassessed)
	return inv
}

// pluginRecordSource builds a record file's source; its state is filled in by setRecordSources.
func (c *collector) pluginRecordSource(abs string) facts.Source {
	display := protectPluginIdentity(c.anchors.DisplayPath(abs))
	return facts.Source{ID: facts.ShortID(rolePluginRecord, display), Path: display, Scope: facts.ScopeUser, Role: rolePluginRecord}
}

// pluginReader reads the records of one verified plugin root.
type pluginReader struct {
	c          *collector
	dir        string
	root       *safefs.VerifiedRoot
	opts       safefs.Options
	projects   []pluginProject
	unassessed []string
	// next is the position of the next record in its file.
	next int
	// read holds what each installation yielded, so one that several records name is opened once.
	read map[string]claudecode.PluginRecord
	// aggregates holds each installation's aggregate identity, keyed like read (spec FR-510).
	aggregates map[string]facts.Identity
}

// readOnce reads an installation the first time a record names it and reuses the result for later
// records of the same installation (a plugin installed in two scopes shares its directory).
func (r *pluginReader) readOnce(rec *claudecode.PluginRecord, rel string) {
	if done, ok := r.read[rel]; ok {
		rec.InstallState, rec.InstallReason, rec.Manifest, rec.Components = done.InstallState, done.InstallReason, done.Manifest, done.Components
		rec.Hooks, rec.MCP, rec.Options, rec.Instructions = done.Hooks, done.MCP, done.Options, done.Instructions
		return
	}
	r.readInstallation(rec, rel)
	if r.read == nil {
		r.read = map[string]claudecode.PluginRecord{}
	}
	r.read[rel] = *rec
}

// installed reads installed_plugins.json: {"plugins": {"name@marketplace": [{record}, ...]}}.
func (r *pluginReader) installed(file *claudecode.RecordFile) []claudecode.PluginRecord {
	data, ok := r.readRecordFile(claudecode.InstalledPluginsFile, file)
	if !ok {
		return nil
	}
	var records []claudecode.PluginRecord
	reason := func() facts.Reason {
		var plugins json.RawMessage
		err := eachPluginField(data, func(_ int, name string, value json.RawMessage) error {
			if name == "plugins" {
				plugins = value
			}
			return nil
		})
		if err != nil || plugins == nil {
			return facts.ReasonMalformed
		}
		return r.eachInstalled(plugins, file.Source, &records)
	}()
	if reason != "" {
		file.State, file.Reason = facts.StateUnknown, reason
		return nil
	}
	file.State = facts.StatePresent
	return records
}

// readRecordFile reads one record file within the limits. It reports false when the file is
// absent, unreadable, over a limit or malformed, with the file's state set.
func (r *pluginReader) readRecordFile(name string, file *claudecode.RecordFile) ([]byte, bool) {
	data, err := r.root.ReadFile(name)
	if err != nil {
		file.State, file.Reason = stateFor(err)
		return nil, false
	}
	if reason := checkDocument(data); reason != "" {
		file.State, file.Reason = facts.StateUnknown, reason
		return nil, false
	}
	return data, true
}

// checkDocument bounds a plugin document before it is decoded: malformed when it is not valid JSON
// (the entry counter assumes a complete document), over-limit when it nests deeper than 32 levels
// or holds more than 10,000 entries in one object or array.
func checkDocument(data []byte) facts.Reason {
	switch {
	case !json.Valid(data):
		return facts.ReasonMalformed
	case nestsDeeperThan(data), extensionEntriesOverLimit(data):
		return facts.ReasonOverLimit
	}
	return ""
}

// eachInstalled walks the plugins object in source order and reduces each record. It returns a
// reason when the walk itself fails.
func (r *pluginReader) eachInstalled(plugins json.RawMessage, source string, out *[]claudecode.PluginRecord) facts.Reason {
	err := eachPluginField(plugins, func(_ int, name string, value json.RawMessage) error {
		id := protectPluginIdentity(name)
		var entries []json.RawMessage
		if json.Unmarshal(value, &entries) != nil {
			*out = append(*out, r.unknownRecord(id, source, facts.ReasonUnsupported))
			return nil
		}
		for i, entry := range entries {
			if rec, keep := r.record(id, i, entry, source); keep {
				*out = append(*out, rec)
			}
		}
		return nil
	})
	if err != nil {
		return facts.ReasonMalformed
	}
	return ""
}

// unknownRecord keeps the place of a record whose form cannot be reduced.
func (r *pluginReader) unknownRecord(id, source string, reason facts.Reason) claudecode.PluginRecord {
	rec := claudecode.PluginRecord{ID: id, Source: source, Position: r.next, State: facts.StateUnknown, Reason: reason}
	rec.Name, rec.Marketplace = splitPluginID(id)
	rec.Key = fmt.Sprintf("plugins.%s #%d", id, rec.Position)
	r.next++
	return rec
}

// splitPluginID splits name@marketplace at the last @.
func splitPluginID(id string) (string, string) {
	if i := strings.LastIndex(id, "@"); i > 0 {
		return id[:i], id[i+1:]
	}
	return id, ""
}

// Recorded installation scopes.
const (
	scopeUser    = "user"
	scopeProject = "project"
	scopeLocal   = "local"
	scopeManaged = "managed"
)

// record reduces one installation record. A project or local record for a project that was not
// selected is reduced to its protected path and nothing else; its installation is never opened.
func (r *pluginReader) record(id string, index int, raw json.RawMessage, source string) (claudecode.PluginRecord, bool) {
	position := r.next
	rec := r.unknownRecord(id, source, facts.ReasonMalformed)
	rec.Key = fmt.Sprintf("plugins.%s[%d] #%d", id, index, position)
	var fields map[string]json.RawMessage
	if json.Unmarshal(raw, &fields) != nil || fields == nil {
		return rec, true
	}
	str := func(key string) (string, bool) {
		var s string
		if v, ok := fields[key]; ok && json.Unmarshal(v, &s) == nil {
			return s, true
		}
		return "", false
	}
	scope, _ := str("scope")
	switch scope {
	case scopeUser, scopeProject, scopeLocal, scopeManaged:
		rec.Scope = scope
	case "":
		rec.Scope = scopeUser
	default:
		rec.Reason = facts.ReasonUnsupported
		return rec, true
	}
	if project, ok := str("projectPath"); ok && project != "" {
		shown, selected := r.selectedProject(project)
		if !selected {
			r.unassessed = append(r.unassessed, shown)
			return claudecode.PluginRecord{}, false
		}
		rec.Project = shown
	} else if rec.Scope == scopeProject || rec.Scope == scopeLocal {
		rec.Reason = facts.ReasonUnsupported
		return rec, true
	}
	rec.Version, rec.VersionWithheld, rec.VersionMalformed = reduceVersion(fields["version"])
	commit, _ := str("gitCommitSha")
	rec.SHARecorded = commit != ""
	install, ok := str("installPath")
	rec.Position, rec.State, rec.Reason = position, facts.StatePresent, ""
	if !ok || install == "" {
		rec.State, rec.Reason = facts.StateUnknown, facts.ReasonMalformed
		return rec, true
	}
	rec.Path = protectPluginIdentity(r.c.anchors.DisplayPath(filepath.Clean(install)))
	rel, contained := r.contained(r.c.onDisk(install))
	if !contained {
		rec.State, rec.Reason = facts.StateUnknown, facts.ReasonOutsideScope
		return rec, true
	}
	r.readOnce(&rec, rel)
	rec.Identity = r.c.keep(r.identity(rel, commit))
	return rec, true
}

// selectedProject reports the display path of the selected project a record names, when it names
// one, and otherwise the protected display path of the project it names.
func (r *pluginReader) selectedProject(path string) (string, bool) {
	clean := filepath.Clean(path)
	for _, p := range r.projects {
		if slices.Contains(p.forms, clean) || slices.Contains(p.forms, r.c.onDisk(clean)) {
			return p.display, true
		}
	}
	return protectPluginIdentity(r.c.anchors.DisplayPath(clean)), false
}

// contained reports an installation path's place below the plugin root. A path that is relative,
// equals the root or leaves it is not contained; Abri never widens its root from inspected data.
func (r *pluginReader) contained(install string) (string, bool) {
	if !filepath.IsAbs(install) {
		return "", false
	}
	rel, err := filepath.Rel(r.dir, filepath.Clean(install))
	if err != nil || rel == "." || rel == ".." || strings.HasPrefix(rel, ".."+string(filepath.Separator)) {
		return "", false
	}
	return rel, true
}

// known reads known_marketplaces.json: {"name": {"source": {...}, "autoUpdate": bool}}.
func (r *pluginReader) known(file *claudecode.RecordFile) []claudecode.MarketplaceRecord {
	data, ok := r.readRecordFile(claudecode.KnownMarketplacesFile, file)
	if !ok {
		return nil
	}
	var records []claudecode.MarketplaceRecord
	err := eachPluginField(data, func(position int, name string, value json.RawMessage) error {
		rec := reduceMarketplace(position, name, value, file.Source, r.c.anchors.DisplayPath)
		var fields map[string]json.RawMessage
		var location string
		if json.Unmarshal(value, &fields) == nil && json.Unmarshal(fields["installLocation"], &location) == nil && location != "" {
			r.marketplaceEntries(&rec, location)
		}
		records = append(records, rec)
		return nil
	})
	if err != nil {
		file.State, file.Reason = facts.StateUnknown, facts.ReasonMalformed
		return nil
	}
	file.State = facts.StatePresent
	return records
}

// reduceMarketplace keeps a marketplace record's name, source kind and repository or host, and
// its autoUpdate tri-state. Refs, shas, URL paths and user-info are dropped (spec FR-3B05). A nil
// display keeps no path at all, as for a marketplace named in settings.
func reduceMarketplace(position int, name string, raw json.RawMessage, source string, display func(string) string) claudecode.MarketplaceRecord {
	id := protectPluginIdentity(name)
	rec := claudecode.MarketplaceRecord{
		Name: id, Source: source, Key: id, Position: position,
		State: facts.StateUnknown, Reason: facts.ReasonMalformed, AutoUpdate: claudecode.Value{State: facts.StateNotFound},
	}
	var fields map[string]json.RawMessage
	if json.Unmarshal(raw, &fields) != nil || fields == nil {
		return rec
	}
	rec.AutoUpdate = boolValue(nullAsAbsent(fields["autoUpdate"]), facts.StatePresent)
	var desc map[string]json.RawMessage
	if json.Unmarshal(fields["source"], &desc) != nil || desc == nil {
		return rec
	}
	str := func(key string) string {
		var s string
		_ = json.Unmarshal(desc[key], &s)
		return s
	}
	rec.State, rec.Reason = facts.StatePresent, ""
	rec.Kind = protectPluginIdentity(str("source"))
	rec.IdentityRecorded = str("sha") != "" || str("ref") != "" && protectPluginIdentity(str("ref")) != str("ref")
	switch {
	case str("source") == "command":
		rec.Exception = "command"
	case fields["headersHelper"] != nil || desc["headersHelper"] != nil:
		rec.Exception = "headers-helper"
	case fields["seed"] != nil:
		rec.Exception = "seed"
	}
	kind := str("source")
	switch kind {
	case "github":
		if githubRepo.MatchString(str("repo")) {
			rec.Repo = protectPluginIdentity(str("repo"))
		}
	case "git", "url", "git-subdir":
		rec.Repo = protectPluginIdentity(reduceEndpoint(str("url")).Host)
	case "directory", "file":
		if display != nil && str("path") != "" {
			rec.Repo = protectPluginIdentity(display(filepath.Clean(str("path"))))
		}
	}
	// A descriptor of an unsupported kind, or without what its kind needs, is not reported as
	// present, and nothing from it is echoed: a repository that is not owner/name, a URL without a
	// host and an empty path are malformed; a kind Abri does not know is unsupported.
	switch {
	case !slices.Contains(marketplaceKinds, kind) && kind != "":
		rec.State, rec.Reason, rec.Kind, rec.Repo = facts.StateUnknown, facts.ReasonUnsupported, "", ""
	case kind == "" || (kind == "github" || kind == "git" || kind == "url" || kind == "git-subdir") && rec.Repo == "" ||
		(kind == "directory" || kind == "file") && str("path") == "":
		rec.State, rec.Reason, rec.Repo = facts.StateUnknown, facts.ReasonMalformed, ""
	}
	return rec
}

// nullAsAbsent makes a JSON null read as an absent key.
func nullAsAbsent(raw json.RawMessage) json.RawMessage {
	if string(raw) == "null" {
		return nil
	}
	return raw
}

// marketplaceKinds are the source kinds of a marketplace record that Abri reads; any other kind is
// unsupported and none of its fields is kept.
var marketplaceKinds = []string{"github", "git", "url", "git-subdir", "directory", "file", "npm", "command", "settings"}

// githubRepo is the owner/name form of a github source.
var githubRepo = regexp.MustCompile(`^[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+$`)

// marketplaceFile is the manifest of a marketplace, inside its installation location.
const marketplaceFile = ".claude-plugin/marketplace.json"

// marketplaceEntries reads the plugin entries of a marketplace's own manifest, to learn each entry's
// version. The location is opened as a verified root of its own, below the plugin root; a location
// outside it, a link or an unreadable manifest leaves the entries unknown, with the reason.
func (r *pluginReader) marketplaceEntries(rec *claudecode.MarketplaceRecord, location string) {
	rel, contained := r.contained(location)
	display := protectPluginIdentity(r.c.anchors.DisplayPath(filepath.Join(r.dir, rel, marketplaceFile)))
	src := facts.Source{ID: facts.ShortID(rolePluginFile, "marketplace", fmt.Sprint(rec.Position), display), Path: display, Scope: facts.ScopeUser, Role: rolePluginFile}
	rec.EntriesSource = src.ID
	defer func() {
		src.State, src.Reason = rec.EntriesState, rec.EntriesReason
		r.c.sources = append(r.c.sources, src)
	}()
	if !contained {
		rec.EntriesState, rec.EntriesReason = facts.StateUnknown, facts.ReasonOutsideScope
		return
	}
	fromRoot, err := filepath.Rel(r.c.platformRoot, filepath.Join(r.dir, rel))
	if err != nil {
		rec.EntriesState, rec.EntriesReason = facts.StateUnknown, facts.ReasonOutsideScope
		return
	}
	root, err := safefs.OpenVerifiedRoot(r.c.platformRoot, fromRoot, r.opts)
	if err != nil {
		rec.EntriesState, rec.EntriesReason = stateFor(err)
		return
	}
	defer func() { _ = root.Close() }()
	data, err := root.ReadFile(marketplaceFile)
	if err != nil {
		rec.EntriesState, rec.EntriesReason = stateFor(err)
		return
	}
	if reason := checkDocument(data); reason != "" {
		rec.EntriesState, rec.EntriesReason = facts.StateUnknown, reason
		return
	}
	var top map[string]json.RawMessage
	var entries []map[string]json.RawMessage
	if json.Unmarshal(data, &top) != nil || json.Unmarshal(top["plugins"], &entries) != nil {
		rec.EntriesState, rec.EntriesReason = facts.StateUnknown, facts.ReasonMalformed
		return
	}
	rec.EntriesState = facts.StatePresent
	for i, e := range entries {
		var name string
		if json.Unmarshal(e["name"], &name) != nil || name == "" {
			continue
		}
		entry := claudecode.MarketplaceEntry{Name: protectPluginIdentity(name), Key: fmt.Sprintf("plugins[%d]", i)}
		entry.Version, entry.VersionWithheld, entry.VersionMalformed = reduceVersion(e["version"])
		rec.Entries = append(rec.Entries, entry)
	}
}

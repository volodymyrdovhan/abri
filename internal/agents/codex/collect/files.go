package collect

import (
	"errors"
	"io/fs"
	"path/filepath"
	"slices"
	"strings"

	"github.com/volodymyrdovhan/abri/internal/agents/codex"
	"github.com/volodymyrdovhan/abri/internal/facts"
	"github.com/volodymyrdovhan/abri/internal/safefs"
)

type collector struct {
	agent                  Agent
	row                    codex.Table
	platformRoot, userHome string
	opts                   safefs.Options
	// protected says whether a path is a credential file or lies in a credential folder.
	protected func(string) bool
	// above are the configuration files Codex reads before a project's, highest first, and
	// preference whether a managed preference, which Abri does not read, may set more.
	above      []codex.Document
	preference facts.State
	sources    []facts.Source
	// names are the credential name patterns and runners the package runner programs.
	names, runners []string
}

// Source scopes of Codex files.
const (
	scopeUser    = "user"
	scopeSystem  = "system"
	scopeProfile = "profile"
	scopeProject = "project"
	scopeManaged = "managed"
	scopePlugin  = "plugin"
)

// lstat checks one absolute path without following it.
func (c *collector) lstat(p string) (fs.FileInfo, error) {
	return safefs.New(nil, []string{p}, c.opts).Lstat(p)
}

// protectedDir says whether what a directory holds is protected. A folder's own name, such as
// "app.env", does not protect the files in it.
func (c *collector) protectedDir(abs string) bool { return c.protected(filepath.Join(abs, "any")) }

// dir opens a directory below the platform root without following any link to it.
func (c *collector) dir(abs string) (*safefs.VerifiedRoot, error) {
	if c.protectedDir(abs) {
		return nil, safefs.ErrProtected
	}
	rel, err := filepath.Rel(c.platformRoot, abs)
	if err != nil {
		return nil, safefs.ErrOutsideScope
	}
	return safefs.OpenVerifiedRoot(c.platformRoot, rel, c.opts)
}

// read returns a file below dir; a link that leaves dir is not followed. A credential file is not
// opened, and neither is a file with more than one name on disk: another name may be a credential
// file that no path shows.
func (c *collector) read(dir, name string) ([]byte, error) {
	root, err := c.dir(dir)
	if err != nil {
		return nil, err
	}
	defer func() { _ = root.Close() }()
	file, err := root.Resolve(name)
	switch {
	case err != nil:
		return nil, err
	case c.protected(file.Path()):
		return nil, safefs.ErrProtected
	case file.Links() > 1:
		return nil, errHardLinked
	}
	data, err := root.ReadResolved(file)
	if errors.Is(err, safefs.ErrNotFound) {
		// The file was there a moment ago, so a missing one is a change, not an absence.
		err = safefs.ErrChanged
	}
	return data, err
}

func stateFor(err error) (facts.State, facts.Reason) {
	switch {
	case err == nil:
		return facts.StatePresent, ""
	case errors.Is(err, safefs.ErrNotFound):
		return facts.StateNotFound, ""
	case errors.Is(err, errMalformed):
		return facts.StateUnknown, facts.ReasonMalformed
	case errors.Is(err, safefs.ErrOutsideScope):
		return facts.StateUnknown, facts.ReasonOutsideScope
	case errors.Is(err, safefs.ErrSymlinkLoop):
		return facts.StateUnknown, facts.ReasonSymlinkLoop
	case errors.Is(err, safefs.ErrOverLimit):
		return facts.StateUnknown, facts.ReasonOverLimit
	case errors.Is(err, errUnsupported):
		return facts.StateUnknown, facts.ReasonUnsupported
	case errors.Is(err, safefs.ErrProtected):
		return facts.StateUnknown, facts.ReasonProtectedTarget
	case errors.Is(err, errHardLinked):
		return facts.StateUnknown, facts.ReasonHardLinked
	case errors.Is(err, errMainCheckout):
		return facts.StateUnknown, facts.ReasonGitfileMainCheckout
	case errors.Is(err, safefs.ErrChanged):
		return facts.StateUnknown, facts.ReasonChangedAfterCheck
	default:
		return facts.StateUnknown, facts.ReasonUnreadable
	}
}

// source records one file. Its id names the agent, so that a path Claude Code also reads stays a
// source of its own.
func (c *collector) source(path, shown, scope string, err error) facts.Source {
	return c.record(path, shown, scope, facts.RoleSettings, err)
}

func (c *collector) record(path, shown, scope, role string, err error) facts.Source {
	state, reason := stateFor(err)
	if shown == "" {
		shown = c.agent.Anchors.DisplayPath(path)
	}
	s := facts.Source{ID: facts.ShortID(facts.AgentCodex, scope, shown), Path: shown, Scope: scope, Role: role, State: state, Reason: reason}
	if !slices.ContainsFunc(c.sources, func(o facts.Source) bool { return o.ID == s.ID }) {
		c.sources = append(c.sources, s)
	}
	return s
}

func (c *collector) document(dir, name, shownDir, scope string) codex.Document {
	data, err := c.read(dir, name)
	var settings codex.Settings
	var extensions codex.Extensions
	if err == nil {
		settings, err = decodeSettings(data)
	}
	if err == nil {
		extensions, err = c.decodeExtensions(data)
	}
	shown := ""
	if shownDir != "" {
		shown = shownDir + "/" + name
	}
	return codex.Document{Source: c.source(filepath.Join(dir, name), shown, scope, err), Settings: settings, Extensions: extensions}
}

func (c *collector) requirements(dir string) codex.Requirements {
	data, err := c.read(dir, codex.RequirementsFile)
	var r codex.Requirements
	if err == nil {
		r, err = decodeRequirements(data)
	}
	r.Source = c.source(filepath.Join(dir, codex.RequirementsFile), c.row.SystemDirShown+"/"+codex.RequirementsFile, scopeManaged, err)
	return r
}

// list names the entries of a directory with a suffix; a missing directory has none.
func (c *collector) list(dir, suffix string) ([]string, error) {
	entries, err := c.entries(dir, suffix)
	var names []string
	for _, e := range entries {
		names = append(names, e.Name())
	}
	return names, err
}

func (c *collector) entries(dir, suffix string) ([]fs.DirEntry, error) {
	root, err := c.dir(dir)
	if errors.Is(err, safefs.ErrNotFound) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	defer func() { _ = root.Close() }()
	entries, err := root.ReadDir(".")
	if err != nil {
		return nil, err
	}
	return slices.DeleteFunc(entries, func(e fs.DirEntry) bool { return !strings.HasSuffix(e.Name(), suffix) || e.IsDir() }), nil
}

// ruleFiles reads the rule files of one configuration folder. A folder that cannot be listed, or a
// file that cannot be read or understood, is one unknown entry. Codex takes regular files only, so a
// link has no rule in force and is passed over.
func (c *collector) ruleFiles(configDir, shownDir, scope string) []codex.RuleFile {
	dir := filepath.Join(configDir, codex.RulesDir)
	shown := shownDir
	if shown == "" {
		shown = c.agent.Anchors.DisplayPath(configDir)
	}
	shown += "/" + codex.RulesDir
	entries, err := c.entries(dir, codex.RulesSuffix)
	if err != nil {
		return []codex.RuleFile{{Source: c.source(dir, shown, scope, err)}}
	}
	var out []codex.RuleFile
	for _, e := range entries {
		if !e.Type().IsRegular() {
			continue
		}
		name := e.Name()
		data, err := c.read(dir, name)
		var rules []codex.Rule
		if err == nil {
			var ok bool
			if rules, ok = parseRules(data); !ok {
				err = errMalformed
			}
		}
		out = append(out, codex.RuleFile{Source: c.source(filepath.Join(dir, name), shown+"/"+name, scope, err), Rules: rules})
	}
	return out
}

func (c *collector) collect(r resolved) codex.Collected {
	out := codex.Collected{Present: facts.StateNotFound}
	system, ok := c.agent.anchor(c.row.SystemDir)
	if ok {
		out.System = c.document(system, codex.ConfigFile, c.row.SystemDirShown, scopeSystem)
		out.Managed = c.document(system, codex.ManagedFile, c.row.SystemDirShown, scopeManaged)
		out.Requirements = c.requirements(system)
		out.SystemRules = c.ruleFiles(system, c.row.SystemDirShown, scopeSystem)
		out.SystemHooks = c.hookFiles(system, c.row.SystemDirShown, scopeSystem)
		for _, s := range []facts.State{out.System.Source.State, out.Managed.Source.State, out.Requirements.Source.State} {
			if s == facts.StatePresent {
				out.Present = facts.StatePresent
			}
		}
	}
	out.Profile = c.agent.Anchors.PolicyStorePresent(c.row.PolicyStore)
	if out.Profile == facts.StatePresent {
		out.Present = facts.StatePresent
	}
	out.Instructions = c.tree(filepath.Join(r.userHome, filepath.FromSlash(userSkills)), "", scopeUser, skillTree)
	if ok {
		out.Instructions = append(out.Instructions, c.tree(filepath.Join(system, skillsDir), c.row.SystemDirShown+"/"+skillsDir, scopeSystem, skillTree)...)
		out.Instructions = append(out.Instructions, c.tree(filepath.Join(system, agentsDir), c.row.SystemDirShown+"/"+agentsDir, scopeSystem, agentTree)...)
	}
	c.above, c.preference = []codex.Document{out.Managed, out.System}, out.Profile
	unchecked := false
	for _, canonical := range r.homes {
		home, state := c.home(canonical, r)
		switch state {
		case facts.StatePresent:
			out.Present = facts.StatePresent
		case facts.StateUnknown:
			unchecked = true
		case facts.StateNotFound:
		}
		out.Homes = append(out.Homes, home)
	}
	if unchecked && out.Present != facts.StatePresent {
		out.Present = facts.StateUnknown
	}
	return out
}

// homeMarkers are the entries whose existence shows Codex has used a home.
var homeMarkers = []string{codex.ConfigFile, codex.AuthFile, codex.RulesDir, "AGENTS.md", "hooks.json"}

// home reads one Codex home and what it says about the named projects. The state says whether
// Codex was detected there.
func (c *collector) home(canonical string, r resolved) (codex.Home, facts.State) {
	h := codex.Home{Canonical: canonical, Path: c.agent.Anchors.DisplayPath(canonical)}
	info, err := c.lstat(canonical)
	state := facts.StateNotFound
	switch {
	case err == nil && !c.agent.Anchors.OwnedByUser(info):
		// Another user's home is never read.
		h.NotOwned = true
		h.User = codex.Document{Source: c.source(canonical, "", scopeUser, safefs.ErrOutsideScope)}
		return h, facts.StateUnknown
	case err != nil && !errors.Is(err, safefs.ErrNotFound):
		state = facts.StateUnknown
	}
	for _, name := range homeMarkers {
		if _, err := c.lstat(filepath.Join(canonical, name)); err == nil {
			state = facts.StatePresent
		}
	}
	h.User = c.document(canonical, codex.ConfigFile, "", scopeUser)
	names, err := c.list(canonical, codex.ProfileSuffix)
	if err != nil && !errors.Is(err, safefs.ErrNotFound) && state != facts.StatePresent {
		state = facts.StateUnknown
	}
	for _, name := range names {
		profile := strings.TrimSuffix(name, codex.ProfileSuffix)
		if profile == "" {
			continue
		}
		h.Profiles = append(h.Profiles, codex.Profile{Name: profile, Document: c.document(canonical, name, "", scopeProfile)})
		state = facts.StatePresent
	}
	h.Rules = c.ruleFiles(canonical, "", scopeUser)
	h.HookFiles = c.hookFiles(canonical, "", scopeUser)
	covered := map[string]bool{}
	base := discovery{docs: []codex.Document{c.above[0], h.User, c.above[1]}, preference: c.preference, home: canonical}
	h.Projects = c.projects(r, base, covered)
	for i, p := range h.Profiles {
		// A profile that says nothing about trust or the project root changes neither.
		s := p.Document.Settings
		if p.Document.Readable() && s.Projects == nil && s.RootMarkers == nil {
			h.Profiles[i].Projects = h.Projects
			continue
		}
		with := discovery{docs: []codex.Document{c.above[0], p.Document, h.User, c.above[1]}, preference: c.preference, home: canonical}
		h.Profiles[i].Projects = c.projects(r, with, covered)
	}
	h.Plugins = c.plugins(canonical, h)
	h.Unassessed = c.unassessed(h, covered)
	h.Instructions = c.homeInstructions(canonical)
	return h, state
}

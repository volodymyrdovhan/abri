package collect

import (
	"errors"
	"io/fs"
	"path/filepath"
	"slices"
	"strings"

	"github.com/volodymyrdovhan/abri/internal/agents/antigravity"
	"github.com/volodymyrdovhan/abri/internal/agents/protect"
	"github.com/volodymyrdovhan/abri/internal/facts"
	"github.com/volodymyrdovhan/abri/internal/safefs"
)

type collector struct {
	agent Agent
	resolved
	opts safefs.Options
	// protected says whether a path is a private file or lies in a private folder.
	protected func(string) bool
	sources   []facts.Source
	// sensitive are the credential locations of the rule pack.
	sensitive []facts.SensitiveLocation
	// names are the credential name patterns, runners the package runner programs and readers the
	// programs that print any file they are given.
	names, runners, readers []string
}

// lstat checks one absolute path without following it.
func (c *collector) lstat(p string) (fs.FileInfo, error) {
	return safefs.New(nil, []string{p}, c.opts).Lstat(p)
}

// protectedDir says whether what a directory holds is protected. A folder's own name, such as
// "app.env", does not protect the files in it, and the CLI's folder holds readable files beside
// private ones, each decided by its own name.
func (c *collector) protectedDir(abs string) bool {
	return c.protected(filepath.Join(abs, "any"))
}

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

// read returns the content of a file; see open.
func (c *collector) read(dir, name string) ([]byte, error) {
	data, _, err := c.open(dir, name)
	return data, err
}

// open returns a file below dir, given by its slash-separated name, and its link-free path; a link that
// leaves dir is not followed. A private file is not opened, and neither is a file with more than one name on disk:
// another name may be a private file that no path shows.
func (c *collector) open(dir, name string) ([]byte, string, error) {
	root, err := c.dir(dir)
	if err != nil {
		return nil, "", err
	}
	defer func() { _ = root.Close() }()
	file, err := root.Resolve(filepath.FromSlash(name))
	switch {
	case err != nil:
		return nil, "", err
	case c.protected(file.Path()):
		return nil, "", safefs.ErrProtected
	case file.Links() > 1:
		return nil, "", errHardLinked
	}
	data, err := root.ReadResolved(file)
	if errors.Is(err, safefs.ErrNotFound) {
		// The file was there a moment ago, so a missing one is a change, not an absence.
		err = safefs.ErrChanged
	}
	return data, file.Path(), err
}

var reasons = []struct {
	err    error
	reason facts.Reason
}{
	{errMalformed, facts.ReasonMalformed},
	{errUnsupported, facts.ReasonUnsupported},
	{errHardLinked, facts.ReasonHardLinked},
	{safefs.ErrOutsideScope, facts.ReasonOutsideScope},
	{safefs.ErrSymlinkLoop, facts.ReasonSymlinkLoop},
	{safefs.ErrOverLimit, facts.ReasonOverLimit},
	{safefs.ErrProtected, facts.ReasonProtectedTarget},
	{safefs.ErrChanged, facts.ReasonChangedAfterCheck},
}

func stateFor(err error) (facts.State, facts.Reason) {
	switch {
	case err == nil:
		return facts.StatePresent, ""
	case errors.Is(err, safefs.ErrNotFound):
		return facts.StateNotFound, ""
	}
	for _, r := range reasons {
		if errors.Is(err, r.err) {
			return facts.StateUnknown, r.reason
		}
	}
	return facts.StateUnknown, facts.ReasonUnreadable
}

// source records one file. Its id names the agent, so that a path another agent also reads stays a
// source of its own.
func (c *collector) source(path, scope, role string, err error) facts.Source {
	state, reason := stateFor(err)
	shown := c.agent.Anchors.DisplayPath(path)
	s := facts.Source{ID: facts.ShortID(facts.AgentAntigravity, scope, shown), Path: shown, Scope: scope, Role: role, State: state, Reason: reason}
	if !slices.ContainsFunc(c.sources, func(o facts.Source) bool { return o.ID == s.ID }) {
		c.sources = append(c.sources, s)
	}
	return s
}

// optional reads a file that need not exist: a missing one leaves no source.
func optional[T any](c *collector, dir, name, scope string, decode func([]byte) (T, error)) (facts.Source, T) {
	var out T
	data, err := c.read(dir, name)
	if errors.Is(err, safefs.ErrNotFound) {
		return facts.Source{State: facts.StateNotFound}, out
	}
	if err == nil {
		out, err = decode(data)
	}
	return c.source(filepath.Join(dir, filepath.FromSlash(name)), scope, facts.RoleSettings, err), out
}

// list names the entries of a directory; a missing one has none.
func (c *collector) list(dir string) ([]fs.DirEntry, error) {
	root, err := c.dir(dir)
	if errors.Is(err, safefs.ErrNotFound) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	defer func() { _ = root.Close() }()
	entries, err := root.ReadDir(".")
	if err == nil && len(entries) > maxEntries {
		return nil, safefs.ErrOverLimit
	}
	return entries, err
}

func (c *collector) collect() antigravity.Collected {
	out := antigravity.Collected{Present: facts.StateNotFound}
	unchecked := false
	for _, canonical := range c.homes {
		home, state := c.home(canonical)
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

// home reads one .gemini folder and what it says about the named projects. The state says whether
// Antigravity was detected there: the older Gemini CLI uses the folder too, so its own files are no
// sign (spec FR-002).
func (c *collector) home(canonical string) (antigravity.Home, facts.State) {
	h := antigravity.Home{Canonical: canonical, Path: c.agent.Anchors.DisplayPath(canonical)}
	info, err := c.lstat(canonical)
	state := facts.StateNotFound
	switch {
	case err == nil && !c.agent.Anchors.OwnedByUser(info):
		// Another user's home is never read.
		h.NotOwned = true
		h.Settings.Source = c.source(canonical, facts.ScopeUser, facts.RoleSettings, safefs.ErrOutsideScope)
		return h, facts.StateUnknown
	case err != nil && !errors.Is(err, safefs.ErrNotFound):
		state = facts.StateUnknown
	}
	for _, name := range []string{antigravity.CLIDir, antigravity.SharedDir} {
		switch _, err := c.lstat(filepath.Join(canonical, name)); {
		case err == nil:
			state = facts.StatePresent
		case !errors.Is(err, safefs.ErrNotFound) && state == facts.StateNotFound:
			state = facts.StateUnknown
		}
	}
	if state == facts.StateNotFound {
		return h, state
	}
	data, err := c.read(canonical, antigravity.SettingsFile)
	if err == nil {
		h.Settings.Settings, err = c.settings(data)
	}
	h.Settings.Source = c.source(filepath.Join(canonical, filepath.FromSlash(antigravity.SettingsFile)), facts.ScopeUser, facts.RoleSettings, err)
	h.Config.Source, h.Config = c.sharedConfig(canonical)
	h.ProjectFiles = c.projectFiles(filepath.Join(canonical, filepath.FromSlash(antigravity.ProjectsDir)))

	shared := filepath.Join(canonical, antigravity.SharedDir)
	h.Shared = c.folder(shared, facts.ScopeUser)
	for _, dir := range []string{canonical, shared} {
		h.Shared.Instructions = append(h.Shared.Instructions, c.guidance(dir, facts.ScopeUser)...)
	}
	userSkills, _ := c.agent.anchor(c.row.UserSkills)
	for _, dir := range []string{filepath.Join(canonical, antigravity.CLIDir, skillsDir), filepath.Join(canonical, skillsDir), userSkills} {
		h.Shared.Instructions = append(h.Shared.Instructions, c.skills(dir, facts.ScopeUser)...)
	}
	for _, p := range c.projects {
		h.Projects = append(h.Projects, c.project(p, h.Settings))
	}
	h.Unassessed = c.unassessed(h.Settings.Settings.Trusted)
	return h, state
}

// projectFiles reads the files of projects, only to tell whether any may hold permission rules. Which
// of several belongs to a named project is not told, so any of them may.
func (c *collector) projectFiles(dir string) facts.Source {
	entries, err := c.list(dir)
	entries = slices.DeleteFunc(entries, func(e fs.DirEntry) bool { return strings.HasPrefix(e.Name(), ".") })
	switch {
	case err != nil:
		return c.source(dir, facts.ScopeUser, facts.RoleSettings, err)
	case len(entries) == 0:
		return facts.Source{State: facts.StateNotFound}
	}
	for _, e := range entries {
		if err = c.withoutRules(dir, e); err != nil {
			break
		}
	}
	if len(entries) == 1 {
		dir = filepath.Join(dir, entries[0].Name())
	}
	return c.source(dir, facts.ScopeUser, facts.RoleSettings, err)
}

// withoutRules is nil for a project file that holds no permission and lists no folder that may take a
// session further than the folder it runs in.
func (c *collector) withoutRules(dir string, e fs.DirEntry) error {
	// Another name, or a link to one, may be a copy set aside, which is not opened.
	if !e.Type().IsRegular() || !strings.HasSuffix(e.Name(), ".json") {
		return errUnsupported
	}
	data, err := c.read(dir, e.Name())
	if errors.Is(err, safefs.ErrNotFound) {
		// It was listed a moment ago, so it has changed.
		err = safefs.ErrChanged
	}
	if err != nil {
		return err
	}
	folders, err := projectFile(data)
	switch {
	case err != nil:
		return err
	case len(folders) > 1 || len(folders) == 1 && c.widens(folders[0]):
		return errUnsupported
	}
	return nil
}

// widens says whether a folder takes in the user's home, meets a credential location in it, or holds
// a named project and more.
func (c *collector) widens(folder string) bool {
	for _, home := range []string{c.userHome, c.realUserHome} {
		if home == "" {
			continue
		}
		if c.within(home, folder) || slices.ContainsFunc(c.sensitive, func(spec facts.SensitiveLocation) bool {
			place := filepath.Join(home, filepath.FromSlash(spec.Path))
			return spec.Anchor == "home" && (c.within(place, folder) || c.within(folder, place))
		}) {
			return true
		}
	}
	return slices.ContainsFunc(c.projects, func(p string) bool {
		// The project may be listed under the name it was given rather than its canonical one.
		return slices.ContainsFunc([]string{p, c.given[p]}, func(p string) bool {
			return c.within(p, folder) && !c.within(folder, p)
		})
	})
}

// within says whether a path is a folder or may lie in it: names are not told apart where the usual
// file system of macOS may not tell them apart.
func (c *collector) within(p, folder string) bool {
	p, folder = protect.Fold(filepath.ToSlash(p)), protect.Fold(filepath.ToSlash(folder))
	return p == folder || strings.HasPrefix(p, strings.TrimSuffix(folder, "/")+"/")
}

func (c *collector) sharedConfig(home string) (facts.Source, antigravity.Config) {
	source, config := optional(c, home, antigravity.ConfigFile, facts.ScopeUser, func(data []byte) (antigravity.Config, error) {
		plugins, rules, err := c.config(data)
		return antigravity.Config{Plugins: plugins, Rules: rules}, err
	})
	config.Source = source
	return source, config
}

// unassessed are the trusted folders that no named project is.
func (c *collector) unassessed(trusted []string) []string {
	var out []string
	for _, path := range trusted {
		named := slices.ContainsFunc(c.projects, func(p string) bool { return c.sameFolder(p, path) })
		if shown := c.agent.Anchors.DisplayPath(path); !named && !slices.Contains(out, shown) {
			out = append(out, shown)
		}
	}
	slices.Sort(out)
	return out
}

// sameFolder says whether a path written in the settings is a project, under its canonical name or the
// one it was given.
func (c *collector) sameFolder(project, written string) bool {
	written = filepath.Clean(written)
	return written == project || written == c.given[project]
}

// credentials checks the rule pack's credential locations from metadata only, component by component,
// without following a link: below the user's home when project is empty, else below the project
// (ADR 0007).
func (c *collector) credentials(specs []facts.SensitiveLocation, project string) []antigravity.Credential {
	anchor, base, shown := "home", c.userHome, ""
	if project != "" {
		anchor, base, shown = "project", project, c.agent.Anchors.DisplayPath(project)
	}
	var out []antigravity.Credential
	for _, spec := range specs {
		if spec.Anchor != anchor {
			continue
		}
		i := slices.IndexFunc(out, func(cred antigravity.Credential) bool { return cred.Category == spec.Category })
		if i < 0 {
			out = append(out, antigravity.Credential{Category: spec.Category, Label: spec.Label, Project: shown})
			i = len(out) - 1
		}
		out[i].Places = append(out[i].Places, antigravity.Place{Path: filepath.ToSlash(filepath.Join(base, filepath.FromSlash(spec.Path))), Exists: c.exists(base, spec.Path)})
	}
	slices.SortFunc(out, func(a, b antigravity.Credential) int { return strings.Compare(a.Category, b.Category) })
	return out
}

func (c *collector) exists(base, rel string) facts.State {
	cur := base
	parts := strings.Split(rel, "/")
	for i, part := range parts {
		cur = filepath.Join(cur, part)
		info, err := c.lstat(cur)
		switch {
		case errors.Is(err, safefs.ErrNotFound):
			return facts.StateNotFound
		case err != nil:
			return facts.StateUnknown
		case i < len(parts)-1 && !info.IsDir():
			// A link or a file where a folder belongs: what lies beyond is not followed.
			return facts.StateUnknown
		}
	}
	return facts.StatePresent
}

// launchers finds agy on the search path. It is never run, and its version is not known.
func (c *collector) launchers(env map[string]string) []facts.Launcher {
	var dirs []string
	for _, d := range filepath.SplitList(env["PATH"]) {
		if filepath.IsAbs(d) {
			dirs = append(dirs, filepath.Clean(d))
		}
	}
	if len(dirs) == 0 {
		for _, l := range c.row.LauncherDirs {
			if d, ok := c.agent.anchor(l); ok {
				dirs = append(dirs, d)
			}
		}
	}
	var out []facts.Launcher
	for _, dir := range dirs {
		path := filepath.Join(dir, antigravity.LauncherName)
		if _, err := c.lstat(path); err != nil {
			continue
		}
		out = append(out, facts.Launcher{
			Path: c.agent.Anchors.DisplayPath(path), Kind: facts.LauncherUnmapped, Version: "unknown",
			Evidence: facts.EvidenceUnknown, State: facts.StatePresent, Reason: facts.ReasonLauncherUnmapped,
		})
	}
	return out
}

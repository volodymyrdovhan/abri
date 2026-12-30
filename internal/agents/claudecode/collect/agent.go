// Package collect is Claude Code's passive collector: it reads the settings files the location
// table names on the current platform, through safefs only, reduces values that may be secrets at
// the parse boundary, and hands the result to the interpreter.
package collect

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"path"
	"path/filepath"
	"slices"

	"github.com/volodymyrdovhan/abri/internal/agents/claudecode"
	"github.com/volodymyrdovhan/abri/internal/agents/claudecode/interpret"
	"github.com/volodymyrdovhan/abri/internal/agents/protect"
	"github.com/volodymyrdovhan/abri/internal/facts"
	"github.com/volodymyrdovhan/abri/internal/platform"
	"github.com/volodymyrdovhan/abri/internal/safefs"
)

// Anchors is what the collector needs from a platform.
type Anchors interface {
	OS() platform.OS
	Anchor(platform.Anchor) (string, bool)
	PolicyStorePresent(platform.PolicyStore) facts.State
	DisplayPath(abs string) string
	// OwnedByUser says from lstat metadata whether the user running Abri owns the file.
	OwnedByUser(info fs.FileInfo) bool
	// UserAccess says from lstat metadata whether the user may read the file and search the
	// directory. Access control lists are not read (spec FR-224).
	UserAccess(info fs.FileInfo) (read, search bool)
}

// Agent collects and interprets Claude Code's configuration.
type Agent struct {
	Anchors Anchors
	// CodexHomes are the Codex homes the user named. Their credential files are never opened.
	CodexHomes []string
	// AntigravityHomes are the .gemini folders the user named, protected the same way.
	AntigravityHomes []string
	// Observe, when set, is told about every file access before it happens, and Opened about the
	// metadata of every handle opened. The report writer uses them to refuse a report file that
	// the scan read or checked (spec FR-412).
	Observe func(op safefs.Op, path string)
	Opened  func(path string, info fs.FileInfo)
}

// Scan-wide limitations every Claude Code scan states.
var scanLimitations = []string{
	"Abri reads configuration files only. Session flags, launch aliases and wrapper scripts, approvals given during a session and changes after the scan are not visible.",
}

// Name is the agent's name.
func (Agent) Name() string { return claudecode.Agent }

// namedProject is a project named on the command line: the canonical path, with its own
// symbolic links resolved, and the path as given, cleaned lexically.
type namedProject struct {
	canonical string
	given     string
}

// resolved is what a scan or a comparison needs to know before it reads anything: the location
// table row, the platform's anchors and the canonical homes and projects. Resolving it checks
// metadata only (spec FR-502).
type resolved struct {
	row                    claudecode.Table
	platformRoot, userHome string
	// userHomes are the user's home as the system names it and link-free: the path of a file
	// reached through a home that is a link starts with the second.
	userHomes []string
	// homeAsNamed is the user's home as the environment names it; see onDisk.
	homeAsNamed          string
	selected, candidates []string
	projects             []namedProject
	dirs                 []string
	defaultCanonical     []string
	defaultHome          string
}

// resolve selects the homes a scan assesses and canonicalises them and the named projects, in the
// order the scan has always done, so every metadata check reaches the observer.
func (a Agent) resolve(req facts.ScanRequest) (resolved, error) {
	osName := a.Anchors.OS()
	row, ok := claudecode.For(osName)
	if !ok {
		return resolved{}, fmt.Errorf("claude-code: no location table row for %s", osName)
	}
	defaultHome, ok := anchorPath(a.Anchors, row.DefaultHome)
	if !ok {
		return resolved{}, errors.New("claude-code: no home directory")
	}
	platformRoot, _ := a.Anchors.Anchor(platform.AnchorRoot)
	userHome, _ := a.Anchors.Anchor(platform.AnchorHome)
	homeAsNamed, _ := a.Anchors.Anchor(platform.AnchorHomeAsNamed)
	configDirs := make([]string, len(req.ConfigDirs))
	for i, dir := range req.ConfigDirs {
		configDirs[i] = onDisk(dir, homeAsNamed, userHome)
	}
	choice := chooseHomes(configDirs, onDisk(req.Env[claudecode.ConfigDirVariable], homeAsNamed, userHome), defaultHome)

	userHomes := append([]string{userHome}, canonical([]string{userHome}, nil, a.Observe)...)
	avoid := protect.Dirs(req.Data.SensitiveLocations, userHomes...)
	return resolved{
		row: row, platformRoot: platformRoot, userHome: userHome, userHomes: userHomes, homeAsNamed: homeAsNamed, defaultHome: defaultHome,
		selected:         canonical(choice.selected, avoid, a.Observe),
		candidates:       canonical(choice.candidates, avoid, a.Observe),
		projects:         namedProjects(req.Projects, avoid, a.Observe),
		dirs:             launcherDirs(req.Env, a.Anchors, row),
		defaultCanonical: canonical([]string{defaultHome}, avoid, a.Observe),
	}, nil
}

// Scope returns the canonical configuration homes the scan would assess and the canonical named
// projects, each list sorted and without repeats, reading metadata only. It is what a snapshot's
// scope key is made of, so `scan` and `diff` agree whatever the order or spelling of the flags
// (spec FR-502).
func (a Agent) Scope(req facts.ScanRequest) (homes, projects []string, err error) {
	r, err := a.resolve(req)
	if err != nil {
		return nil, nil, err
	}
	s := r.scope()
	return s.Homes, s.Projects, nil
}

// scope is the resolution's canonical homes and projects, sorted and without repeats. Scope and
// Scan both report it, so the scope key of a scan and of a `diff` cannot drift apart (spec FR-613).
func (r resolved) scope() facts.AgentScope {
	homes := slices.Clone(r.selected)
	var projects []string
	for _, p := range r.projects {
		projects = append(projects, p.canonical)
	}
	for _, list := range []*[]string{&homes, &projects} {
		slices.Sort(*list)
		*list = slices.Compact(*list)
	}
	return facts.AgentScope{Homes: homes, Projects: projects}
}

// Scan collects, then interprets.
func (a Agent) Scan(_ context.Context, req facts.ScanRequest) (facts.AgentResult, error) {
	r, err := a.resolve(req)
	if err != nil {
		return facts.AgentResult{}, err
	}
	row, platformRoot, userHome := r.row, r.platformRoot, r.userHome
	selected, candidates, projects, dirs, defaultCanonical := r.selected, r.candidates, r.projects, r.dirs, r.defaultCanonical

	roots, meta := slices.Clone(selected), slices.Concat(selected, candidates, launcherPaths(dirs))
	stateFiles := map[string]string{}
	for _, h := range selected {
		stateFiles[h] = stateFilePath(a.Anchors, row, h, defaultCanonical)
		roots = append(roots, stateFiles[h])
	}
	for _, p := range projects {
		roots = append(roots, p.canonical)
		meta = append(meta, filepath.Join(p.canonical, claudecode.ProjectClaudeDir))
		meta = append(meta, ancestorPaths(platformRoot, p.canonical)...)
		meta = append(meta, aboveRootPaths(platformRoot, p.canonical)...)
	}
	meta = append(meta, sensitivePaths(req.Data.SensitiveLocations, userHome, projects)...)
	// The default home's credential file stays readable when another home is the one assessed.
	var credentialHomes []string
	if row.CredentialFile != "" {
		credentialHomes = slices.Concat(selected, defaultCanonical)
		slices.Sort(credentialHomes)
		credentialHomes = slices.Compact(credentialHomes)
		for _, h := range credentialHomes {
			meta = append(meta, filepath.Join(h, row.CredentialFile))
		}
	}
	others := otherCredentials(r.userHomes, append([]string{req.Env[codexHomeVariable]}, a.CodexHomes...), a.AntigravityHomes, a.Observe)
	protected := protect.Matcher(req.Data.SensitiveLocations, r.userHomes...)
	opts := safefs.Options{Observe: a.Observe, Opened: a.Opened, SingleName: true}
	opts.Deny = denyCredentials(protected, others.deny(opts), stateFiles)
	c := &collector{
		anchors:      a.Anchors,
		data:         req.Data,
		fs:           safefs.New(roots, meta, opts),
		opts:         opts,
		platformRoot: platformRoot,
		userHome:     userHome,
		homeAsNamed:  r.homeAsNamed,
		cacheEnvSet:  req.PluginCacheOverride,
		body:         newBodyReader(protected),
	}
	collected := c.collect(row, scanPlan{selected: selected, candidates: candidates, projects: projects, stateFiles: stateFiles, launcherDirs: dirs, credentialHomes: credentialHomes})
	collected.Limitations = append(collected.Limitations, scanLimitations...)

	result := interpret.Interpret(collected, interpret.Options{
		Launchers:            req.Data.Launchers,
		PackageRunners:       req.Data.PackageRunners,
		FileReaders:          req.Data.FileReaders,
		FeatureFlagVariables: req.Data.FeatureFlagVariables,
		Now:                  req.Now,
		HostSandbox:          row.HostSandbox,
	})
	result.Version, result.VersionSource, result.VersionReason = collected.Version.Version, collected.Version.Source, collected.Version.Reason
	result.Launchers = collected.Launchers
	result.Scope = r.scope()
	return result, nil
}

type collector struct {
	anchors Anchors
	data    facts.PackData
	fs      *safefs.FS
	// opts are the safefs options (the observer) for the roots the collector opens itself.
	opts    safefs.Options
	sources []facts.Source
	// platformRoot bounds the repository search; userHome is the user's home directory.
	platformRoot string
	userHome     string
	homeAsNamed  string
	// managedLimit overrides the cap on the merged managed documents. Tests only.
	managedLimit int
	// cacheEnvSet is true when the supplied environment holds the plugin cache override; its value
	// is never passed on (spec FR-3B02).
	cacheEnvSet bool
	// body reads each instruction file at most once for the whole scan (spec FR-3C08).
	body *bodyReader
	// instructionFiles counts the instruction files inventoried so far; once it reaches the cap one
	// unknown entry stands for the rest (instructionsFull).
	instructionFiles int
	instructionsFull bool
	// identities is the table of protected content identities that Instruction and plugin
	// records refer to by handle (spec FR-510).
	identities []facts.Identity
	// dirVisits counts the directories walked for component files; past maxInstructionDirs one
	// unknown entry stands for the rest, so a loop of links cannot make the walk exponential.
	dirVisits int
	dirsFull  bool
	// listed holds the link-free path of every file in the instruction inventory, homes are the
	// assessed configuration homes and managedDir the managed directory: together they decide which
	// import targets exist inside the roots and are not listed twice.
	listed     map[string]bool
	homes      []string
	managedDir string
}

// decodeOptions are the parse-boundary inputs from the rule pack's data.
func (c *collector) decodeOptions(keepConfigDir bool, bases claudecode.PathBases) decodeOptions {
	return decodeOptions{
		credentialNames:       c.data.CredentialNames,
		updateVariables:       c.data.UpdateVariables,
		pluginUpdateVariables: c.data.PluginUpdateVariables,
		keepConfigDir:         keepConfigDir,
		bases:                 bases,
	}
}

// scanPlan is what a scan reads: the homes it assesses and the ones it only lists, the projects it
// was given, each home's state file and the directories searched for the launcher.
type scanPlan struct {
	selected     []string
	candidates   []string
	projects     []namedProject
	stateFiles   map[string]string
	launcherDirs []string
	// credentialHomes are the homes whose own credential file is checked.
	credentialHomes []string
}

func (c *collector) collect(row claudecode.Table, plan scanPlan) claudecode.Collected {
	selected, candidates, projects := plan.selected, plan.candidates, plan.projects
	var out claudecode.Collected
	files := c.readManagedFiles(row)
	profile := c.readProfile(row)
	out.Configured = files.state != facts.StateNotFound || profile.state != facts.StateNotFound

	repos := make([]repoResult, len(projects))
	for i, p := range projects {
		repos[i] = findRepository(c.fs, c.platformRoot, p.canonical)
	}
	// Project settings are read first: a plugin cache override in any of them hides the default
	// plugin records of every assessed home, whatever the project's trust (spec FR-3B02).
	reads := c.readProjectSettings(projects, repos)
	cacheOverride := slices.ContainsFunc(reads, func(r projectRead) bool { return r.overridesCache() })
	pluginProjects := c.pluginProjects(projects, repos)
	c.homes = selected
	c.managedDir, _ = anchorPath(c.anchors, row.ManagedDir)
	managedInstructions := c.readManagedInstructions(row)
	for _, h := range selected {
		display := c.anchors.DisplayPath(h)
		exists := c.exists(h)
		out.Configured = out.Configured || exists
		note := facts.HomeNote("")
		if !exists {
			note = facts.HomeNotFound
		}
		out.Listed = append(out.Listed, listedHome(display, true, note))
		file := c.read(filepath.Join(h, claudecode.UserSettingsFile), facts.ScopeUser, true, c.userPaths(h))
		file.configDir = c.onDisk(file.configDir)
		c.sources = append(c.sources, file.source)
		home := claudecode.Home{Path: display, Settings: file.settings, Trust: map[string]claudecode.Trust{}}
		state := c.readStateFile(plan.stateFiles[h], projects, repos, &home)
		for i, p := range projects {
			trust := resolveTrust(repos[i], state, filepath.Clean(p.given), p.canonical, c.userHome, c.anchors.DisplayPath)
			trust.Source = home.State.Source
			home.Trust[c.anchors.DisplayPath(p.canonical)] = trust
			mcpState := resolveProjectMCPState(repos[i], state, filepath.Clean(p.given), p.canonical)
			mcpState.Source = home.State.Source
			home.State.MCPProjects[c.anchors.DisplayPath(p.canonical)] = mcpState
		}
		home.Managed = c.managedForHome(h, files, profile)
		override := c.cacheEnvSet || cacheOverride || setsPluginCacheDir(file.settings) || setsPluginCacheDir(home.Managed.Settings) ||
			slices.ContainsFunc(home.Managed.Documents, setsPluginCacheDir)
		home.Plugins = c.readPlugins(h, override, pluginProjects)
		home.Managed.Instructions = managedInstructions
		home.Instructions = c.readHomeInstructions(h)
		out.Configured = out.Configured || home.Managed.State != facts.StateNotFound || home.Managed.MCP.State != facts.StateNotFound
		out.Homes = append(out.Homes, home)
		switch {
		case file.configDir != "" && file.configDir != h:
			out.Listed = append(out.Listed, c.unassessedHome(c.anchors.DisplayPath(file.configDir), facts.HomeNamedInSettings))
			out.Limitations = append(out.Limitations, fmt.Sprintf(limitRedirect, file.source.Path, c.anchors.DisplayPath(file.configDir)))
		case file.configDirSet && file.configDir == "":
			out.Limitations = append(out.Limitations, fmt.Sprintf(limitRedirectUnresolved, file.source.Path))
		}
	}
	for _, cand := range candidates {
		if c.exists(cand) {
			out.Listed = append(out.Listed, c.unassessedHome(c.anchors.DisplayPath(cand), facts.HomeNotSelected))
		}
	}
	for i, p := range projects {
		shared, locals := reads[i].shared, reads[i].locals
		c.sources = append(c.sources, shared.source)
		c.sources = append(c.sources, reads[i].localSources...)
		proj := claudecode.Project{Path: c.anchors.DisplayPath(p.canonical), Abs: p.canonical, Shared: shared.settings, Locals: locals}
		proj.Repository = claudecode.Repository{Found: repos[i].found, Unknown: repos[i].unknown, GitFile: repos[i].gitfile}
		if repos[i].found {
			proj.Repository.Root = c.anchors.DisplayPath(repos[i].root)
		}
		proj.Instructions = c.readProjectInstructions(p.canonical, repos[i])
		proj.AboveRoot = c.readAboveRoot(p.canonical, repos[i], selected)
		mcpRoot, mcpReason := p.canonical, facts.Reason("")
		if repos[i].unknown {
			mcpReason = repos[i].unknownReason()
		} else if repos[i].found {
			mcpRoot = repos[i].root
			if mcpRoot != p.canonical {
				mcpReason = facts.ReasonOutsideScope
			}
		}
		mcpPath := filepath.Join(mcpRoot, claudecode.ProjectMCPFile)
		shown := c.anchors.DisplayPath(mcpPath)
		src := facts.Source{ID: facts.ShortID("mcp-config", shown), Path: shown, Scope: facts.ScopeProject, Role: "mcp-config"}
		if mcpReason != "" {
			proj.MCP = claudecode.MCPSource{Source: src.ID, Scope: src.Scope, State: facts.StateUnknown, Reason: mcpReason}
		} else {
			proj.MCP = readMCPFile(c.fs, mcpPath, src.ID, src.Scope, c.data.CredentialNames)
		}
		src.State, src.Reason = proj.MCP.State, proj.MCP.Reason
		c.sources = append(c.sources, src)
		out.Configured = out.Configured || proj.MCP.State != facts.StateNotFound || shared.settings.State != facts.StateNotFound ||
			slices.ContainsFunc(locals, func(s claudecode.Settings) bool { return s.State != facts.StateNotFound })
		out.Projects = append(out.Projects, proj)
	}
	out.Home = c.userHome
	out.Sensitive = c.checkSensitive(c.userHome, protect.Home, c.data.SensitiveLocations)
	signIn := []facts.SensitiveLocation{{Category: "claude-code", Label: "Claude Code sign-in credentials", Anchor: protect.Home, Path: row.CredentialFile, Kind: "file"}}
	for _, h := range plan.credentialHomes {
		out.Sensitive = append(out.Sensitive, c.checkSensitive(h, protect.Home, signIn)...)
	}
	for i, p := range projects {
		out.Projects[i].Sensitive = c.checkSensitive(p.canonical, protect.Project, c.data.SensitiveLocations)
	}
	out.Launchers, out.Version = c.readLaunchers(plan.launcherDirs)
	out.Sources = c.sources
	out.Identities, out.IdentityScheme, out.NameList = c.identities, identityScheme, nameListFingerprint(c.data.CredentialNames)
	return out
}

// projectRead is a named project's settings, read before the homes so that their plugin cache
// override can be seen first.
type projectRead struct {
	shared       settingsFile
	locals       []claudecode.Settings
	localSources []facts.Source
}

// overridesCache reports whether the project's shared or local settings set the plugin cache
// override.
func (r projectRead) overridesCache() bool {
	return setsPluginCacheDir(r.shared.settings) || slices.ContainsFunc(r.locals, setsPluginCacheDir)
}

// readProjectSettings reads each named project's shared and local settings once. The sources of
// the local files are held back so the scan's source order is unchanged.
func (c *collector) readProjectSettings(projects []namedProject, repos []repoResult) []projectRead {
	out := make([]projectRead, len(projects))
	for i, p := range projects {
		out[i].shared = c.read(filepath.Join(p.canonical, filepath.FromSlash(claudecode.ProjectSharedFile)), facts.ScopeProject, false, c.projectPaths(p.canonical))
		before := len(c.sources)
		out[i].locals = c.readLocals(repos[i], p.canonical, c.userHome)
		out[i].localSources = slices.Clone(c.sources[before:])
		c.sources = c.sources[:before]
	}
	return out
}

// setsPluginCacheDir reports whether a settings file's env block sets the plugin cache override,
// whatever its value; a null counts as not set.
func setsPluginCacheDir(s claudecode.Settings) bool {
	return slices.ContainsFunc(s.Env, func(e claudecode.EnvEntry) bool { return e.Name == claudecode.PluginCacheDirVariable }) &&
		!s.Nulls["env."+claudecode.PluginCacheDirVariable]
}

// pluginProjects lists every path form under which an install record may name a selected project.
func (c *collector) pluginProjects(projects []namedProject, repos []repoResult) []pluginProject {
	out := make([]pluginProject, len(projects))
	for i, p := range projects {
		forms := []string{p.canonical, p.given}
		if repos[i].found {
			forms = append(forms, repos[i].root)
		}
		if alternate, ok := asNamed(p.given, repos[i].levels); ok {
			forms = append(forms, alternate)
		}
		out[i] = pluginProject{display: c.anchors.DisplayPath(p.canonical), forms: forms}
	}
	return out
}

// unassessedHome lists a configuration home that exists but was not assessed, with a source for
// it so the coverage finding can name it.
func (c *collector) unassessedHome(display string, note facts.HomeNote) facts.Home {
	c.sources = append(c.sources, facts.Source{
		ID: facts.ShortID(facts.RoleHome, display), Path: display, Scope: facts.ScopeUser,
		Role: facts.RoleHome, State: facts.StatePresent,
	})
	return listedHome(display, false, note)
}

// readStateFile reads a home's state file, records its source and fills the home's state-file
// result, including the projects it lists that were not named (spec FR-205, FR-212).
func (c *collector) readStateFile(abs string, named []namedProject, repos []repoResult, home *claudecode.Home) stateRead {
	display := c.anchors.DisplayPath(abs)
	src := facts.Source{
		ID: facts.ShortID(facts.RoleState, display), Path: display, Scope: facts.ScopeUser,
		Role: facts.RoleState,
	}
	selected := map[string]bool{}
	for i, p := range named {
		key := p.canonical
		if repos[i].found {
			key = repos[i].root
		}
		selected[key] = true
		if alternate, ok := asNamed(p.given, repos[i].levels); ok {
			selected[alternate] = true
		}
	}
	st := readStateSelected(c.fs, abs, src.ID, selected, c.data.CredentialNames)
	src.State, src.Reason = st.state, st.reason
	c.sources = append(c.sources, src)
	home.State = claudecode.StateFile{Source: src.ID, State: st.state, Reason: st.reason, MCPProjects: map[string]claudecode.ProjectMCPState{}, Connectors: st.connectors}
	home.UserMCP = st.userMCP
	if st.state != facts.StatePresent {
		home.UserMCP = claudecode.MCPSource{Source: src.ID, Scope: facts.ScopeUser, State: facts.StateUnknown, Reason: st.reason}
		if st.state == facts.StateNotFound {
			home.UserMCP.Reason = facts.ReasonStateFileNotFound
		}
	}
	if st.state == facts.StatePresent {
		var forms []string
		for _, p := range named {
			forms = append(forms, p.canonical, p.given)
		}
		for _, p := range unassessedProjects(st.projects, forms) {
			home.State.Unassessed = append(home.State.Unassessed, c.anchors.DisplayPath(p))
		}
		slices.Sort(home.State.Unassessed)
		home.State.Unassessed = slices.Compact(home.State.Unassessed)
	}
	return st
}

// stateFilePath is where a home keeps its state file: ~/.claude.json for the default home and
// <home>/.claude.json for any other (both forms are documented; research P114).
func stateFilePath(a Anchors, row claudecode.Table, home string, defaultHome []string) string {
	if slices.Contains(defaultHome, home) {
		if p, ok := anchorPath(a, row.StateFile); ok {
			return p
		}
	}
	return filepath.Join(home, claudecode.HomeStateFile)
}

// anchorPath resolves a location table entry to an absolute path.
func anchorPath(a Anchors, loc claudecode.Location) (string, bool) {
	base, ok := a.Anchor(loc.Anchor)
	if !ok {
		return "", false
	}
	return filepath.Join(base, filepath.FromSlash(path.Clean(loc.Path))), true
}

// read reads one settings file, shown by its display path.
func (c *collector) read(abs, scope string, keepConfigDir bool, bases claudecode.PathBases) settingsFile {
	return readSettings(c.fs, abs, c.anchors.DisplayPath(abs), scope, c.decodeOptions(keepConfigDir, bases))
}

// exists checks a directory from metadata only.
func (c *collector) exists(p string) bool {
	info, err := c.fs.Lstat(p)
	return err == nil && info.IsDir()
}

// canonical makes absolute paths and resolves their own symbolic links, so containment checks
// compare like with like; a path that does not exist stays as given.
func canonical(paths, avoid []string, observe func(safefs.Op, string)) []string {
	out := make([]string, 0, len(paths))
	for _, p := range paths {
		if !filepath.IsAbs(p) {
			continue
		}
		// A path at or below a credential location is never resolved: following a link there is
		// more than the metadata-only check of those locations allows (spec FR-224).
		if !protect.Under(filepath.Clean(p), avoid) {
			if resolved, err := safefs.EvalSymlinks(p, observe); err == nil {
				p = resolved
			}
		}
		out = append(out, filepath.Clean(p))
	}
	return out
}

// namedProjects pairs each named absolute project path with its canonical form.
func namedProjects(paths, avoid []string, observe func(safefs.Op, string)) []namedProject {
	var out []namedProject
	for _, p := range paths {
		if c := canonical([]string{p}, avoid, observe); len(c) == 1 {
			out = append(out, namedProject{canonical: c[0], given: filepath.Clean(p)})
		}
	}
	return out
}

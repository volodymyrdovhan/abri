package collect

import (
	"errors"
	"io/fs"
	"path"
	"path/filepath"
	"slices"
	"strings"
	"unicode/utf8"

	"github.com/volodymyrdovhan/abri/internal/agents/claudecode"
	"github.com/volodymyrdovhan/abri/internal/facts"
	"github.com/volodymyrdovhan/abri/internal/safefs"
)

// maxInstructionFiles bounds the instruction files one scan inventories; past it one unknown entry
// stands for the rest (NFR-3C02). maxInstructionDepth bounds directory levels below a component folder.
const (
	maxInstructionFiles = 10_000
	maxInstructionDirs  = 10_000
	maxInstructionDepth = 8
	// maxInstructionRootDepth is the backstop on a whole root: the component folder, a skill's
	// folder and the eight levels below them. The walk itself enforces the eight.
	maxInstructionRootDepth = maxInstructionDepth + 3
)

// instructionReader collects the reduced instruction files of one scope into a list. Every file is
// opened through a verified root and read at most once by the collector's body reader.
type instructionReader struct {
	c   *collector
	out []claudecode.Instruction
	// plugin is the protected id of the plugin whose files these are, empty otherwise. Its names,
	// paths and keys are reduced under ADR 0011, its agents' extensions are ignored, and salt (the
	// record's position) keeps the sources of two records with equal protected paths apart.
	plugin, salt string
	// scope are the directories an import may name, project the project directory (empty for a
	// home or the managed directory), and pending the memory files whose imports wait until their
	// scope is listed, so a target that is also a listed file is not listed twice.
	scope        []scopeDir
	project      string
	pending      []pendingImports
	roots        map[string]*safefs.VerifiedRoot
	importSource string
}

// shown is a name or path as it may appear in ordinary evidence.
func (r *instructionReader) shown(text string) string {
	if r.plugin == "" {
		return text
	}
	return protectPluginIdentity(text)
}

// openInstructionRoot opens abs as a verified root with the instruction depth bound.
func (c *collector) openInstructionRoot(abs string) (*safefs.VerifiedRoot, error) {
	rel, err := filepath.Rel(c.platformRoot, abs)
	if err != nil {
		return nil, safefs.ErrOutsideScope
	}
	opts := c.opts
	opts.Limits.MaxDepth = maxInstructionRootDepth
	return safefs.OpenVerifiedRoot(c.platformRoot, rel, opts)
}

// scopeOf is the source scope of an instruction origin.
func scopeOf(origin string) string {
	switch origin {
	case claudecode.OriginManaged, claudecode.OriginManagedInline:
		return facts.ScopeManaged
	case claudecode.OriginProject, claudecode.OriginLocal, claudecode.OriginParent:
		return facts.ScopeProject
	case claudecode.OriginPlugin:
		return facts.ScopePlugin
	}
	return facts.ScopeUser
}

// instructionFile says where to read one file and what it is.
type instructionFile struct {
	root *safefs.VerifiedRoot
	// dir is the absolute path of root; rel is the file's path inside it.
	dir, rel string
	kind     string
	origin   string
}

// add reads one file and records it with its source. A file that is not there is not recorded: it
// is how an optional location is absent.
func (r *instructionReader) add(f instructionFile) {
	if r.c.instructionFiles >= maxInstructionFiles {
		if !r.c.instructionsFull {
			r.c.instructionsFull = true
			r.out = append(r.out, claudecode.Instruction{Kind: f.kind, Origin: f.origin, State: facts.StateUnknown, Reason: facts.ReasonOverLimit, Location: true})
		}
		return
	}
	display := r.shown(r.c.anchors.DisplayPath(filepath.Join(f.dir, filepath.FromSlash(f.rel))))
	src := facts.Source{ID: r.sourceID(display), Path: display, Scope: scopeOf(f.origin), Role: facts.RoleInstruction}
	res := r.c.body.read(f.root, f.rel, bodyRequest{
		names: r.c.data.CredentialNames,
	})
	if res.State == facts.StateNotFound {
		return
	}
	r.c.instructionFiles++
	alias := res.Canonical != "" && !r.c.markListed(res.Canonical, f.kind)
	src.State, src.Reason = res.State, res.Reason
	r.c.sources = append(r.c.sources, src)
	in := reduceBody(claudecode.Instruction{
		Kind: f.kind, Origin: f.origin, Path: display, Plugin: r.plugin, Source: src.ID, Key: r.shown(f.rel),
	}, res)
	in.Alias = alias
	in.Identity = r.c.keepFile(res)
	if f.kind == claudecode.InstructionMemory && !alias && len(res.Imports) > 0 && r.plugin == "" {
		r.pending = append(r.pending, pendingImports{index: len(r.out), origin: f.origin, abs: filepath.Join(f.dir, filepath.FromSlash(f.rel)), canon: res.Canonical, tokens: res.Imports})
	}
	if f.kind == claudecode.InstructionSkill {
		folder := path.Base(path.Dir(f.rel))
		in.NameRefused, in.NameUndecodable = hasRefusedName(folder), !utf8.ValidString(folder)
	}
	if r.plugin != "" {
		in.Frontmatter.Name = protectPluginIdentity(in.Frontmatter.Name)
		for i := range in.Frontmatter.Hooks.Items {
			protectHook(&in.Frontmatter.Hooks.Items[i])
		}
	}
	r.out = append(r.out, in)
}

// sourceID is the id of the source for a displayed path.
func (r *instructionReader) sourceID(display string) string {
	if r.salt == "" {
		return facts.ShortID(facts.RoleInstruction, display)
	}
	return facts.ShortID(facts.RoleInstruction, r.salt, display)
}

// unknown records a location that could not be listed or opened, so its absence is not read as
// there being nothing in it.
func (r *instructionReader) unknown(dir, rel, kind, origin string, err error) {
	state, reason := stateFor(err)
	if state == facts.StateNotFound {
		return
	}
	r.record(dir, rel, kind, origin, state, reason)
}

// record adds an entry that stands for a location, with the state it was found in.
func (r *instructionReader) record(dir, rel, kind, origin string, state facts.State, reason facts.Reason) {
	display := r.shown(r.c.anchors.DisplayPath(filepath.Join(dir, filepath.FromSlash(rel))))
	src := facts.Source{ID: r.sourceID(display), Path: display, Scope: scopeOf(origin), Role: facts.RoleInstruction, State: state, Reason: reason}
	r.c.sources = append(r.c.sources, src)
	r.out = append(r.out, claudecode.Instruction{Kind: kind, Origin: origin, Path: display, Plugin: r.plugin, Source: src.ID, Key: r.shown(rel), State: state, Reason: reason, Location: true})
}

// markdownFiles walks dir below the root for .md files, depth first in name order. A directory that
// is too deep, too large or outside the root is one unknown entry.
func (r *instructionReader) markdownFiles(root *safefs.VerifiedRoot, base, dir, kind, origin string, depth int) {
	if r.c.dirVisits >= maxInstructionDirs {
		if !r.c.dirsFull {
			r.c.dirsFull = true
			r.unknown(base, dir, kind, origin, safefs.ErrOverLimit)
		}
		return
	}
	r.c.dirVisits++
	entries, err := root.ReadDir(dir)
	if err != nil {
		if depth == 0 || !errors.Is(err, safefs.ErrNotDirectory) {
			r.unknown(base, dir, kind, origin, err)
		}
		return
	}
	for _, e := range entries {
		name := e.Name()
		rel := path.Join(dir, name)
		switch {
		case strings.HasPrefix(name, "."):
		case e.IsDir():
			if depth+1 > maxInstructionDepth {
				r.unknown(base, rel, kind, origin, safefs.ErrOverLimit)
				continue
			}
			r.markdownFiles(root, base, rel, kind, origin, depth+1)
		case e.Type().IsRegular() && strings.HasSuffix(name, ".md"):
			r.add(instructionFile{root: root, dir: base, rel: rel, kind: kind, origin: origin})
		case e.Type()&fs.ModeSymlink != 0 && strings.HasSuffix(name, ".md"):
			r.add(instructionFile{root: root, dir: base, rel: rel, kind: kind, origin: origin})
		case e.Type()&fs.ModeSymlink != 0:
			if depth+1 <= maxInstructionDepth {
				r.markdownFiles(root, base, rel, kind, origin, depth+1)
			}
		}
	}
}

// skills lists dir/<name>/SKILL.md. A name that holds no SKILL.md is not a skill. In a user
// skills folder the entry named synced holds the skills downloaded from claude.ai.
func (r *instructionReader) skills(root *safefs.VerifiedRoot, base, dir, origin string) bool {
	entries, err := root.ReadDir(dir)
	if err != nil {
		r.unknown(base, dir, claudecode.InstructionSkill, origin, err)
		return false
	}
	for _, e := range entries {
		name := e.Name()
		if strings.HasPrefix(name, ".") || !e.IsDir() && e.Type()&fs.ModeSymlink == 0 {
			continue
		}
		if origin == claudecode.OriginUser && strings.EqualFold(name, claudecode.SyncedSkillsDir) && e.IsDir() {
			r.skills(root, base, path.Join(dir, name), claudecode.OriginSynced)
			continue
		}
		r.add(instructionFile{root: root, dir: base, rel: path.Join(dir, name, claudecode.SkillFile), kind: claudecode.InstructionSkill, origin: origin})
	}
	return true
}

// components reads the rules, skills, agents and commands below prefix ("" in a configuration home
// or a plugin, ".claude" in a project or the managed directory). Each kind named in want is read.
func (r *instructionReader) components(root *safefs.VerifiedRoot, base, prefix, origin string, want ...string) {
	at := func(name string) string { return path.Join(prefix, name) }
	if slices.Contains(want, claudecode.InstructionRule) {
		r.markdownFiles(root, base, at(claudecode.InstructionRules), claudecode.InstructionRule, origin, 0)
	}
	if slices.Contains(want, claudecode.InstructionSkill) {
		r.skills(root, base, at(claudecode.InstructionSkills), origin)
	}
	if slices.Contains(want, claudecode.InstructionAgent) {
		r.markdownFiles(root, base, at(claudecode.InstructionAgents), claudecode.InstructionAgent, origin, 0)
	}
	if slices.Contains(want, claudecode.InstructionCommand) {
		r.markdownFiles(root, base, at(claudecode.InstructionCmds), claudecode.InstructionCommand, origin, 0)
	}
}

// memory reads the named memory files directly inside a directory.
func (r *instructionReader) memory(root *safefs.VerifiedRoot, base, origin string, names ...string) {
	for _, name := range names {
		o := origin
		if name == claudecode.LocalMemoryFile {
			o = claudecode.OriginLocal
		}
		r.add(instructionFile{root: root, dir: base, rel: name, kind: claudecode.InstructionMemory, origin: o})
	}
}

// readHomeInstructions reads a configuration home's memory file, rules, skills, agents and commands.
func (c *collector) readHomeInstructions(home string) []claudecode.Instruction {
	r := &instructionReader{c: c}
	root, err := c.openInstructionRoot(home)
	if err != nil {
		r.unknown(home, ".", claudecode.InstructionMemory, claudecode.OriginUser, err)
		return r.out
	}
	defer func() { _ = root.Close() }()
	r.scope = c.importScope()
	r.memory(root, home, claudecode.OriginUser, claudecode.MemoryFile)
	r.components(root, home, "", claudecode.OriginUser, claudecode.InstructionRule, claudecode.InstructionSkill, claudecode.InstructionAgent, claudecode.InstructionCommand)
	r.finish()
	return r.out
}

// readManagedInstructions reads the managed directory's CLAUDE.md, skills and agents.
func (c *collector) readManagedInstructions(row claudecode.Table) []claudecode.Instruction {
	dir, ok := anchorPath(c.anchors, row.ManagedDir)
	if !ok {
		return nil
	}
	r := &instructionReader{c: c}
	root, err := c.openInstructionRoot(dir)
	if err != nil {
		r.unknown(dir, ".", claudecode.InstructionMemory, claudecode.OriginManaged, err)
		return r.out
	}
	defer func() { _ = root.Close() }()
	r.scope = c.importScope()
	r.memory(root, dir, claudecode.OriginManaged, claudecode.MemoryFile)
	r.components(root, dir, claudecode.ProjectClaudeDir, claudecode.OriginManaged, claudecode.InstructionSkill, claudecode.InstructionAgent)
	r.finish()
	return r.out
}

// projectDirs are the directories whose instruction files a project reads: the project, then each
// parent up to the repository root. Without a repository, or when it cannot be decided, only the
// project is read.
func projectDirs(project string, repo repoResult) []string {
	dirs := []string{project}
	top, ok := repo.top()
	if !ok {
		return dirs
	}
	for dir := project; dir != top; {
		dir = filepath.Dir(dir)
		dirs = append(dirs, dir)
	}
	return dirs
}

// readProjectInstructions reads a project's instruction files and those of its parents up to the
// repository root.
func (c *collector) readProjectInstructions(project string, repo repoResult) []claudecode.Instruction {
	r := &instructionReader{c: c, project: project}
	dirs := projectDirs(project, repo)
	r.scope = []scopeDir{{dir: project, recursive: true}}
	for _, parent := range dirs[1:] {
		r.scope = append(r.scope, scopeDir{dir: parent})
	}
	r.scope = append(r.scope, c.importScope()...)
	for i, dir := range dirs {
		origin := claudecode.OriginProject
		if i > 0 {
			origin = claudecode.OriginParent
		}
		root, err := c.openInstructionRoot(dir)
		if err != nil {
			r.unknown(dir, ".", claudecode.InstructionMemory, origin, err)
			continue
		}
		r.memory(root, dir, origin, claudecode.MemoryFile, claudecode.DotMemoryFile, claudecode.LocalMemoryFile, claudecode.AgentsFile, claudecode.DotAgentsFile)
		r.components(root, dir, claudecode.ProjectClaudeDir, origin, claudecode.InstructionRule, claudecode.InstructionSkill, claudecode.InstructionAgent, claudecode.InstructionCommand)
		_ = root.Close()
	}
	if repo.gitfile {
		r.mainCheckoutReadThrough(project)
	}
	r.finish()
	return r.out
}

// mainCheckoutReadThrough records, for a project whose nearest .git is a file, that skills, agents
// and commands may also come from the main checkout when the project has none of its own. Abri does
// not open the .git file or follow its gitdir, so the main checkout is not read; a kind the project
// does provide needs no entry, because the main checkout is used only when the project has none.
func (r *instructionReader) mainCheckoutReadThrough(project string) {
	for _, kind := range []string{claudecode.InstructionSkill, claudecode.InstructionAgent, claudecode.InstructionCommand} {
		own := slices.ContainsFunc(r.out, func(in claudecode.Instruction) bool {
			return in.Kind == kind && !in.Location && (in.Origin == claudecode.OriginProject || in.Origin == claudecode.OriginParent)
		})
		if !own {
			r.record(project, path.Join(claudecode.ProjectClaudeDir, kind+"s"), kind, claudecode.OriginProject, facts.StateUnknown, facts.ReasonGitfileMainCheckout)
		}
	}
}

// importScope are the directories every import may name besides the project's: the assessed
// configuration homes and the managed directory.
func (c *collector) importScope() []scopeDir {
	var out []scopeDir
	for _, h := range c.homes {
		out = append(out, scopeDir{dir: h, recursive: true})
	}
	if c.managedDir != "" {
		out = append(out, scopeDir{dir: c.managedDir, recursive: true})
	}
	return out
}

// markListed records that a file is in the inventory as a file of this kind and reports whether it
// was new. The same file reached by another name is an alias only when the kind is the same: a
// skill that is also linked as a memory file or a rule is still assessed as a skill.
func (c *collector) markListed(canonical, kind string) bool {
	if c.listed == nil {
		c.listed = map[string]bool{}
	}
	key := kind + "\x00" + canonical
	if c.listed[key] {
		return false
	}
	c.listed[key] = true
	return true
}

// reduceBody copies what a read kept of a file onto an instruction. Nothing in a bodyResult is
// text, a length or a hash, so nothing here is either.
func reduceBody(in claudecode.Instruction, res bodyResult) claudecode.Instruction {
	in.State, in.Reason, in.OverLaunchLimit, in.Alias = res.State, res.Reason, res.OverLaunchLimit, res.Cached
	in.Frontmatter, in.Occurrences, in.Classes = frontmatterFor(in, res.Frontmatter, res.State, res.Reason), res.Occurrences, res.Classes
	if hasMarkers(in.Kind) {
		in.Markers, in.MarkerTotal, in.MarkerUnknown = res.Markers.Markers, res.Markers.Total, res.Markers.Unknown
	}
	if hasImports(in.Kind) {
		in.ImportTokens = res.ImportTotal
	}
	return in
}

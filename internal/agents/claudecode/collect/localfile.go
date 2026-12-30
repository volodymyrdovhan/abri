package collect

import (
	"errors"
	"io/fs"
	"path/filepath"

	"github.com/volodymyrdovhan/abri/internal/agents/claudecode"
	"github.com/volodymyrdovhan/abri/internal/facts"
	"github.com/volodymyrdovhan/abri/internal/safefs"
)

// readLocals reads a named project's local settings where Claude Code keeps them (research S11,
// 2.1.211 and later), the repository root's file first. Inside a repository the file is at the
// repository root, and the start directory's own file, which an earlier version left, is read as
// well when it exists. It stays with the project when there is no repository, when the root is
// the project or the home directory, or when the root, its .git or its .claude is not owned by the
// user. When the repository root is unknown, the location is unknown: one unknown file stands for
// it, named by the start directory's path. The root's file is a single-file root of its own:
// nothing else under the root is read.
func (c *collector) readLocals(repo repoResult, project, home string) []claudecode.Settings {
	start := filepath.Join(project, filepath.FromSlash(claudecode.ProjectLocalFile))
	place := claudecode.PlaceInRepository
	if !repo.found {
		place = claudecode.PlaceOutsideRepository
	}
	own := func() []claudecode.Settings {
		return []claudecode.Settings{c.readLocal(start, project, place)}
	}
	if repo.unknown {
		return []claudecode.Settings{c.unknownLocal(start, repo.unknownReason())}
	}
	if !repo.found || repo.root == project || repo.root == home {
		return own()
	}
	claudeDir := filepath.Join(repo.root, claudecode.ProjectClaudeDir)
	for _, p := range []string{repo.root, filepath.Join(repo.root, gitName), claudeDir} {
		info, err := c.fs.Lstat(p)
		switch {
		case errors.Is(err, safefs.ErrNotFound) && p == claudeDir:
		case err != nil:
			_, reason := stateFor(err)
			return []claudecode.Settings{c.unknownLocal(start, reason)}
		case !c.anchors.OwnedByUser(info):
			return own()
		}
	}

	out := []claudecode.Settings{c.readRootLocal(claudeDir, project)}
	if legacy := c.readLocal(start, project, place); legacy.State != facts.StateNotFound {
		out = append(out, legacy)
	}
	return out
}

// readRootLocal reads the repository root's local settings file. The .claude directory is opened
// as a verified root, with no symbolic link in its path and its identity checked, and the file is
// read through that handle, so a link swapped in after the check cannot lead the read outside the
// repository. A .claude directory that is a link is unknown (outside-scope).
func (c *collector) readRootLocal(claudeDir, project string) claudecode.Settings {
	file := filepath.Join(claudeDir, filepath.Base(claudecode.ProjectLocalFile))
	link := false
	if info, err := c.fs.Lstat(claudeDir); err == nil {
		link = info.Mode()&fs.ModeSymlink != 0
	}
	var data []byte
	rel, err := filepath.Rel(c.platformRoot, claudeDir)
	if err == nil {
		var root *safefs.VerifiedRoot
		if root, err = safefs.OpenVerifiedRoot(c.platformRoot, rel, c.opts); err == nil {
			data, err = root.ReadFile(filepath.Base(file))
			_ = root.Close()
		}
	}
	out := settingsFromRead(data, err, c.anchors.DisplayPath(file), facts.ScopeProjectLocal, c.decodeOptions(false, c.projectPaths(project)))
	out.settings.ClaudeDirSymlink = link
	out.settings.LocalPlace = claudecode.PlaceInRepository
	c.sources = append(c.sources, out.source)
	return out.settings
}

// unknownLocal is the local layer when its location cannot be decided; the start directory's file
// names it so the evidence points at a path.
func (c *collector) unknownLocal(abs string, reason facts.Reason) claudecode.Settings {
	display := c.anchors.DisplayPath(abs)
	src := facts.Source{
		ID: facts.ShortID(facts.RoleSettings, display), Path: display, Scope: facts.ScopeProjectLocal,
		Role: facts.RoleSettings, State: facts.StateUnknown, Reason: reason,
	}
	c.sources = append(c.sources, src)
	return claudecode.Settings{Source: src.ID, Scope: src.Scope, State: src.State, Reason: reason, LocalPlace: claudecode.PlaceUnknown}
}

// readLocal reads the project's own local settings file and records its source. A .claude
// directory that is a symbolic link makes the file repository-supplied (research R7); inside the
// project's root it is followed with containment.
func (c *collector) readLocal(abs, project string, place claudecode.LocalPlace) claudecode.Settings {
	link := false
	if info, err := c.fs.Lstat(filepath.Join(project, claudecode.ProjectClaudeDir)); err == nil {
		link = info.Mode()&fs.ModeSymlink != 0
	}
	file := readSettings(c.fs, abs, c.anchors.DisplayPath(abs), facts.ScopeProjectLocal, c.decodeOptions(false, c.projectPaths(project)))
	file.settings.ClaudeDirSymlink = link
	file.settings.LocalPlace = place
	c.sources = append(c.sources, file.source)
	return file.settings
}

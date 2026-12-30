package collect

import (
	"errors"
	"path/filepath"
	"strings"

	"github.com/volodymyrdovhan/abri/internal/agents/claudecode"
	"github.com/volodymyrdovhan/abri/internal/facts"
	"github.com/volodymyrdovhan/abri/internal/safefs"
)

// maxRepoLevels is how many directories the repository search checks, from the project upwards
// (spec FR-206).
const maxRepoLevels = 64

const gitName = ".git"

// ancestorPaths are the metadata paths the repository search and the ownership check may lstat:
// the directory, its .git and its .claude, for the project and every ancestor up to the platform
// root, at most maxRepoLevels directories.
func ancestorPaths(platformRoot, project string) []string {
	var paths []string
	for dir, level := project, 1; level <= maxRepoLevels; level++ {
		paths = append(paths, dir, filepath.Join(dir, gitName), filepath.Join(dir, claudecode.ProjectClaudeDir))
		if atRoot(dir, platformRoot) {
			break
		}
		dir = filepath.Dir(dir)
	}
	return paths
}

// atRoot reports whether the walk ends at dir: the platform root, or the top of the file system.
func atRoot(dir, platformRoot string) bool {
	return dir == platformRoot || filepath.Dir(dir) == dir
}

// repoResult is the outcome of the repository search for one project.
type repoResult struct {
	// root is the repository root when one was found.
	root  string
	found bool
	// levels is how many directories lie between the project and root; 0 means the project.
	levels int
	// unknown is true when the search could not decide: a .git that is a file (a worktree or a
	// submodule, which Abri cannot tell apart without reading it), a link, an unreadable entry, or
	// a search that hit the level cap before the platform root.
	unknown bool
	// gitfile is true when the nearest .git is a regular file: a git worktree, a submodule or a
	// repository with a separate git directory. Abri does not open the file, so it cannot tell which
	// (ADR 0015). The folder holding it, bound, is the git top level in all three cases and bounds
	// what is discovered, but the repository is still unknown for trust, local settings and the
	// project's server approvals, which a worktree may keep in its main checkout.
	gitfile bool
	bound   string
}

// top is the folder that bounds discovery of instruction files, skills, agents and commands: the
// repository root, or the folder holding a .git file.
func (r repoResult) top() (string, bool) {
	switch {
	case r.found:
		return r.root, true
	case r.gitfile:
		return r.bound, true
	}
	return "", false
}

// unknownReason is why trust, local settings and the project's server approvals cannot be decided.
func (r repoResult) unknownReason() facts.Reason {
	if r.gitfile {
		return facts.ReasonGitfileMainCheckout
	}
	return facts.ReasonRepositoryRootUnknown
}

// findRepository walks from the canonical project path upwards by lstat of <dir>/.git, nearest
// first, to the platform root. It never opens or lists anything (spec FR-206.1).
func findRepository(fsys *safefs.FS, platformRoot, project string) repoResult {
	dir := project
	for level := 1; level <= maxRepoLevels; level++ {
		info, err := fsys.Lstat(filepath.Join(dir, gitName))
		switch {
		case err == nil && info.IsDir():
			return repoResult{root: dir, found: true, levels: level - 1}
		case err == nil && info.Mode().IsRegular():
			return repoResult{unknown: true, gitfile: true, bound: dir, levels: level - 1}
		case err == nil, !errors.Is(err, safefs.ErrNotFound):
			return repoResult{unknown: true}
		}
		if atRoot(dir, platformRoot) {
			return repoResult{}
		}
		dir = filepath.Dir(dir)
	}
	return repoResult{unknown: true}
}

// resolveTrust decides the trust of a named project from its repository search and the home's
// state file (spec FR-206). project is the canonical path, named the path as given (lexically
// cleaned) and home the user's home directory. display turns a path into its display form.
func resolveTrust(repo repoResult, state stateRead, named, project, home string, display func(string) string) claudecode.Trust {
	unknown := func(reason facts.Reason, key string) claudecode.Trust {
		return claudecode.Trust{State: claudecode.TrustUnknown, Key: key, Reason: reason}
	}
	if repo.unknown {
		return unknown(repo.unknownReason(), "")
	}
	key := project
	if repo.found {
		key = repo.root
	}
	shown := display(key)
	if key == home || strings.HasPrefix(home, strings.TrimSuffix(key, string(filepath.Separator))+string(filepath.Separator)) {
		return unknown(facts.ReasonTrustNotPersisted, shown)
	}
	switch state.state {
	case facts.StateNotFound:
		return unknown(facts.ReasonStateFileNotFound, shown)
	case facts.StateUnknown:
		return unknown(state.reason, shown)
	case facts.StatePresent:
		// The key is looked up below.
	}

	forms := []string{key}
	if other, ok := asNamed(named, repo.levels); ok && other != key {
		forms = append(forms, other)
	}
	for _, f := range forms {
		if state.projects[f] {
			return claudecode.Trust{State: claudecode.Trusted, Key: shown, StateKey: f}
		}
	}
	if ambiguous(state.projects, forms) {
		return unknown(facts.ReasonTrustKeyAmbiguous, shown)
	}
	return claudecode.Trust{State: claudecode.NotTrusted, Key: shown}
}

// resolveProjectMCPState uses the same repository and as-named keys as trust. Two
// selected aliases are uncertain because their values may differ after reduction.
func resolveProjectMCPState(repo repoResult, state stateRead, named, project string) claudecode.ProjectMCPState {
	unknown := func(reason facts.Reason) claudecode.ProjectMCPState {
		return claudecode.ProjectMCPState{State: facts.StateUnknown, Reason: reason}
	}
	if repo.unknown {
		return unknown(repo.unknownReason())
	}
	if state.state == facts.StateNotFound {
		return unknown(facts.ReasonStateFileNotFound)
	}
	if state.state != facts.StatePresent {
		return unknown(state.reason)
	}
	key := project
	if repo.found {
		key = repo.root
	}
	forms := []string{key}
	if other, ok := asNamed(named, repo.levels); ok && other != key {
		forms = append(forms, other)
	}
	var match claudecode.ProjectMCPState
	matched := false
	for _, form := range forms {
		if value, ok := state.mcpProjects[form]; ok {
			if matched {
				return unknown(facts.ReasonTrustKeyAmbiguous)
			}
			match, matched = value, true
		}
	}
	if ambiguous(state.projects, forms) {
		return unknown(facts.ReasonTrustKeyAmbiguous)
	}
	if matched {
		return match
	}
	return claudecode.ProjectMCPState{State: facts.StateNotFound}
}

// asNamed is the trust key reached from the path as named: the directory levels above it.
func asNamed(named string, levels int) (string, bool) {
	dir := named
	for range levels {
		parent := filepath.Dir(dir)
		if parent == dir {
			return "", false
		}
		dir = parent
	}
	return dir, true
}

// ambiguous reports whether a state-file key could be one of the forms under APFS name rules,
// which compare without case and with Unicode normalisation: a key equal to a form only when
// letter case is ignored, or a form with a non-ASCII character that has no exact match.
func ambiguous(keys map[string]bool, forms []string) bool {
	for _, f := range forms {
		if !isASCII(f) {
			return true
		}
		for k := range keys {
			if k != f && strings.EqualFold(k, f) {
				return true
			}
		}
	}
	return false
}

func isASCII(s string) bool {
	for i := range len(s) {
		if s[i] >= 0x80 {
			return false
		}
	}
	return true
}

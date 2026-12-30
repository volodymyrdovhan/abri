package collect

import (
	"io/fs"
	"path"
	"path/filepath"
	"slices"

	"github.com/volodymyrdovhan/abri/internal/agents/claudecode"
	"github.com/volodymyrdovhan/abri/internal/facts"
)

// aboveRootNames are the instruction file names checked in each folder above the repository root:
// the three directly in the folder, then the two inside its .claude folder.
var (
	aboveRootDirect = []string{claudecode.MemoryFile, claudecode.LocalMemoryFile, claudecode.AgentsFile}
	aboveRootNested = []string{claudecode.MemoryFile, claudecode.AgentsFile}
)

// aboveRootPaths are the metadata-only paths the walk above the repository root may lstat: the five
// names and the .claude folder in the project's ancestors. They are registered so the check can run, and nothing else:
// they are never opened (spec FR-3C04).
func aboveRootPaths(platformRoot, project string) []string {
	var out []string
	for dir, level := project, 1; level <= maxRepoLevels; level++ {
		for _, name := range aboveRootDirect {
			out = append(out, filepath.Join(dir, name))
		}
		out = append(out, filepath.Join(dir, claudecode.ProjectClaudeDir))
		for _, name := range aboveRootNested {
			out = append(out, filepath.Join(dir, claudecode.ProjectClaudeDir, name))
		}
		if atRoot(dir, platformRoot) {
			break
		}
		dir = filepath.Dir(dir)
	}
	return out
}

// readAboveRoot checks, by metadata alone, which instruction files exist in the folders above a
// project's repository root, or above the project when there is no repository. Nothing there is
// opened, listed or followed. The .claude folder is looked at first, and only when it is a real
// folder are the two names inside it checked: a link or another type makes them unknown. A swap
// between those two checks can at most change which entry's existence is reported (accepted
// 2026-10-31). A selected configuration home's CLAUDE.md is user instructions, which do not count
// for the AGENTS.md condition, so it is left out (research C72).
func (c *collector) readAboveRoot(project string, repo repoResult, homes []string) []claudecode.AboveRootEntry {
	top := project
	if bound, ok := repo.top(); ok {
		top = bound
	}
	var out []claudecode.AboveRootEntry
	dir := top
	for level := 1; level <= maxRepoLevels && !atRoot(dir, c.platformRoot); level++ {
		dir = filepath.Dir(dir)
		shown := c.anchors.DisplayPath(dir)
		entry := func(name string, state facts.State, reason facts.Reason) {
			display := shown + "/" + name
			src := facts.Source{ID: facts.ShortID(facts.RoleInstruction, "above-root", display), Path: display, Scope: facts.ScopeProject, Role: facts.RoleInstruction, State: state, Reason: reason}
			c.sources = append(c.sources, src)
			out = append(out, claudecode.AboveRootEntry{Dir: shown, Name: name, Source: src.ID, State: state, Reason: reason})
		}
		check := func(name string) {
			if _, err := c.fs.Lstat(filepath.Join(dir, filepath.FromSlash(name))); err == nil {
				entry(name, facts.StatePresent, "")
			} else if state, reason := stateFor(err); state != facts.StateNotFound {
				entry(name, state, reason)
			}
		}
		for _, name := range aboveRootDirect {
			check(name)
		}
		claudeDir := filepath.Join(dir, claudecode.ProjectClaudeDir)
		info, err := c.fs.Lstat(claudeDir)
		switch {
		case err != nil:
			if state, reason := stateFor(err); state != facts.StateNotFound {
				for _, name := range aboveRootNested {
					entry(path.Join(claudecode.ProjectClaudeDir, name), state, reason)
				}
			}
		case info.Mode()&fs.ModeSymlink != 0 || !info.IsDir():
			for _, name := range aboveRootNested {
				entry(path.Join(claudecode.ProjectClaudeDir, name), facts.StateUnknown, facts.ReasonUnsupported)
			}
		default:
			for _, name := range aboveRootNested {
				if name == claudecode.MemoryFile && slices.Contains(homes, claudeDir) {
					continue
				}
				check(path.Join(claudecode.ProjectClaudeDir, name))
			}
		}
	}
	return out
}

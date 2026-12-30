package collect

import (
	"errors"
	"io/fs"
	"path/filepath"
	"regexp"
	"slices"
	"strings"

	"github.com/volodymyrdovhan/abri/internal/agents/claudecode"
	"github.com/volodymyrdovhan/abri/internal/facts"
	"github.com/volodymyrdovhan/abri/internal/safefs"
)

// maxLinkTarget is the longest launcher link target Abri parses (NFR-004).
const maxLinkTarget = 4096

// Where a version came from.
const sourceLinkTarget = "link-target"

// versionSyntax is what a version must look like to be trusted as one (spec FR-209).
var versionSyntax = regexp.MustCompile(`^[0-9]+(\.[0-9]+){1,3}$`)

// nativeLayout is the path the native installer's link points into, before the version.
var nativeLayout = strings.Split(claudecode.NativeVersionsDir, "/")

// launcherDirs are the directories searched for the launcher: the absolute entries of PATH, in
// order and without repeats, or the location table's defaults when PATH is not supplied (spec
// FR-209). Relative and empty entries are ignored.
func launcherDirs(env map[string]string, a Anchors, row claudecode.Table) []string {
	var dirs []string
	add := func(dir string) {
		if filepath.IsAbs(dir) && !slices.Contains(dirs, filepath.Clean(dir)) {
			dirs = append(dirs, filepath.Clean(dir))
		}
	}
	if path := env["PATH"]; path != "" {
		for _, dir := range filepath.SplitList(path) {
			add(dir)
		}
		return dirs
	}
	for _, loc := range row.LauncherDirs {
		if dir, ok := anchorPath(a, loc); ok {
			add(dir)
		}
	}
	return dirs
}

// launcherPaths are the claude launcher candidates, one per directory.
func launcherPaths(dirs []string) []string {
	paths := make([]string, len(dirs))
	for i, dir := range dirs {
		paths[i] = filepath.Join(dir, claudecode.LauncherName)
	}
	return paths
}

// readLaunchers lists every claude launcher on the search path and what its own path and link
// text say of the version (spec FR-209). It uses lstat and one readlink per launcher and one
// lstat of a link's target; nothing is opened, no directory is listed and no install directory is
// scanned, so a stale install can never be selected. The first launcher supplies the version.
func (c *collector) readLaunchers(dirs []string) ([]facts.Launcher, claudecode.VersionChoice) {
	var out []facts.Launcher
	for _, cand := range launcherPaths(dirs) {
		if l, ok := c.readLauncher(cand); ok {
			out = append(out, l)
			c.sources = append(c.sources, facts.Source{
				ID: facts.ShortID(facts.RoleLauncher, l.Path), Path: l.Path, Scope: facts.ScopeInstall,
				Role: facts.RoleLauncher, State: facts.StatePresent,
			})
		}
	}
	if len(out) == 0 {
		c.sources = append(c.sources, facts.Source{
			ID: facts.ShortID(facts.RoleLauncher, claudecode.SearchPathLabel), Path: claudecode.SearchPathLabel,
			Scope: facts.ScopeInstall, Role: facts.RoleLauncher, State: facts.StateNotFound,
		})
		return nil, claudecode.VersionChoice{State: facts.StateUnknown, Reason: facts.ReasonNoLauncherFound}
	}
	first := out[0]
	choice := claudecode.VersionChoice{Source: first.Source, State: first.State, Reason: first.Reason, Launcher: first.Path}
	if first.State == facts.StatePresent {
		choice.Version = first.Version
	}
	return out, choice
}

// readLauncher describes the launcher at one candidate path; ok is false when nothing is there.
func (c *collector) readLauncher(cand string) (facts.Launcher, bool) {
	l := facts.Launcher{
		Path: c.anchors.DisplayPath(cand), Kind: facts.LauncherUnmapped, Version: "unknown",
		Evidence: facts.EvidenceUnknown, State: facts.StateUnknown,
	}
	info, err := c.fs.Lstat(cand)
	switch {
	case errors.Is(err, safefs.ErrNotFound):
		return l, false
	case err != nil:
		l.Reason = facts.ReasonUnreadable
		return l, true
	case info.Mode()&fs.ModeSymlink == 0:
		l.Reason = facts.ReasonLauncherUnmapped
		return l, true
	}
	target, err := c.fs.Readlink(cand)
	if err != nil {
		l.Reason = facts.ReasonUnreadable
		return l, true
	}
	if len(target) > maxLinkTarget {
		l.Reason = facts.ReasonUnparseable
		return l, true
	}
	if !filepath.IsAbs(target) {
		target = filepath.Join(filepath.Dir(cand), target)
	}
	target = filepath.Clean(target)
	// The target must exist; it is not followed any further.
	if _, err := safefs.New(nil, []string{target}, c.opts).Lstat(target); err != nil {
		l.Reason = facts.ReasonLauncherUnmapped
		if !errors.Is(err, safefs.ErrNotFound) {
			l.Reason = facts.ReasonUnreadable
		}
		return l, true
	}
	version, ok := nativeVersion(target)
	switch {
	case !ok:
		l.Reason = facts.ReasonLauncherUnmapped
	case !versionSyntax.MatchString(version):
		l.Kind, l.Reason = facts.LauncherNative, facts.ReasonUnparseable
	default:
		l.Kind, l.Version, l.Source = facts.LauncherNative, version, sourceLinkTarget
		l.Evidence, l.State = facts.EvidenceInferred, facts.StatePresent
	}
	return l, true
}

// nativeVersion returns the path segment after the native installer's versions directory.
func nativeVersion(target string) (string, bool) {
	parts := strings.Split(filepath.ToSlash(target), "/")
	for i := range parts {
		end := i + len(nativeLayout)
		if end < len(parts) && slices.Equal(parts[i:end], nativeLayout) {
			return parts[end], true
		}
	}
	return "", false
}

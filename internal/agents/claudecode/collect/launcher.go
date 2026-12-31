package collect

import (
	"encoding/json"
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
const (
	sourceLinkTarget      = "link-target"
	sourcePackageMetadata = "package-metadata"
)

// The file of an npm package that names its version, and the size Abri reads of it. The file of
// Claude Code is a few kilobytes.
const (
	packageManifest    = "package.json"
	maxPackageManifest = 64 * 1024
)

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
// lstat of a link's target. The one file it opens is the package.json of an npm install that a
// link points into (ADR 0022). No directory is listed and no install directory is scanned, so a
// stale install can never be selected. The first launcher supplies the version.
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
	if version, ok := nativeVersion(target); ok {
		return versioned(l, facts.LauncherNative, sourceLinkTarget, version), true
	}
	prefix, ok := installPrefix(cand)
	if !ok {
		l.Reason = facts.ReasonLauncherUnmapped
		return l, true
	}
	if version, ok := caskVersion(prefix, target); ok {
		return versioned(l, facts.LauncherHomebrew, sourceLinkTarget, version), true
	}
	pkg := filepath.Join(prefix, filepath.FromSlash(claudecode.NPMPackageDir))
	if target == filepath.Join(pkg, filepath.FromSlash(claudecode.NPMLauncherTarget)) {
		return c.npmLauncher(l, pkg), true
	}
	l.Reason = facts.ReasonLauncherUnmapped
	return l, true
}

// versioned completes the record of a launcher in a mapped layout with the version it names.
func versioned(l facts.Launcher, kind, source, version string) facts.Launcher {
	l.Kind = kind
	if !versionSyntax.MatchString(version) {
		l.Reason = facts.ReasonUnparseable
		return l
	}
	l.Version, l.Source = version, source
	l.Evidence, l.State = facts.EvidenceInferred, facts.StatePresent
	return l
}

// installPrefix is the prefix a launcher belongs to: the folder above the bin folder it is in.
func installPrefix(launcher string) (string, bool) {
	dir := filepath.Dir(launcher)
	return filepath.Dir(dir), filepath.Base(dir) == claudecode.LauncherBinDir
}

// caskVersion returns the folder of the Homebrew cask that holds the target, when the target is the
// program of that folder under the launcher's own prefix.
func caskVersion(prefix, target string) (string, bool) {
	rel, err := filepath.Rel(filepath.Join(prefix, filepath.FromSlash(claudecode.CaskVersionsDir)), target)
	if err != nil {
		return "", false
	}
	version, name, ok := strings.Cut(filepath.ToSlash(rel), "/")
	return version, ok && version != ".." && name == claudecode.LauncherName
}

// npmLauncher reads the version of a global npm install from its package.json, and nothing else in
// it but the name. The read is bounded and stays inside the package folder; nothing is run.
func (c *collector) npmLauncher(l facts.Launcher, pkg string) facts.Launcher {
	l.Kind = facts.LauncherNPM
	opts := c.opts
	opts.Limits.MaxFileBytes = maxPackageManifest
	data, err := safefs.New([]string{pkg}, nil, opts).ReadFile(filepath.Join(pkg, packageManifest))
	if err != nil {
		state, reason := stateFor(err)
		if state == facts.StateNotFound {
			reason = facts.ReasonVersionNotRecorded
		}
		l.Reason = reason
		return l
	}
	var doc struct {
		Name    string  `json:"name"`
		Version *string `json:"version"`
	}
	switch {
	case json.Unmarshal(data, &doc) != nil:
		l.Reason = facts.ReasonMalformed
	case doc.Name != claudecode.NPMPackage:
		l.Kind, l.Reason = facts.LauncherUnmapped, facts.ReasonLauncherUnmapped
	case doc.Version == nil:
		l.Reason = facts.ReasonVersionNotRecorded
	default:
		return versioned(l, facts.LauncherNPM, sourcePackageMetadata, *doc.Version)
	}
	return l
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

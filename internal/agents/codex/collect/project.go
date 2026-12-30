package collect

import (
	"errors"
	"path/filepath"
	"slices"
	"strings"

	"github.com/volodymyrdovhan/abri/internal/agents/codex"
	"github.com/volodymyrdovhan/abri/internal/facts"
	"github.com/volodymyrdovhan/abri/internal/safefs"
)

const gitMarker = ".git"

// defaultRootMarkers find a project's root when the configuration names none (research X5).
var defaultRootMarkers = []string{gitMarker}

// discovery is the configuration that decides a project's root and trust: every layer but the
// project's own files, highest first (research X6).
type discovery struct {
	docs []codex.Document
	// preference says whether a managed preference may set more.
	preference facts.State
	// home is the canonical Codex home, which is never a project's configuration folder.
	home string
}

// markers are the root markers of the highest layer that sets them; an empty list finds no root.
func (d discovery) markers() []string {
	for _, doc := range d.docs {
		if doc.Settings.RootMarkers != nil {
			return doc.Settings.RootMarkers
		}
	}
	return defaultRootMarkers
}

// level is the trust level of one path in the merged trust tables: the highest layer that gives the
// entry one. listed says some layer has the entry, with a level or without.
func (d discovery) level(key string) (level string, listed bool, reason facts.Reason) {
	for _, doc := range d.docs {
		if !doc.Readable() {
			return "", listed, doc.Source.Reason
		}
		l, ok := doc.Settings.Projects[key]
		listed = listed || ok
		if l != "" {
			return l, true, ""
		}
	}
	return "", listed, ""
}

// trust is what the first of the keys with an entry says. An entry without a level is passed over,
// unless bare, when it decides that there is no trust. unsure says a key may be missing.
func (d discovery) trust(keys []string, bare, unsure bool) (codex.Trust, facts.Reason) {
	if d.preference != facts.StateNotFound {
		return codex.TrustUnknown, facts.ReasonManagedProfile
	}
	for _, key := range keys {
		level, listed, reason := d.level(key)
		switch {
		case reason != "":
			return codex.TrustUnknown, reason
		case level == "trusted":
			return codex.TrustTrusted, ""
		case level == "untrusted":
			return codex.TrustUntrusted, ""
		case level != "":
			return codex.TrustUnknown, facts.ReasonUnsupported
		case listed && bare:
			return codex.TrustNone, ""
		}
	}
	if unsure {
		return codex.TrustUnknown, facts.ReasonRepositoryRootUnknown
	}
	return codex.TrustNone, ""
}

// found is the nearest folder at or above another that holds a root marker.
type found struct {
	dir string
	// ok is false when there is none, and dir is then the folder the search started from.
	ok bool
	// linked says the marker is a .git that is not a directory, so the main repository is elsewhere.
	linked bool
	// file says that .git is a regular file, as in a linked worktree or a submodule.
	file bool
}

// root finds the nearest folder at or above p with one of the markers. A .git directory without a
// HEAD is no repository and is passed over, as Codex does.
func (c *collector) root(p string, markers []string) (found, error) {
	for dir := p; ; dir = filepath.Dir(dir) {
		for _, marker := range markers {
			at := filepath.Join(dir, marker)
			info, err := c.lstat(at)
			if err == nil && marker == gitMarker && info.IsDir() {
				_, err = c.lstat(filepath.Join(at, "HEAD"))
			}
			switch {
			case err == nil:
				isGit := marker == gitMarker
				return found{dir: dir, ok: true, linked: isGit && !info.IsDir(), file: isGit && info.Mode().IsRegular()}, nil
			case !errors.Is(err, safefs.ErrNotFound):
				return found{dir: p}, err
			}
		}
		if dir == c.platformRoot || dir == filepath.Dir(dir) {
			return found{dir: p}, nil
		}
	}
}

// spellings are the paths a project's folders have under the name the user gave it, where that
// differs: Codex looks trust up under both, the canonical one first.
func (c *collector) spellings(p, given string) map[string]string {
	out := map[string]string{}
	if given == "" || given == p {
		return out
	}
	for dir := given; ; dir = filepath.Dir(dir) {
		canonical := c.agent.canonical([]string{dir})[0]
		if _, ok := out[canonical]; !ok && canonical != dir {
			out[canonical] = dir
		}
		if dir == c.platformRoot || dir == filepath.Dir(dir) {
			return out
		}
	}
}

// projects reads the named projects as one set of layers sees them, and marks the trust entries that
// were looked up as covered.
func (c *collector) projects(r resolved, d discovery, covered map[string]bool) []codex.Project {
	var out []codex.Project
	for _, p := range r.projects {
		out = append(out, c.project(p, r.given[p], d, covered))
	}
	return out
}

func (c *collector) project(p, given string, d discovery, covered map[string]bool) codex.Project {
	root, rootErr := c.root(p, d.markers())
	git, gitErr := c.root(p, defaultRootMarkers)
	spelled := c.spellings(p, given)
	keys := func(dir string) []string {
		out := []string{dir}
		if s, ok := spelled[dir]; ok {
			out = append(out, s)
		}
		for _, key := range out {
			covered[key] = true
		}
		return out
	}
	var dirs []string
	for dir := p; ; dir = filepath.Dir(dir) {
		dirs = append(dirs, dir)
		if dir == root.dir || dir == filepath.Dir(dir) {
			break
		}
	}
	slices.Reverse(dirs)

	// Codex decides for each folder: its own entry, then the project root's, then the main
	// repository root's. A linked worktree's main repository is not followed, so without another
	// entry the trust is unknown.
	var repository []string
	if git.ok && !git.linked {
		repository = keys(git.dir)
	}
	unsure := git.linked || rootErr != nil || gitErr != nil
	out := codex.Project{Path: c.agent.Anchors.DisplayPath(p)}
	for _, dir := range dirs {
		f := codex.Folder{}
		f.Trust, f.TrustReason = d.trust(slices.Concat(keys(dir), keys(root.dir), repository), false, unsure)
		config := filepath.Join(dir, codex.ProjectDir)
		// The Codex home is the user's layer, even inside a project (research X38).
		if c.agent.canonical([]string{config})[0] != d.home {
			f.Config = c.document(config, codex.ConfigFile, "", scopeProject)
			f.Rules = c.ruleFiles(config, "", scopeProject)
			f.HookFiles = c.hookFiles(config, "", scopeProject)
			// Every folder is an ancestor of p or p, so one not shorter than the checkout is inside it.
			if git.file && len(dir) >= len(git.dir) && c.present(config) {
				f.GitFile = c.source(filepath.Join(git.dir, gitMarker), "", scopeProject, errMainCheckout)
			}
			out.Instructions = append(out.Instructions, c.layerInstructions(config, f.Trust)...)
		}
		out.Folders = append(out.Folders, f)
	}
	// The named folder's trust ignores the project root's entry, and the files of trusted project
	// folders take part in it.
	all := d.within(out.Folders)
	out.Trust, out.TrustReason = all.trust(slices.Concat(keys(p), repository), true, unsure)

	// The highest layer that sets the fallback names gives them all (research X3). A folder that is
	// not trusted gives none; one that may be trusted adds its own.
	var fallbacks []string
	if i := slices.IndexFunc(all.docs, func(doc codex.Document) bool { return doc.Settings.FallbackNames != nil }); i >= 0 {
		fallbacks = slices.Clone(all.docs[i].Settings.FallbackNames)
	}
	for _, f := range out.Folders {
		if f.Trust == codex.TrustUnknown {
			fallbacks = append(fallbacks, f.Config.Settings.FallbackNames...)
		}
	}
	for _, dir := range dirs {
		out.Instructions = append(out.Instructions, c.folderInstructions(dir, fallbacks)...)
	}
	return out
}

// within adds the files of a project's trusted folders below the managed file. A file that cannot be
// read already leaves approval and sandbox unknown, and says nothing about trust. A folder that may
// be trusted and has a trust table leaves what lies below it open.
func (d discovery) within(folders []codex.Folder) discovery {
	docs := []codex.Document{d.docs[0]}
	for _, f := range slices.Backward(folders) {
		switch {
		case f.Trust == codex.TrustTrusted && f.Config.Readable():
			docs = append(docs, f.Config)
		case f.Trust == codex.TrustUnknown && f.Config.Settings.Projects != nil:
			docs = append(docs, codex.Document{Source: facts.Source{State: facts.StateUnknown, Reason: f.TrustReason}})
		}
	}
	return discovery{docs: append(docs, d.docs[1:]...), preference: d.preference, home: d.home}
}

// unassessed are the folders a trust table lists that no named project covers.
func (c *collector) unassessed(h codex.Home, covered map[string]bool) []codex.TrustEntry {
	docs := []codex.Document{h.User}
	for _, p := range h.Profiles {
		docs = append(docs, p.Document)
	}
	var out []codex.TrustEntry
	for _, doc := range append(docs, c.above...) {
		for path := range doc.Settings.Projects {
			shown := c.agent.Anchors.DisplayPath(path)
			if !covered[path] && !slices.ContainsFunc(out, func(e codex.TrustEntry) bool { return e.Path == shown }) {
				out = append(out, codex.TrustEntry{Path: shown, Source: doc.Source.ID})
			}
		}
	}
	slices.SortFunc(out, func(a, b codex.TrustEntry) int { return strings.Compare(a.Path, b.Path) })
	return out
}

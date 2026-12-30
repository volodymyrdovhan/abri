// Package collect is Codex CLI's passive collector: it reads the files the location table names,
// through safefs only, reduces them at the parse boundary and hands the result to the
// interpreter. It never opens a credential file.
package collect

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"path/filepath"
	"slices"

	"github.com/volodymyrdovhan/abri/internal/agents/codex"
	"github.com/volodymyrdovhan/abri/internal/agents/codex/interpret"
	"github.com/volodymyrdovhan/abri/internal/agents/protect"
	"github.com/volodymyrdovhan/abri/internal/agents/reduce"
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
	OwnedByUser(info fs.FileInfo) bool
}

// Agent collects and interprets Codex CLI's configuration.
type Agent struct {
	Anchors Anchors
	// Homes are the Codex homes the user named; without any, CODEX_HOME or the default is
	// assessed and no other home is read.
	Homes []string
	// AntigravityHomes are the .gemini folders the user named. Their private files are never opened.
	AntigravityHomes []string
	Observe          func(op safefs.Op, path string)
	Opened           func(path string, info fs.FileInfo)
}

// Name is the agent's name.
func (Agent) Name() string { return facts.AgentCodex }

var scanLimitations = []string{
	"Codex: Abri reads configuration files only. Command-line flags, approvals given during a session and changes after the scan are not visible.",
	"Codex: managed policy that a signed-in workspace receives from the cloud is not visible.",
}

// Scan collects, then interprets.
func (a Agent) Scan(_ context.Context, req facts.ScanRequest) (facts.AgentResult, error) {
	r, err := a.resolve(req)
	if err != nil {
		return facts.AgentResult{}, err
	}
	locations := slices.Concat(req.Data.SensitiveLocations, r.row.Credentials)
	c := &collector{
		agent: a, row: r.row, platformRoot: r.platformRoot, userHome: r.userHome,
		names: req.Data.CredentialNames, runners: req.Data.PackageRunners,
	}
	others := protect.Homes(protect.AntigravityDir, []string{r.userHome, r.realUserHome}, a.AntigravityHomes)
	own, antigravity := protected(locations, r), protect.Antigravity(append(others, a.canonical(others)...))
	c.protected = func(path string) bool { return own(path) || antigravity(path) }
	deny := func(path string, info fs.FileInfo) bool {
		if info.IsDir() {
			return c.protectedDir(path)
		}
		return c.protected(path)
	}
	c.opts = safefs.Options{Observe: a.Observe, Opened: a.Opened, Deny: deny, Limits: safefs.Limits{MaxFileBytes: maxTOMLBytes}}

	version, launchers := c.launchers(req.Env)
	collected := c.collect(r)
	for _, p := range append([]string{""}, r.projects...) {
		collected.Credentials = append(collected.Credentials, c.credentials(locations, p)...)
	}
	collected.Sources = c.sources
	if len(launchers) > 0 {
		collected.Present = facts.StatePresent
	}

	res := facts.AgentResult{State: collected.Present, Scope: facts.AgentScope{Homes: a.scopeHomes(r), Projects: r.projects}}
	if collected.Present == facts.StateNotFound {
		return res, nil
	}
	res = interpret.Interpret(collected, interpret.Options{Now: req.Now, Version: version.number, HostSandbox: r.row.HostSandbox})
	res.State, res.Scope = collected.Present, facts.AgentScope{Homes: a.scopeHomes(r), Projects: r.projects}
	res.Version, res.VersionSource, res.VersionReason = version.number, version.source, version.reason
	res.Launchers = launchers
	// Markdown identities use no credential names, but one snapshot holds one scheme and list.
	res.IdentityScheme, res.NameList = identityScheme, reduce.NameListFingerprint(req.Data.CredentialNames)
	res.Limitations = append(res.Limitations, scanLimitations...)
	return res, nil
}

// identityScheme is the scheme every agent stamps its content identities with.
const identityScheme = 1

// protected returns a predicate for link-free paths that are never opened or listed: Codex's own
// sign-in files, the credential locations of the rule pack, environment files, private keys, and
// backup copies of these.
func protected(specs []facts.SensitiveLocation, r resolved) func(string) bool {
	codexFiles := protect.Codex(slices.Concat([]string{r.defaultHome, r.realDefaultHome}, r.homes))
	known := protect.Matcher(specs, r.userHome, r.realUserHome)
	return func(path string) bool {
		return codexFiles(path) || known(path)
	}
}

type resolved struct {
	row                    codex.Table
	platformRoot, userHome string
	// defaultHome is the home Codex uses when none is named, "" without a user's home.
	defaultHome string
	// realUserHome and realDefaultHome are the two homes link-free: the path of a file reached
	// through a home that is a link starts with these.
	realUserHome, realDefaultHome string
	homes, projects               []string
	// given maps a canonical project to the path it was named by: Codex looks trust up under both.
	given map[string]string
}

func (a Agent) anchor(l codex.Location) (string, bool) {
	base, ok := a.Anchors.Anchor(l.Anchor)
	if !ok {
		return "", false
	}
	return filepath.Join(base, filepath.FromSlash(l.Path)), true
}

// resolve selects the homes and canonicalises them and the named projects, from metadata only.
func (a Agent) resolve(req facts.ScanRequest) (resolved, error) {
	row, ok := codex.For(a.Anchors.OS())
	if !ok {
		return resolved{}, fmt.Errorf("codex: no location table row for %s", a.Anchors.OS())
	}
	platformRoot, _ := a.Anchors.Anchor(platform.AnchorRoot)
	userHome, _ := a.Anchors.Anchor(platform.AnchorHome)
	selected := a.Homes
	if len(selected) == 0 {
		if env := req.Env[codex.HomeVariable]; env != "" {
			selected = []string{env}
		} else if def, ok := a.anchor(row.DefaultHome); ok {
			selected = []string{def}
		} else {
			return resolved{}, errors.New("codex: no home directory")
		}
	}
	given := map[string]string{}
	for _, p := range req.Projects {
		for _, canonical := range a.canonical([]string{p}) {
			given[canonical] = filepath.Clean(p)
		}
	}
	defaultHome, _ := a.anchor(row.DefaultHome)
	linkFree := func(home string) string {
		if home == "" {
			return ""
		}
		return a.canonical([]string{home})[0]
	}
	return resolved{
		realUserHome: linkFree(userHome), realDefaultHome: linkFree(defaultHome),
		row: row, defaultHome: defaultHome, platformRoot: platformRoot, userHome: userHome, given: given,
		homes: a.canonical(selected), projects: a.canonical(req.Projects),
	}, nil
}

// canonical resolves the symbolic links of each path, keeping a path that cannot be resolved as it
// was cleaned, sorted and without repeats.
func (a Agent) canonical(paths []string) []string {
	var out []string
	for _, p := range paths {
		if resolved, err := safefs.EvalSymlinks(p, a.Observe); err == nil {
			p = resolved
		}
		out = append(out, filepath.Clean(p))
	}
	slices.Sort(out)
	return slices.Compact(out)
}

// Scope returns the canonical homes and projects a scan would assess.
func (a Agent) Scope(req facts.ScanRequest) (homes, projects []string, err error) {
	r, err := a.resolve(req)
	return a.scopeHomes(r), r.projects, err
}

// scopeHomes are the homes that separate one set of snapshots from another. The default home adds
// none, so a scan of it keeps the baseline it had before Abri assessed Codex (spec v0.1-8 FR-014).
func (a Agent) scopeHomes(r resolved) []string {
	def, ok := a.anchor(r.row.DefaultHome)
	if ok && slices.Equal(r.homes, a.canonical([]string{def})) {
		return nil
	}
	out := make([]string, 0, len(r.homes))
	for _, home := range r.homes {
		out = append(out, facts.CodexHomeScope+home)
	}
	return out
}

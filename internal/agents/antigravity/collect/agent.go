// Package collect is the Antigravity CLI's passive collector: it reads the files the location table
// names, through safefs only, reduces them at the parse boundary and hands the result to the
// interpreter. It never opens a credential file, a conversation or a transcript.
package collect

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"path/filepath"
	"slices"

	"github.com/volodymyrdovhan/abri/internal/agents/antigravity"
	"github.com/volodymyrdovhan/abri/internal/agents/antigravity/interpret"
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
	DisplayPath(abs string) string
	OwnedByUser(info fs.FileInfo) bool
}

// Agent collects and interprets the Antigravity CLI's configuration.
type Agent struct {
	Anchors Anchors
	// Homes are the .gemini folders the user named; without any, the default is assessed.
	Homes []string
	// CodexHomes are the Codex homes the user named. Their private files are never opened.
	CodexHomes []string
	Observe    func(op safefs.Op, path string)
	Opened     func(path string, info fs.FileInfo)
}

// Name is the agent's name.
func (Agent) Name() string { return facts.AgentAntigravity }

var scanLimitations = []string{
	"Antigravity: only the CLI (agy) is assessed. The app and the IDE keep their own permission settings, which Abri does not read.",
	"Antigravity: Abri reads configuration files only. Command-line flags, approvals given during a session and changes after the scan are not visible.",
	"Antigravity: policy that a business account receives, and managed settings of a device, are not visible.",
	"Antigravity: rules kept with a project or shared between Antigravity products have no published format. Abri says where they may exist and does not read what they allow.",
	"Antigravity: text a rule includes with @ is not followed, and the command policy, servers and hooks that an agent file sets for itself are not worked out.",
}

// identityScheme is the scheme every agent stamps its content identities with.
const identityScheme = 1

// Scan collects, then interprets.
func (a Agent) Scan(_ context.Context, req facts.ScanRequest) (facts.AgentResult, error) {
	r, err := a.resolve(req)
	if err != nil {
		return facts.AgentResult{}, err
	}
	locations := slices.Concat(req.Data.SensitiveLocations, r.row.Credentials)
	c := &collector{agent: a, resolved: r, names: req.Data.CredentialNames, runners: req.Data.PackageRunners, readers: req.Data.FileReaders, sensitive: locations}
	private := protect.Antigravity(append([]string{r.defaultHome, r.realDefaultHome}, r.homes...))
	codex := protect.Codex(a.spellings(protect.Homes(protect.CodexDir, []string{r.userHome, r.realUserHome}, append([]string{req.Env["CODEX_HOME"]}, a.CodexHomes...))))
	known := protect.Matcher(locations, r.userHome, r.realUserHome)
	c.protected = func(path string) bool {
		return private(path) || codex(path) || known(path)
	}
	c.opts = safefs.Options{Observe: a.Observe, Opened: a.Opened, Limits: safefs.Limits{MaxFileBytes: maxFileBytes}, Deny: func(path string, info fs.FileInfo) bool {
		if info.IsDir() {
			return c.protectedDir(path)
		}
		return c.protected(path)
	}}

	launchers := c.launchers(req.Env)
	collected := c.collect()
	for _, p := range append([]string{""}, r.projects...) {
		collected.Credentials = append(collected.Credentials, c.credentials(locations, p)...)
	}
	collected.Sources = c.sources
	if len(launchers) > 0 {
		collected.Present = facts.StatePresent
	}
	scope := facts.AgentScope{Homes: a.scopeHomes(r), Projects: r.projects}
	if collected.Present == facts.StateNotFound {
		return facts.AgentResult{State: collected.Present, Scope: scope}, nil
	}
	res := interpret.Interpret(collected, req.Now, r.row.HostSandbox)
	res.State, res.Scope, res.Launchers = collected.Present, scope, launchers
	// The program is one file that replaces itself, and no file names its version (research G33).
	res.VersionReason = facts.ReasonNoLauncherFound
	if len(launchers) > 0 {
		res.VersionReason = facts.ReasonLauncherUnmapped
	}
	res.IdentityScheme, res.NameList = identityScheme, reduce.NameListFingerprint(req.Data.CredentialNames)
	res.Limitations = append(res.Limitations, scanLimitations...)
	return res, nil
}

type resolved struct {
	row                    antigravity.Table
	platformRoot, userHome string
	// defaultHome is the folder the CLI uses. realUserHome and realDefaultHome are link-free: the path
	// of a file reached through a home that is a link starts with these.
	defaultHome, realUserHome, realDefaultHome string
	homes, projects                            []string
	// given maps a canonical project to the path it was named by.
	given map[string]string
}

func (a Agent) anchor(l antigravity.Location) (string, bool) {
	base, ok := a.Anchors.Anchor(l.Anchor)
	if !ok {
		return "", false
	}
	return filepath.Join(base, filepath.FromSlash(l.Path)), true
}

// resolve selects the homes and canonicalises them and the named projects, from metadata only.
func (a Agent) resolve(req facts.ScanRequest) (resolved, error) {
	row, ok := antigravity.For(a.Anchors.OS())
	if !ok {
		return resolved{}, fmt.Errorf("antigravity: no location table row for %s", a.Anchors.OS())
	}
	def, ok := a.anchor(row.DefaultHome)
	userHome, _ := a.Anchors.Anchor(platform.AnchorHome)
	if !ok || userHome == "" {
		return resolved{}, errors.New("antigravity: no home directory")
	}
	selected := a.Homes
	if len(selected) == 0 {
		selected = []string{def}
	}
	given := map[string]string{}
	for _, p := range req.Projects {
		given[a.canonical(p)[0]] = filepath.Clean(p)
	}
	platformRoot, _ := a.Anchors.Anchor(platform.AnchorRoot)
	return resolved{
		row: row, platformRoot: platformRoot, userHome: userHome, defaultHome: def, given: given,
		realUserHome: a.canonical(userHome)[0], realDefaultHome: a.canonical(def)[0],
		homes: a.canonical(selected...), projects: a.canonical(req.Projects...),
	}, nil
}

// canonical resolves the symbolic links of each path, keeping a path that cannot be resolved as it
// was cleaned, sorted and without repeats.
func (a Agent) canonical(paths ...string) []string {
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

// spellings are paths as given and link-free: a file is named by either.
func (a Agent) spellings(paths []string) []string {
	return slices.Concat(paths, a.canonical(paths...))
}

// Scope returns the canonical homes and projects a scan would assess.
func (a Agent) Scope(req facts.ScanRequest) (homes, projects []string, err error) {
	r, err := a.resolve(req)
	return a.scopeHomes(r), r.projects, err
}

// scopeHomes are the homes that separate one set of snapshots from another. The default home adds
// none, so a scan of it keeps the baseline it had before Abri assessed Antigravity (spec FR-010).
func (a Agent) scopeHomes(r resolved) []string {
	if slices.Equal(r.homes, []string{r.realDefaultHome}) {
		return nil
	}
	var out []string
	for _, home := range r.homes {
		out = append(out, facts.AntigravityHomeScope+home)
	}
	return out
}

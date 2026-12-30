package main

import (
	"io"
	"io/fs"
	"time"

	antigravity "github.com/volodymyrdovhan/abri/internal/agents/antigravity/collect"
	"github.com/volodymyrdovhan/abri/internal/agents/claudecode/collect"
	codex "github.com/volodymyrdovhan/abri/internal/agents/codex/collect"
	"github.com/volodymyrdovhan/abri/internal/app"
	"github.com/volodymyrdovhan/abri/internal/platform"
	"github.com/volodymyrdovhan/abri/internal/platform/darwin"
	"github.com/volodymyrdovhan/abri/internal/reportfile"
	"github.com/volodymyrdovhan/abri/internal/rulepack"
	"github.com/volodymyrdovhan/abri/internal/rules"
	"github.com/volodymyrdovhan/abri/internal/safefs"
)

// deps are the host's inputs; tests replace them.
type deps struct {
	goos       string
	root       string
	home       func() (string, error)
	getwd      func() (string, error)
	now        func() time.Time
	rules      fs.FS
	isTerminal bool
	// stdin, environ and newFetcher serve --check-latest alone: the answer to its question, the
	// variables of the process, of which only the names are looked at, and the registry client.
	stdin      io.Reader
	environ    func() []string
	newFetcher func() app.Fetcher
	// codexHomes are the homes --codex-home names.
	codexHomes []string
	// antigravityHomes are the .gemini folders --antigravity-home names.
	antigravityHomes []string
	// wrapAgent lets tests replace an agent, for example with one that fails.
	wrapAgent func(app.Agent) app.Agent
	// reportHooks and wrapObserve let tests produce timing-sensitive report cases in process: a
	// folder swapped after pinning, a write that fails part-way, a file replaced between the
	// check and the open. Both are nil in production.
	reportHooks reportfile.Hooks
	// stateHooks do the same for the state directory: a failing step, an owner the simulated user
	// does not match, a folder swapped after creation.
	stateHooks  reportfile.DirHooks
	wrapObserve func(func(safefs.Op, string)) func(safefs.Op, string)
	// prepared lets tests hand every scan one already loaded and compiled rule pack. Nil in
	// production.
	prepared func(fs.FS) (app.RuleSource, compiler, bool)
}

// compiler is app.Scanner's Compile: nil means the scanner compiles the pack itself.
type compiler = func(rules.PackDefinition) (*rules.Engine, error)

// access is what the scan tells the report writer about its file accesses (spec FR-412).
type access struct {
	observe func(op safefs.Op, path string)
	opened  func(path string, info fs.FileInfo)
}

// hostPlatform is what the application and every agent need from a platform.
type hostPlatform interface {
	app.Platform
	collect.Anchors
}

// host is one operating system Abri runs on.
type host struct {
	platform func(root, home, named string, opt safefs.Options) hostPlatform
	// rules, when set, adapts the rule pack to the system.
	rules func(app.RuleSource) app.RuleSource
}

// hosts are the supported systems by GOOS.
var hosts = map[string]host{
	"darwin": {platform: func(root, home, named string, opt safefs.Options) hostPlatform {
		return darwin.New(root, home).WithNamedHome(named).WithSafefs(opt)
	}},
}

// wire picks the host platform by GOOS and registers the agents.
func (d deps) wire(home string, a access) (app.Platform, []app.Agent, bool) {
	h, ok := hosts[d.goos]
	if !ok {
		return nil, nil, false
	}
	// Canonical paths carry the names on disk, so the home must too, or nothing is below it.
	p := h.platform(d.root, safefs.OnDisk(home, a.observe), home, safefs.Options{Observe: a.observe, Opened: a.opened})
	var agent app.Agent = collect.Agent{Anchors: p, CodexHomes: d.codexHomes, AntigravityHomes: d.antigravityHomes, Observe: a.observe, Opened: a.opened}
	if d.wrapAgent != nil {
		agent = d.wrapAgent(agent)
	}
	codexAgent := codex.Agent{Anchors: p, Homes: d.codexHomes, AntigravityHomes: d.antigravityHomes, Observe: a.observe, Opened: a.opened}
	antigravityAgent := antigravity.Agent{Anchors: p, Homes: d.antigravityHomes, CodexHomes: d.codexHomes, Observe: a.observe, Opened: a.opened}
	return p, []app.Agent{agent, codexAgent, antigravityAgent}, true
}

func (d deps) ruleSource() (app.RuleSource, compiler) {
	var source app.RuleSource = rulepack.Loader{FS: d.rules}
	// A system that adapts the pack needs its own compile, so it takes no prepared one.
	if h := hosts[d.goos]; h.rules != nil {
		return h.rules(source), nil
	}
	if d.prepared != nil {
		if prepared, compile, ok := d.prepared(d.rules); ok {
			return prepared, compile
		}
	}
	return source, nil
}

// stateDir is the override when there is one, else the platform's user state directory. It reads
// no file.
func (d deps) stateDir(override, home string) (string, bool) {
	if override != "" {
		return override, true
	}
	h, ok := hosts[d.goos]
	if !ok {
		return "", false
	}
	return h.platform(d.root, home, home, safefs.Options{}).Anchor(platform.AnchorUserState)
}

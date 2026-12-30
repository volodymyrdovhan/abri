package codex

import (
	"slices"

	"github.com/volodymyrdovhan/abri/internal/facts"
)

// Uses are the launch commands of MCP servers and hooks, in every configuration file that was
// read, that name a package runner (spec v0.1-12). Codex layers one file over another, so what an
// entry of one name sets anywhere, and what shell_environment_policy sets anywhere, counts for
// every use of that home.
func Uses(c Collected) []facts.PackageUse {
	var out []facts.PackageUse
	for _, h := range c.Homes {
		out = append(out, homeUses(h)...)
	}
	return out
}

type uses struct {
	servers []Server
	hooks   []Hook
	env     []string
	unread  bool
}

func (u *uses) document(d Document) {
	u.unread = u.unread || !d.Readable()
	u.servers = append(u.servers, d.Extensions.Servers...)
	u.hooks = append(u.hooks, d.Extensions.Hooks...)
	u.env = append(u.env, d.Extensions.EnvNames...)
}

func (u *uses) hookFiles(files []HookFile) {
	for _, f := range files {
		u.hooks = append(u.hooks, f.Hooks...)
	}
}

func homeUses(h Home) []facts.PackageUse {
	var u uses
	u.document(h.User)
	u.hookFiles(h.HookFiles)
	projects := slices.Clone(h.Projects)
	for _, p := range h.Profiles {
		u.document(p.Document)
		projects = append(projects, p.Projects...)
	}
	for _, p := range projects {
		for _, f := range p.Folders {
			u.document(f.Config)
			u.hookFiles(f.HookFiles)
		}
	}
	for _, p := range h.Plugins {
		u.servers = append(u.servers, p.Servers...)
		u.hookFiles(p.HookFiles)
	}
	return u.list()
}

func (u *uses) list() []facts.PackageUse {
	env, cwd, words := map[string][]string{}, map[string]bool{}, map[string][]string{}
	for _, s := range u.servers {
		env[s.Name] = append(env[s.Name], s.EnvNames...)
		cwd[s.Name] = cwd[s.Name] || s.WorkingDirectory
		words[s.Name] = append(words[s.Name], s.ArgWords...)
	}
	var out []facts.PackageUse
	add := func(use facts.PackageUse, names []string) {
		use.EnvNames = slices.Concat(u.env, names)
		use.UnreadEnvironment = u.unread
		out = append(out, use)
	}
	for _, s := range u.servers {
		if s.Use == nil {
			continue
		}
		use := *s.Use
		use.WorkingDirectory = cwd[s.Name]
		// Arguments another file gives the same server may replace these, so they hold names back.
		if len(words[s.Name]) > 0 {
			use.Lookup = false
			use.Words = slices.Concat(use.Words, words[s.Name], []string{use.Reference})
		}
		add(use, env[s.Name])
	}
	for _, h := range u.hooks {
		if h.Use != nil {
			add(*h.Use, nil)
		}
	}
	return out
}

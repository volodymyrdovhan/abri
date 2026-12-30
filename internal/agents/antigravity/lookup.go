package antigravity

import "github.com/volodymyrdovhan/abri/internal/facts"

// Uses are the launch commands of MCP servers and hooks, in every file that was read, that name a
// package runner (spec v0.1-12).
func Uses(c Collected) []facts.PackageUse {
	var out []facts.PackageUse
	folder := func(f Folder) {
		folders := []Folder{f}
		for _, p := range f.Plugins {
			folders = append(folders, p.Folder)
		}
		for _, f := range folders {
			unread := f.Servers.Source.State == facts.StateUnknown
			for _, s := range f.Servers.Servers {
				if s.Use != nil {
					use := *s.Use
					use.EnvNames, use.WorkingDirectory, use.UnreadEnvironment = s.EnvNames, s.WorkingDirectory, unread || s.Invalid
					out = append(out, use)
				}
			}
			for _, h := range f.Hooks.Hooks {
				if h.Use != nil {
					out = append(out, *h.Use)
				}
			}
		}
	}
	for _, h := range c.Homes {
		folder(h.Shared)
		for _, p := range h.Projects {
			for _, f := range p.Folders {
				folder(f)
			}
		}
	}
	return out
}

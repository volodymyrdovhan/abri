package collect

import (
	"errors"
	"io/fs"
	"path/filepath"
	"strings"

	"github.com/volodymyrdovhan/abri/internal/agents/claudecode"
	"github.com/volodymyrdovhan/abri/internal/agents/protect"
	"github.com/volodymyrdovhan/abri/internal/facts"
	"github.com/volodymyrdovhan/abri/internal/safefs"
)

// sensitivePaths are the metadata-only paths the credential-location check may lstat: every
// location and each directory above it, below the anchor (spec FR-224). Registering them is what
// allows the lstat, and nothing else: they are never opened, listed or read.
func sensitivePaths(specs []facts.SensitiveLocation, userHome string, projects []namedProject) []string {
	var out []string
	add := func(base, anchor string) {
		for _, spec := range specs {
			if spec.Anchor != anchor {
				continue
			}
			cur := base
			for _, part := range strings.Split(spec.Path, "/") {
				cur = filepath.Join(cur, part)
				out = append(out, cur)
			}
		}
	}
	if userHome != "" {
		add(userHome, protect.Home)
	}
	for _, p := range projects {
		add(p.canonical, protect.Project)
	}
	return out
}

// checkSensitive reports each location of one anchor from metadata only: whether it exists,
// whether it is reached through a link, and whether the user's permission bits allow reading it.
// It walks the path component by component with lstat and stops at the first link or missing
// component; it opens nothing, lists nothing and follows nothing (spec FR-224, SC-205).
//
// Permission bits that grant access make the location readable. Bits that deny make it unknown
// (acl-not-read), because an access control list could still grant access, which Abri does not
// read. A parent that is not searchable is the same case. A swap of a parent between two lstat
// calls is a stated limitation: it can only make metadata of another path describe this one.
func (c *collector) checkSensitive(base string, anchor string, specs []facts.SensitiveLocation) []claudecode.Sensitive {
	if base == "" {
		return nil
	}
	var out []claudecode.Sensitive
	for _, spec := range specs {
		if spec.Anchor != anchor {
			continue
		}
		abs := filepath.Join(base, filepath.FromSlash(spec.Path))
		item := c.walkSensitive(base, spec)
		item.Category, item.Label, item.Abs, item.Path = spec.Category, spec.Label, abs, c.anchors.DisplayPath(abs)
		src := facts.Source{
			ID: facts.ShortID(facts.RoleSensitive, item.Path), Path: item.Path, Scope: sensitiveScope(anchor),
			Role: facts.RoleSensitive, State: item.State, Reason: item.Reason,
		}
		c.sources = append(c.sources, src)
		item.Source = src.ID
		out = append(out, item)
	}
	return out
}

func sensitiveScope(anchor string) string {
	if anchor == protect.Project {
		return facts.ScopeProject
	}
	return facts.ScopeUser
}

// walkSensitive checks one location.
func (c *collector) walkSensitive(base string, spec facts.SensitiveLocation) claudecode.Sensitive {
	parts := strings.Split(spec.Path, "/")
	cur := base
	searchable := true
	for i, part := range parts {
		cur = filepath.Join(cur, part)
		info, err := c.fs.Lstat(cur)
		if err != nil {
			if errors.Is(err, safefs.ErrNotFound) {
				return claudecode.Sensitive{State: facts.StateNotFound}
			}
			_, reason := stateFor(err)
			return claudecode.Sensitive{State: facts.StateUnknown, Reason: reason}
		}
		last := i == len(parts)-1
		if info.Mode()&fs.ModeSymlink != 0 {
			// Never followed: the target is not known, so neither is its readability.
			if last {
				return claudecode.Sensitive{State: facts.StatePresent, Link: true, Readable: claudecode.ReadableUnknown, Reason: facts.ReasonSensitiveLinkNotFollowed}
			}
			return claudecode.Sensitive{State: facts.StateUnknown, Link: true, Reason: facts.ReasonSensitiveLinkNotFollowed}
		}
		read, search := c.anchors.UserAccess(info)
		if last {
			// A directory is entered by name, so it needs search permission; a file needs read.
			ok := searchable && ((spec.Kind == "dir" && search) || (spec.Kind != "dir" && read))
			if ok {
				return claudecode.Sensitive{State: facts.StatePresent, Readable: claudecode.ReadableYes}
			}
			return claudecode.Sensitive{State: facts.StatePresent, Readable: claudecode.ReadableUnknown, Reason: facts.ReasonACLNotRead}
		}
		if !info.IsDir() {
			return claudecode.Sensitive{State: facts.StateNotFound}
		}
		searchable = searchable && search
	}
	return claudecode.Sensitive{State: facts.StateNotFound}
}

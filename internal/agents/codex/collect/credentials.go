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

// credentials checks the rule pack's credential locations from metadata only, component by
// component, without following a link: below the user's home when project is empty, else below
// the project (ADR 0007).
func (c *collector) credentials(specs []facts.SensitiveLocation, project string) []codex.Credential {
	anchor, base, shown := "home", c.userHome, ""
	if project != "" {
		anchor, base, shown = "project", project, c.agent.Anchors.DisplayPath(project)
	}
	found := map[string]codex.Credential{}
	for _, spec := range specs {
		if spec.Anchor != anchor || base == "" {
			continue
		}
		state := c.exists(base, spec.Path)
		have, ok := found[spec.Category]
		if !ok {
			have = codex.Credential{Category: spec.Category, Label: spec.Label, Project: shown, Exists: facts.StateNotFound}
		}
		// Present wins over unknown, which wins over absent.
		if state == facts.StatePresent || (state == facts.StateUnknown && have.Exists != facts.StatePresent) {
			have.Exists = state
		}
		found[spec.Category] = have
	}
	var out []codex.Credential
	for _, cred := range found {
		out = append(out, cred)
	}
	slices.SortFunc(out, func(a, b codex.Credential) int { return strings.Compare(a.Category, b.Category) })
	return out
}

func (c *collector) exists(base, rel string) facts.State {
	cur := base
	parts := strings.Split(rel, "/")
	for i, part := range parts {
		cur = filepath.Join(cur, part)
		info, err := c.lstat(cur)
		switch {
		case errors.Is(err, safefs.ErrNotFound):
			return facts.StateNotFound
		case err != nil:
			return facts.StateUnknown
		case i < len(parts)-1 && !info.IsDir():
			// A link or a file where a folder belongs: what lies beyond is not followed.
			return facts.StateUnknown
		}
	}
	return facts.StatePresent
}

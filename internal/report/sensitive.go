package report

import (
	"slices"
	"strings"

	"github.com/volodymyrdovhan/abri/internal/facts"
)

// Key of a credential location that was not found; the terminal leaves it out of a finding's
// sources, because an absent file contributes nothing a person could act on. The scan keeps it.
const keyNotFound = "not found"

// credentialLocations lists what Abri found at the fixed credential locations: whether each
// exists and whether the user can read it. Nothing about the content is known or printed
// (spec FR-226b). Locations that do not exist are only counted.
func credentialLocations(p func(string, ...any), s facts.Scan) {
	var found []facts.Source
	checked, absent := 0, 0
	for _, src := range s.Sources {
		if src.Role != facts.RoleSensitive {
			continue
		}
		checked++
		if src.State == facts.StateNotFound {
			absent++
			continue
		}
		found = append(found, src)
	}
	if checked == 0 {
		return
	}
	slices.SortFunc(found, func(a, b facts.Source) int { return strings.Compare(a.Path, b.Path) })
	p("")
	p("Credential locations (only whether each exists and who may read it; nothing is opened)")
	for _, src := range found {
		p("  %-8s %s%s", locationWord(src), Escape(src.Path), locationDetail(src))
	}
	p("  not found: %d of %d locations checked", absent, checked)
}

func locationWord(src facts.Source) string {
	switch {
	case src.State == facts.StateUnknown:
		return "unknown"
	case src.Reason == facts.ReasonSensitiveLinkNotFollowed:
		return "link"
	default:
		return "found"
	}
}

func locationDetail(src facts.Source) string {
	switch {
	case src.State == facts.StateUnknown:
		return " (" + reason(src.Reason) + ")"
	case src.Reason == facts.ReasonSensitiveLinkNotFollowed, src.Reason == facts.ReasonACLNotRead:
		return " (" + reason(src.Reason) + ")"
	default:
		return " (you can read it)"
	}
}

// waitingDirectories lists the additional folders a project's shared file names that wait for the
// folder to be trusted, from the interactive contexts of the project.
func waitingDirectories(s facts.Scan, contexts map[string]facts.Context, project string) []string {
	var out []string
	for _, f := range s.Facts {
		c := contexts[f.Context]
		if f.Kind != facts.KindDirectoryAdditional || c.Project != project || c.Session != facts.SessionInteractive || attr(f, "applies") != "waiting-for-trust" {
			continue
		}
		text := attr(f, "path") + " in " + attr(f, "source")
		if !slices.Contains(out, text) {
			out = append(out, text)
		}
	}
	return out
}

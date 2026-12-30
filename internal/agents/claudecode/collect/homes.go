package collect

import (
	"path/filepath"
	"slices"

	"github.com/volodymyrdovhan/abri/internal/facts"
)

// homeChoice is the outcome of home selection (FR-001, FR-035).
type homeChoice struct {
	selected   []string
	candidates []string
}

// chooseHomes selects the homes Claude Code would use: the --config-dir homes when given,
// otherwise CLAUDE_CONFIG_DIR, otherwise ~/.claude. The other candidates are listed, not read.
func chooseHomes(configDirs []string, fromEnv, defaultHome string) homeChoice {
	if filepath.IsAbs(fromEnv) {
		fromEnv = filepath.Clean(fromEnv)
	} else {
		fromEnv = ""
	}
	var c homeChoice
	switch {
	case len(configDirs) > 0:
		for _, d := range configDirs {
			if filepath.IsAbs(d) && !slices.Contains(c.selected, filepath.Clean(d)) {
				c.selected = append(c.selected, filepath.Clean(d))
			}
		}
	case fromEnv != "":
		c.selected = []string{fromEnv}
	default:
		c.selected = []string{defaultHome}
	}
	for _, cand := range []string{defaultHome, fromEnv} {
		if cand != "" && !slices.Contains(c.selected, cand) && !slices.Contains(c.candidates, cand) {
			c.candidates = append(c.candidates, cand)
		}
	}
	return c
}

// Limitations about homes (spec FR-108).
const (
	limitRedirectUnresolved = "Settings in %s name another configuration home that Abri cannot resolve, so Claude Code may use a home Abri did not assess."
	limitRedirect           = "Settings in %s name another configuration home, %s; Claude Code may use it. Abri did not read it; run abri scan --config-dir with that path to assess it."
)

// listedHome is a scope entry.
func listedHome(display string, assessed bool, note facts.HomeNote) facts.Home {
	return facts.Home{Path: display, Assessed: assessed, Note: note}
}

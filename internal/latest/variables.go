package latest

import (
	"slices"
	"strings"

	"github.com/volodymyrdovhan/abri/internal/facts"
)

// pypiVariables set an index or the place of a configuration file for pip or uv.
var pypiVariables = []string{
	"PIP_INDEX_URL", "PIP_EXTRA_INDEX_URL", "PIP_CONFIG_FILE", "PIP_NO_INDEX", "PIP_FIND_LINKS",
	"UV_INDEX", "UV_DEFAULT_INDEX", "UV_INDEX_URL", "UV_EXTRA_INDEX_URL", "UV_FIND_LINKS", "UV_CONFIG_FILE", "UV_NO_INDEX",
	// These move the files pip and uv read.
	"XDG_CONFIG_HOME", "XDG_CONFIG_DIRS", "XDG_DATA_HOME", "XDG_DATA_DIRS",
}

// variable holds back what a variable of this name could change. Only its name is looked at, and
// letter case is ignored.
func (h *Holds) variable(name string) {
	upper := strings.ToUpper(name)
	switch {
	case strings.HasPrefix(upper, "NPM_CONFIG_"):
		key := strings.TrimPrefix(upper, "NPM_CONFIG_")
		switch {
		case strings.HasSuffix(key, "REGISTRY"), key == "USERCONFIG", key == "GLOBALCONFIG", key == "PREFIX":
			h.HoldNPM(facts.HeldEnvironment)
		case slices.ContainsFunc([]string{"AUTH", "TOKEN", "PASSWORD", "USERNAME", "CERTFILE", "KEYFILE"}, func(w string) bool { return strings.Contains(key, w) }):
			h.HoldScoped(facts.HeldCredentials)
		}
	case slices.Contains(pypiVariables, upper), strings.HasPrefix(upper, "UV_INDEX_") && upper != "UV_INDEX_STRATEGY":
		h.HoldPyPI(facts.HeldEnvironment)
	}
}

// location says a variable moves where a tool looks for its files, for one entry or settings block.
func location(name string) bool {
	upper := strings.ToUpper(name)
	return upper == "HOME" || upper == "PREFIX" || upper == "VIRTUAL_ENV" || strings.HasPrefix(upper, "XDG_")
}

// of is why a name is held by the computer's configuration, or "".
func (h Holds) of(p Package) facts.LatestReason {
	switch p.Registry {
	case facts.RegistryPyPI:
		return h.PyPI
	case facts.RegistryNPM:
		if h.NPM != "" {
			return h.NPM
		}
		if scope, _, scoped := strings.Cut(p.Name, "/"); scoped {
			if r := h.Scopes[scope]; r != "" {
				return r
			}
			return h.Scoped
		}
	}
	return ""
}

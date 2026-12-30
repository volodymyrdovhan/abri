// Package snapshot is the owner-only store of past scans (spec FR-501 to FR-506, FR-521). It reads
// and writes the state directory through internal/reportfile's pinned folders, and holds the
// content identities that never reach a report.
package snapshot

import (
	"slices"
	"strconv"
	"strings"

	"github.com/volodymyrdovhan/abri/internal/facts"
)

// scopeScheme versions the scope key; a change would put every scan in a new scope.
const scopeScheme = "scope-1"

// ScopeKey names the set of configuration homes and projects a scan assessed. Snapshots are
// compared only within one key. The input is the canonical paths the scan resolved; each list is
// sorted and compacted first, so the key does not depend on the order, repeats or spelling of the
// flags that selected them, and a path used as a home is not the same scope as the same path used
// as a project. The key is a short hash: no path can be read from the directory name (spec
// FR-502).
func ScopeKey(homes, projects []string) string {
	h, p := normalised(homes), normalised(projects)
	parts := make([]string, 0, len(h)+len(p)+3)
	parts = append(parts, scopeScheme, strconv.Itoa(len(h)))
	parts = append(parts, h...)
	parts = append(parts, strconv.Itoa(len(p)))
	parts = append(parts, p...)
	return facts.ShortID(parts...)
}

// Unlabelled drops the labelled homes, and says whether there were any: what is left is the scope
// of the same Claude Code homes and projects, which has the baselines of earlier scans.
func Unlabelled(homes []string) (rest []string, labelled bool) {
	rest = slices.DeleteFunc(slices.Clone(homes), func(h string) bool {
		return strings.HasPrefix(h, facts.CodexHomeScope) || strings.HasPrefix(h, facts.AntigravityHomeScope)
	})
	return rest, len(rest) != len(homes)
}

func normalised(paths []string) []string {
	out := slices.Clone(paths)
	slices.Sort(out)
	return slices.Compact(out)
}

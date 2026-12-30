package collect

import (
	"github.com/volodymyrdovhan/abri/internal/agents/claudecode"
	"github.com/volodymyrdovhan/abri/internal/agents/hidden"
)

// The scan is shared with the other agents (internal/agents/hidden); these are the names this
// package uses for it.
const maxOccurrences = hidden.Max

var (
	scanCodePoints = hidden.Scan
	withEscapes    = hidden.Add
	hiddenClass    = hidden.Class
)

// frontmatterEscapes finds the hidden characters the front matter of a file spells as YAML
// escapes.
func frontmatterEscapes(data []byte) []claudecode.Occurrence {
	block, _, found, reason := splitFrontmatter(data)
	if !found || reason != "" {
		return nil
	}
	return hidden.Escapes(block, maxFrontmatterDepth)
}

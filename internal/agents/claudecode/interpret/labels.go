package interpret

import (
	"fmt"
	"unicode/utf8"

	"github.com/volodymyrdovhan/abri/internal/facts"
)

// maxLabelPart is how many bytes of an inspected name a label keeps, so a hostile key cannot make a
// finding's item list unreadable.
const maxLabelPart = 60

// clip shortens an inspected name at a character boundary.
func clip(s string) string {
	if len(s) <= maxLabelPart {
		return s
	}
	n := maxLabelPart
	for n > 0 && !utf8.RuneStart(s[n]) {
		n--
	}
	return s[:n] + "..."
}

// hookLabel names a hook in plain words: its event, its position among that event's hooks in the
// same source and, where the collector kept it, its matcher. The matcher is already reduced to the
// known tool names (safeHookMatcher), so "unknown" means it is not shown. Nothing else of the hook
// reaches the label: no command, URL or header (spec FR-617).
func hookLabel(event string, position, of int, matcher string) string {
	label := fmt.Sprintf("%s hook %d of %d", clip(event), position, of)
	switch matcher {
	case "":
		return label
	case "unknown":
		return label + ", matcher not shown"
	}
	return label + ", matcher " + matcher
}

// itemLabel names the fact an item of a grouped finding stands for: a hook by its own label, an MCP
// server by its name.
func itemLabel(f facts.Fact) string {
	if label, _ := f.Attrs["label"].(string); label != "" {
		return label
	}
	if name, _ := f.Attrs["name"].(string); name != "" && f.Kind == facts.KindMCPServer {
		return "MCP server " + clip(name)
	}
	return clip(f.Subject)
}

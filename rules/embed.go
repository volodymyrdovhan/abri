// Package rules embeds Abri's rule pack: the rule files, the pack version and the data lists
// they rely on. internal/rulepack reads it; the only code here lists the shipped rule IDs.
package rules

import (
	"embed"
	"io/fs"
	"path"
	"strings"
)

// Files is the rule pack as shipped inside the binary.
//
//go:embed VERSION claude-code/*.yaml codex/*.yaml antigravity/*.yaml data/*.yaml
var Files embed.FS

// IDs lists the ID of every shipped rule, which is also the name of its file.
func IDs() []string {
	// Glob fails only on a malformed pattern.
	files, _ := fs.Glob(Files, "*/[AC][CGX]-*.yaml")
	ids := make([]string, len(files))
	for i, f := range files {
		ids[i] = strings.TrimSuffix(path.Base(f), ".yaml")
	}
	return ids
}

package collect

import (
	"bytes"
	"encoding/json"
	"path/filepath"
	"slices"
	"strings"

	"github.com/volodymyrdovhan/abri/internal/agents/claudecode"
)

// reduceEnv turns an env block into names and value forms at the parse boundary and drops every
// value (FR-020, spec FR-107). The one exception is CLAUDE_CONFIG_DIR in user settings: its
// value is a path, kept only when absolute, for the redirect report (FR-108).
func reduceEnv(env map[string]json.RawMessage, credentialNames []string, keepConfigDir bool) ([]claudecode.EnvEntry, string, bool) {
	entries := make([]claudecode.EnvEntry, 0, len(env))
	configDir, configDirSet := "", false
	for name, raw := range env {
		var value string
		isString := json.Unmarshal(raw, &value) == nil
		form, variable := valueForm(value)
		if !isString {
			form = formOf(raw, value, false)
		}
		entries = append(entries, claudecode.EnvEntry{
			Name:            name,
			Form:            form,
			CredentialNamed: credentialNamed(normalise(name), credentialNames) || credentialNamed(variable, credentialNames) || hasCredentialReference(value, credentialNames),
		})
		if keepConfigDir && name == claudecode.ConfigDirVariable {
			configDirSet = true
			if isString && filepath.IsAbs(value) {
				configDir = filepath.Clean(value)
			}
		}
	}
	slices.SortFunc(entries, func(a, b claudecode.EnvEntry) int { return strings.Compare(a.Name, b.Name) })
	return entries, configDir, configDirSet
}

// formOf classifies a value without keeping it. Settings env values are not expanded by Claude
// Code (spec S9), so a reference here is a placeholder, not a secret.
func formOf(raw json.RawMessage, value string, isString bool) string {
	switch {
	case !isString && string(raw) == "null":
		return claudecode.FormEmpty
	case !isString:
		return claudecode.FormLiteral
	case value == "":
		return claudecode.FormEmpty
	default:
		form, _ := valueForm(value)
		return form
	}
}

// updateFlags returns, in the order of names, the update-control variables of an env block whose
// value is exactly 1, as a string or a number. Nothing else of those values is kept (spec FR-211).
func updateFlags(env map[string]json.RawMessage, names []string) []string {
	var flags []string
	for _, name := range names {
		raw, ok := env[name]
		if !ok {
			continue
		}
		var text string
		if json.Unmarshal(raw, &text) == nil && text == "1" || string(bytes.TrimSpace(raw)) == "1" {
			flags = append(flags, name)
		}
	}
	return flags
}

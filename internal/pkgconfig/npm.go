package pkgconfig

import (
	"bytes"
	"slices"
	"strings"

	"github.com/volodymyrdovhan/abri/internal/facts"
	"github.com/volodymyrdovhan/abri/internal/latest"
)

// Public registry addresses, with and without the final slash.
var (
	publicNPM  = [][]byte{[]byte("https://registry.npmjs.org/"), []byte("https://registry.npmjs.org")}
	publicPyPI = [][]byte{[]byte("https://pypi.org/simple"), []byte("https://pypi.org/simple/")}
)

func isPublic(public [][]byte, value []byte) bool {
	return slices.ContainsFunc(public, func(p []byte) bool { return bytes.Equal(p, value) })
}

// lines splits a file at any line end, and drops a byte order mark.
func lines(data []byte) [][]byte {
	data = bytes.TrimPrefix(data, []byte("\ufeff"))
	return bytes.FieldsFunc(data, func(r rune) bool { return r == '\n' || r == '\r' })
}

// credentialKeys are the settings that sign a request.
var credentialKeys = []string{"_authtoken", "_auth", "_password", "username", "certfile", "keyfile"}

// parseNPMRC looks for the keys that change where npm fetches from. A section does not hide a key.
// Only key names are copied out of data; values are compared where they are.
func parseNPMRC(data []byte, h *latest.Holds) {
	if bytes.IndexByte(data, 0) >= 0 {
		h.HoldNPM(facts.HeldUnreadableConfig)
		return
	}
	for _, line := range lines(data) {
		line = bytes.TrimSpace(line)
		if len(line) == 0 || line[0] == ';' || line[0] == '#' || line[0] == '[' {
			continue
		}
		rawKey, rawValue, hasValue := bytes.Cut(line, []byte("="))
		key := strings.TrimSuffix(string(unquote(bytes.TrimSpace(rawKey))), "[]")
		var value []byte
		if hasValue {
			value = npmValue(rawValue)
		}
		lower := strings.ToLower(key)
		switch {
		// A key written with a variable or an escape could be any key.
		case strings.Contains(key, "${") || strings.ContainsRune(key, '\\'):
			h.HoldNPM(facts.HeldUnreadableConfig)
		case lower == "registry":
			if !isPublic(publicNPM, value) {
				h.HoldNPM(facts.HeldCustomSource)
			}
		case strings.HasPrefix(lower, "@") && strings.HasSuffix(lower, ":registry"):
			if !isPublic(publicNPM, value) {
				h.HoldScope(strings.TrimSuffix(lower, ":registry"), facts.HeldCustomSource)
			}
		case lower == "userconfig", lower == "globalconfig", lower == "prefix":
			// These move npm's other configuration files to places that are not read.
			h.HoldNPM(facts.HeldCustomSource)
		case strings.HasPrefix(lower, "//registry.npmjs.org"):
			if i := strings.LastIndexByte(lower, ':'); i >= 0 && slices.Contains(credentialKeys, lower[i+1:]) {
				h.HoldScoped(facts.HeldCredentials)
			}
		case slices.Contains(credentialKeys, lower):
			h.HoldScoped(facts.HeldCredentials)
		}
	}
}

// npmValue is a value as npm reads a simple one: quotes around it removed, or else a comment that
// follows it.
func npmValue(raw []byte) []byte {
	v := bytes.TrimSpace(raw)
	if u := unquote(v); len(u) != len(v) {
		return u
	}
	if i := bytes.IndexAny(v, ";#"); i >= 0 {
		v = bytes.TrimSpace(v[:i])
	}
	return v
}

func unquote(v []byte) []byte {
	if len(v) >= 2 && (v[0] == '"' || v[0] == '\'') && v[len(v)-1] == v[0] {
		return v[1 : len(v)-1]
	}
	return v
}

package pkgconfig

import (
	"bytes"
	"strings"

	"github.com/volodymyrdovhan/abri/internal/facts"
	"github.com/volodymyrdovhan/abri/internal/latest"
)

// parsePip looks for the settings that change where pip fetches from, in any section. A value may
// go on over indented lines. Only key names are copied out of data.
func parsePip(data []byte, h *latest.Holds) {
	if bytes.IndexByte(data, 0) >= 0 {
		h.HoldPyPI(facts.HeldUnreadableConfig)
		return
	}
	// key is the setting an indented line continues.
	key := ""
	check := func(value []byte) {
		for _, word := range bytes.Fields(value) {
			if word[0] == '#' || word[0] == ';' {
				return
			}
			if key != "find-links" && isPublic(publicPyPI, word) {
				continue
			}
			h.HoldPyPI(facts.HeldCustomSource)
		}
	}
	for _, line := range lines(data) {
		text := bytes.TrimSpace(line)
		if len(text) == 0 || text[0] == '#' || text[0] == ';' {
			continue
		}
		if text[0] == '[' {
			key = ""
			continue
		}
		name, value := "", []byte(nil)
		if i := bytes.IndexAny(text, "=:"); i >= 0 {
			name = strings.ReplaceAll(strings.ToLower(strings.TrimLeft(string(bytes.TrimSpace(text[:i])), "-")), "_", "-")
			value = text[i+1:]
		}
		indented := line[0] == ' ' || line[0] == '\t'
		switch name {
		case "index-url", "extra-index-url", "find-links":
			key = name
			check(value)
		case "no-index":
			key = ""
			h.HoldPyPI(facts.HeldCustomSource)
		default:
			switch {
			case indented && key != "":
				check(text)
			case !indented:
				key = ""
			}
		}
	}
}

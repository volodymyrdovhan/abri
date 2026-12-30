// Package report renders a scan. It is the only package that writes to the terminal, and the only
// place inspected strings are escaped for output (FR-019, research R22).
package report

import (
	"fmt"
	"strings"
	"unicode/utf8"
)

// Escape makes a string safe for a terminal: every control, invisible and bidirectional
// character of research R11 becomes a visible escape, as does every invalid UTF-8 byte; a
// backslash is doubled so an escape can never be forged.
func Escape(s string) string {
	var b strings.Builder
	for i := 0; i < len(s); {
		r, size := utf8.DecodeRuneInString(s[i:])
		switch {
		case r == utf8.RuneError && size == 1:
			fmt.Fprintf(&b, `\x%02x`, s[i])
		case r == '\\':
			b.WriteString(`\\`)
		case hidden(r) && r < 0x80:
			fmt.Fprintf(&b, `\x%02x`, r)
		case hidden(r) && r <= 0xffff:
			fmt.Fprintf(&b, `\u%04x`, r)
		case hidden(r):
			fmt.Fprintf(&b, `\U%08x`, r)
		default:
			b.WriteRune(r)
		}
		i += size
	}
	return b.String()
}

// hidden is the character class of research R11, plus tab and newline (in a one-line terminal
// field both would let inspected text forge layout), the Arabic letter mark U+061C (a
// bidirectional control that class omits) and the line and paragraph separators U+2028, U+2029.
func hidden(r rune) bool {
	switch {
	case r < 0x20, r == 0x7f, r >= 0x80 && r <= 0x9f:
		return true
	case r >= 0x200b && r <= 0x200f, r == 0x2060, r == 0xfeff:
		return true
	case r == 0x061c, r == 0x2028, r == 0x2029:
		return true
	case r >= 0x202a && r <= 0x202e, r >= 0x2066 && r <= 0x2069:
		return true
	case r >= 0xe0000 && r <= 0xe007f:
		return true
	}
	return false
}

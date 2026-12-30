// Package hidden finds hidden and direction-changing characters in instruction text. Every agent
// uses it. It does no I/O.
package hidden

import (
	"fmt"
	"slices"
	"strconv"
	"strings"
	"unicode/utf8"

	"go.yaml.in/yaml/v3"
)

// Occurrence is one hidden character: its code point (zero for invalid encoding), class and
// position. Definite is false when the character is a joiner or mark whose context is not
// recognised, which is unknown and never benign.
type Occurrence struct {
	CodePoint    rune
	Class        string
	Line, Column int
	Definite     bool
}

// ClassCount is the exact number of definite or unknown occurrences of one class.
type ClassCount struct {
	Class    string
	Definite bool
	N        int
}

// Occurrence classes (spec FR-3C09).
const (
	ClassControl         = "control"
	ClassDelete          = "delete"
	ClassC1              = "c1-control"
	ClassBidi            = "bidirectional"
	ClassZeroWidth       = "zero-width"
	ClassWordJoiner      = "word-joiner"
	ClassByteOrderMark   = "byte-order-mark"
	ClassTag             = "tag"
	ClassJoiner          = "joiner"
	ClassDirectionalMark = "directional-mark"
	ClassInvalidEncoding = "invalid-encoding"
)

// Max is how many occurrences of a file are kept in order; the totals stay exact
// (spec FR-3C09).
const Max = 20

// zwjSequences are the emoji sequences with a zero-width joiner that the scanner recognises as
// ordinary use: the code points before and after one U+200D. They are the exact RGI_Emoji_ZWJ_Sequence
// entries "man technologist" and "woman technologist" of Unicode 15.1 emoji-zwj-sequences.txt
// (research S56). Anything else, including the skin-tone variants, is not recognised, and a broad
// block range is never treated as an emoji test.
var zwjSequences = []struct{ before, after rune }{
	{0x1F468, 0x1F4BB},
	{0x1F469, 0x1F4BB},
}

// Class classifies one code point. definite is false for a joiner or mark whose context is
// decided separately: unknown, never benign. ok is false for an ordinary character.
func Class(r rune) (class string, definite, ok bool) {
	switch {
	case r == '\t' || r == '\n':
		return "", false, false
	case r < 0x20:
		return ClassControl, true, true
	case r == 0x7F:
		return ClassDelete, true, true
	case r >= 0x80 && r <= 0x9F:
		return ClassC1, true, true
	case r >= 0x202A && r <= 0x202E, r >= 0x2066 && r <= 0x2069:
		return ClassBidi, true, true
	case r == 0x200B:
		return ClassZeroWidth, true, true
	case r == 0x200C, r == 0x200D:
		return ClassJoiner, false, true
	case r == 0x200E, r == 0x200F:
		return ClassDirectionalMark, false, true
	case r == 0x2060:
		return ClassWordJoiner, true, true
	case r == 0xFEFF:
		return ClassByteOrderMark, true, true
	case r >= 0xE0000 && r <= 0xE007F:
		return ClassTag, true, true
	}
	return "", false, false
}

// isZWJSequence reports whether the joiner between prev and next is part of a recognised sequence.
func isZWJSequence(prev, next rune) bool {
	return slices.ContainsFunc(zwjSequences, func(s struct{ before, after rune }) bool {
		return s.before == prev && s.after == next
	})
}

// Scan finds the hidden characters of a file (spec FR-3C09). A carriage return directly
// followed by a line feed is ordinary, and a byte order mark is ordinary as the file's first code
// point. The line is one plus the line feeds before the character; the column is one plus the code
// points since the last line feed, and each byte of an invalid UTF-8 sequence counts as one. A
// maximal run of invalid bytes is one unknown occurrence at its first byte. Only the first
// Max are returned, with exact totals per class.
func Scan(data []byte) ([]Occurrence, []ClassCount) {
	type key struct {
		class    string
		definite bool
	}
	var (
		found  []Occurrence
		counts = map[key]int{}
		line   = 1
		column = 1
		prev   = rune(-1)
	)
	record := func(r rune, class string, definite bool) {
		counts[key{class, definite}]++
		if len(found) < Max {
			found = append(found, Occurrence{CodePoint: r, Class: class, Line: line, Column: column, Definite: definite})
		}
	}
	invalidRun := false
	for i := 0; i < len(data); {
		r, size := utf8.DecodeRune(data[i:])
		if r == utf8.RuneError && size <= 1 {
			if !invalidRun {
				record(0, ClassInvalidEncoding, false)
			}
			invalidRun = true
			prev = -1
			i++
			column++
			continue
		}
		invalidRun = false
		next := rune(-1)
		if i+size < len(data) {
			if n, ns := utf8.DecodeRune(data[i+size:]); n != utf8.RuneError || ns > 1 {
				next = n
			}
		}
		switch {
		case r == '\r':
			if next != '\n' {
				record(r, ClassControl, true)
			}
		case r == 0xFEFF && i == 0:
		case r == 0x200D && isZWJSequence(prev, next):
		default:
			if class, definite, ok := Class(r); ok {
				record(r, class, definite)
			}
		}
		if r == '\n' {
			line++
			column = 1
		} else {
			column++
		}
		prev = r
		i += size
	}
	classes := make([]ClassCount, 0, len(counts))
	for k, n := range counts {
		classes = append(classes, ClassCount{Class: k.class, Definite: k.definite, N: n})
	}
	sortClasses(classes)
	return found, classes
}

// sortClasses orders class counts by class, definite before not.
func sortClasses(classes []ClassCount) {
	slices.SortFunc(classes, func(a, b ClassCount) int {
		switch {
		case a.Class != b.Class:
			if a.Class < b.Class {
				return -1
			}
			return 1
		case a.Definite == b.Definite:
			return 0
		case a.Definite:
			return -1
		}
		return 1
	})
}

// Ordinary reports whether a character is ordinary where it stands: a carriage return before a
// line feed, or a joiner inside a recognised emoji sequence.
func Ordinary(prev, r, next rune) bool {
	return r == '\r' && next == '\n' || r == 0x200D && isZWJSequence(prev, next)
}

// hiddenAt is where a hidden character stands in a front matter block: its line, counted from the
// block's first line, and the character.
type hiddenAt struct {
	line int
	r    rune
}

// rawHidden counts the hidden characters the bytes of a block hold, by line, with no cap.
func rawHidden(block []byte) map[hiddenAt]int {
	runes := []rune(string(block))
	counts := map[hiddenAt]int{}
	line := 1
	for i, r := range runes {
		if r == '\n' {
			line++
		}
		prev, next := rune(-1), rune(-1)
		if i > 0 {
			prev = runes[i-1]
		}
		if i+1 < len(runes) {
			next = runes[i+1]
		}
		if _, _, ok := Class(r); ok && !Ordinary(prev, r, next) {
			counts[hiddenAt{line, r}]++
		}
	}
	return counts
}

// Add adds the front matter escapes to a file's occurrences and class totals.
func Add(found []Occurrence, classes []ClassCount, escapes []Occurrence) ([]Occurrence, []ClassCount) {
	for _, o := range escapes {
		if len(found) < Max {
			found = append(found, o)
		}
		i := slices.IndexFunc(classes, func(c ClassCount) bool { return c.Class == o.Class && c.Definite == o.Definite })
		if i < 0 {
			classes = append(classes, ClassCount{Class: o.Class, Definite: o.Definite})
			i = len(classes) - 1
		}
		classes[i].N++
	}
	sortClasses(classes)
	return found, classes
}

// Escapes finds the hidden characters a double-quoted front matter value spells as a
// YAML escape, such as "\u202e". The file's bytes do not hold them, but every YAML reader decodes
// them, so the instruction carries them all the same (phase 6a, found by the hostile matrix). Each
// is placed at the value's line and column, with the classes and the ordinary sequences of
// Scan. A decoded character that the bytes of the same line also hold raw is the one the
// raw scan already counted, so those are set against each other, one for one, however many there
// are: only the surplus was spelled as an escape. A value folded over several lines is matched on
// the line it starts. A block that does not decode gives none: the front matter is then reported
// as unknown already. The block is the text between the two --- lines.
func Escapes(block []byte, maxDepth int) []Occurrence {
	var doc yaml.Node
	if yaml.Unmarshal(block, &doc) != nil {
		return nil
	}
	rawLeft := rawHidden(block)
	var out []Occurrence
	var walk func(n *yaml.Node, depth int)
	walk = func(n *yaml.Node, depth int) {
		if depth > maxDepth+1 || n.Kind == yaml.AliasNode {
			return
		}
		if n.Kind == yaml.ScalarNode && n.Style == yaml.DoubleQuotedStyle {
			value := []rune(n.Value)
			for i, r := range value {
				prev, next := rune(-1), rune(-1)
				if i > 0 {
					prev = value[i-1]
				}
				if i+1 < len(value) {
					next = value[i+1]
				}
				class, definite, ok := Class(r)
				if !ok || Ordinary(prev, r, next) {
					continue
				}
				if key := (hiddenAt{n.Line, r}); rawLeft[key] > 0 {
					rawLeft[key]--
					continue
				}
				// The block starts on the line after the opening ---.
				out = append(out, Occurrence{CodePoint: r, Class: class, Line: n.Line + 1, Column: n.Column, Definite: definite})
			}
		}
		for _, c := range n.Content {
			walk(c, depth+1)
		}
	}
	walk(&doc, 0)
	return out
}

// Locations names the first characters by code point and position.
func Locations(found []Occurrence, total int) string {
	var out []string
	for _, o := range found {
		name := fmt.Sprintf("U+%04X", o.CodePoint)
		if o.Class == ClassInvalidEncoding {
			name = "invalid UTF-8"
		}
		if o.Line > 0 {
			name += " at line " + strconv.Itoa(o.Line) + " column " + strconv.Itoa(o.Column)
		} else {
			name += " written as an escape"
		}
		out = append(out, name)
	}
	text := strings.Join(out, ", ")
	if more := total - len(out); more > 0 {
		text += " and " + strconv.Itoa(more) + " more"
	}
	return text
}

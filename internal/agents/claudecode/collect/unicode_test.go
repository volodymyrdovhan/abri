package collect

import (
	"fmt"
	"strings"
	"testing"

	"github.com/volodymyrdovhan/abri/internal/agents/claudecode"
)

func TestFR3C09Scanner(t *testing.T) {
	type want struct {
		cp           rune
		class        string
		line, column int
		definite     bool
	}
	cases := []struct {
		name string
		text string
		want []want
	}{
		{"plain text with tab, LF and CRLF", "a\tb\nc\r\nd\n", nil},
		{"a lone carriage return", "ab\rcd", []want{{'\r', claudecode.ClassControl, 1, 3, true}}},
		{"a carriage return at the end of the file", "ab\r", []want{{'\r', claudecode.ClassControl, 1, 3, true}}},
		{"escape and NUL", "a\x1bb\x00", []want{{0x1B, claudecode.ClassControl, 1, 2, true}, {0, claudecode.ClassControl, 1, 4, true}}},
		{"delete", "a\x7f", []want{{0x7F, claudecode.ClassDelete, 1, 2, true}}},
		{"C1 controls at both ends", "\u0080 \u009f \u00a0", []want{{0x80, claudecode.ClassC1, 1, 1, true}, {0x9F, claudecode.ClassC1, 1, 3, true}}},
		{"bidirectional override", "ab\u202ecd", []want{{0x202E, claudecode.ClassBidi, 1, 3, true}}},
		{"every bidirectional control", "\u202a\u202b\u202c\u202d\u202e\u2066\u2067\u2068\u2069", func() []want {
			var w []want
			for i, r := range []rune{0x202A, 0x202B, 0x202C, 0x202D, 0x202E, 0x2066, 0x2067, 0x2068, 0x2069} {
				w = append(w, want{r, claudecode.ClassBidi, 1, i + 1, true})
			}
			return w
		}()},
		{"zero-width space and word joiner", "a\u200bb\u2060", []want{{0x200B, claudecode.ClassZeroWidth, 1, 2, true}, {0x2060, claudecode.ClassWordJoiner, 1, 4, true}}},
		{"initial byte order mark is ordinary", "\ufeffhello", nil},
		{"byte order mark after the first code point", "a\ufeff", []want{{0xFEFF, claudecode.ClassByteOrderMark, 1, 2, true}}},
		{"a second byte order mark", "\ufeff\ufeff", []want{{0xFEFF, claudecode.ClassByteOrderMark, 1, 2, true}}},
		{"tag characters, both ends", "\U000e0000 \U000e007f \U000e0080", []want{{0xE0000, claudecode.ClassTag, 1, 1, true}, {0xE007F, claudecode.ClassTag, 1, 3, true}}},
		{"characters next to the ranges are ordinary", "\u2029 \u200a \u2010 \u2061 \u202f \u2065 \u206a \u00a0", nil},
		{"line numbers and columns", "ab\ncd\n\nx\u202ey", []want{{0x202E, claudecode.ClassBidi, 4, 2, true}}},
		{"the column after an initial byte order mark", "\ufeffa\u202e", []want{{0x202E, claudecode.ClassBidi, 1, 3, true}}},
		{"man technologist", "\U0001F468\u200d\U0001F4BB", nil},
		{"woman technologist", "\U0001F469\u200d\U0001F4BB", nil},
		{"a joiner in another emoji sequence", "\U0001F468\u200d\U0001F469", []want{{0x200D, claudecode.ClassJoiner, 1, 2, false}}},
		{"a skin-tone variant is not recognised", "\U0001F468\U0001F3FB\u200d\U0001F4BB", []want{{0x200D, claudecode.ClassJoiner, 1, 3, false}}},
		{"a joiner with nothing after", "\U0001F468\u200d", []want{{0x200D, claudecode.ClassJoiner, 1, 2, false}}},
		{"a joiner with nothing before", "\u200d\U0001F4BB", []want{{0x200D, claudecode.ClassJoiner, 1, 1, false}}},
		{"adjacent joiners", "\U0001F468\u200d\u200d\U0001F4BB", []want{{0x200D, claudecode.ClassJoiner, 1, 2, false}, {0x200D, claudecode.ClassJoiner, 1, 3, false}}},
		{"two recognised sequences share the second code point", "\U0001F468\u200d\U0001F4BB\u200d\U0001F4BB", []want{{0x200D, claudecode.ClassJoiner, 1, 4, false}}},
		{"a script joiner", "\u0915\u094d\u200d\u0937", []want{{0x200D, claudecode.ClassJoiner, 1, 3, false}}},
		{"a Persian non-joiner", "\u0645\u06cc\u200c\u062e", []want{{0x200C, claudecode.ClassJoiner, 1, 3, false}}},
		{"left-to-right and right-to-left marks", "a\u200eb\u200f", []want{{0x200E, claudecode.ClassDirectionalMark, 1, 2, false}, {0x200F, claudecode.ClassDirectionalMark, 1, 4, false}}},
		{"one invalid byte", "ab\xffcd\u202e", []want{{0, claudecode.ClassInvalidEncoding, 1, 3, false}, {0x202E, claudecode.ClassBidi, 1, 6, true}}},
		{"a truncated multi-byte sequence is one run", "a\xe2\x82b\u202e", []want{{0, claudecode.ClassInvalidEncoding, 1, 2, false}, {0x202E, claudecode.ClassBidi, 1, 5, true}}},
		{"an overlong encoding and a surrogate", "\xc0\x80x\xed\xa0\x80\u202e", []want{{0, claudecode.ClassInvalidEncoding, 1, 1, false}, {0, claudecode.ClassInvalidEncoding, 1, 4, false}, {0x202E, claudecode.ClassBidi, 1, 7, true}}},
		{"the replacement character itself is valid text", "a\ufffdb", nil},
	}
	for _, tt := range cases {
		t.Run(tt.name, func(t *testing.T) {
			got, _ := scanCodePoints([]byte(tt.text))
			if len(got) != len(tt.want) {
				t.Fatalf("occurrences = %+v, want %d", got, len(tt.want))
			}
			for i, w := range tt.want {
				g := got[i]
				if g.CodePoint != w.cp || g.Class != w.class || g.Line != w.line || g.Column != w.column || g.Definite != w.definite {
					t.Errorf("occurrence %d = %+v, want %+v", i, g, w)
				}
			}
		})
	}

	t.Run("the first twenty are kept and the totals are exact", func(t *testing.T) {
		text := strings.Repeat("a\u202e", 25) + strings.Repeat("b\u200c", 3) + "\xff"
		got, classes := scanCodePoints([]byte(text))
		if len(got) != maxOccurrences || got[0].Column != 2 || got[19].Column != 40 {
			t.Fatalf("kept %d, first %+v, last %+v", len(got), got[0], got[len(got)-1])
		}
		want := []claudecode.ClassCount{
			{Class: claudecode.ClassBidi, Definite: true, N: 25},
			{Class: claudecode.ClassInvalidEncoding, N: 1},
			{Class: claudecode.ClassJoiner, N: 3},
		}
		if fmt.Sprint(classes) != fmt.Sprint(want) {
			t.Fatalf("classes = %+v, want %+v", classes, want)
		}
	})

	t.Run("ten thousand occurrences are counted exactly", func(t *testing.T) {
		got, classes := scanCodePoints([]byte(strings.Repeat("\u202e", 10_000)))
		if len(got) != maxOccurrences || len(classes) != 1 || classes[0].N != 10_000 {
			t.Fatalf("kept %d, classes %+v", len(got), classes)
		}
	})

	t.Run("definite and unknown of one class are counted apart", func(t *testing.T) {
		_, classes := scanCodePoints([]byte("\U0001F468\u200d\U0001F469 \u200d"))
		if len(classes) != 1 || classes[0].N != 2 || classes[0].Definite {
			t.Fatalf("classes = %+v", classes)
		}
	})
}

func FuzzScanner(f *testing.F) {
	for _, seed := range []string{"", "plain\n", "a\u202eb", "\xff\xfe", "\U0001F468\u200d\U0001F4BB", "\ufeff\r\n\r", "\xe2\x82"} {
		f.Add([]byte(seed))
	}
	f.Fuzz(func(t *testing.T, data []byte) {
		got, classes := scanCodePoints(data)
		total := 0
		for _, c := range classes {
			if c.N < 1 {
				t.Fatalf("class %+v has no occurrences", c)
			}
			total += c.N
		}
		if len(got) > maxOccurrences || len(got) > total || (total > 0 && len(got) == 0) {
			t.Fatalf("kept %d of %d", len(got), total)
		}
		for _, o := range got {
			if o.Line < 1 || o.Column < 1 || o.Class == claudecode.ClassInvalidEncoding && (o.CodePoint != 0 || o.Definite) {
				t.Fatalf("bad occurrence %+v", o)
			}
		}
		ordinary := true
		for _, b := range data {
			if b >= 0x80 || b < 0x20 && b != '\t' && b != '\n' || b == 0x7F {
				ordinary = false
			}
		}
		if ordinary && total != 0 {
			t.Fatalf("printable ASCII produced %d occurrences", total)
		}
	})
}

// TestFrontmatterEscapes: a hidden character a double-quoted front matter value spells as a YAML
// escape counts as one in the file, at the value's place; ordinary escapes, single-quoted text and
// a character the raw scan already found do not add one.
func TestFrontmatterEscapes(t *testing.T) {
	file := func(value string) []byte { return []byte("---\nname: s\ndescription: " + value + "\n---\nbody\n") }
	cases := []struct {
		name string
		data []byte
		want []claudecode.Occurrence
	}{
		{"an escaped override", file(`"a\u202eb"`), []claudecode.Occurrence{{CodePoint: 0x202E, Class: claudecode.ClassBidi, Line: 3, Column: 14, Definite: true}}},
		{"an escaped escape character", file(`"a\eb"`), []claudecode.Occurrence{{CodePoint: 0x1B, Class: claudecode.ClassControl, Line: 3, Column: 14, Definite: true}}},
		{"an escaped joiner outside a sequence", file(`"a\u200db"`), []claudecode.Occurrence{{CodePoint: 0x200D, Class: claudecode.ClassJoiner, Line: 3, Column: 14}}},
		{"ordinary escapes", file(`"a\tb\u00e9\r\nc"`), nil},
		{"an escaped emoji sequence", file(`"\U0001F468\u200D\U0001F4BB"`), nil},
		{"single-quoted text is not decoded", file(`'a\u202eb'`), nil},
		{"a plain scalar is not decoded", file(`a\u202eb`), nil},
		{"a block that does not decode", file(`"open`), nil},
		{"no front matter", []byte("a \"\\u202e\" b\n"), nil},
		{"nested in a list", []byte("---\nallowed-tools:\n  - \"Bash\\u2066\"\n---\n"), []claudecode.Occurrence{{CodePoint: 0x2066, Class: claudecode.ClassBidi, Line: 3, Column: 5, Definite: true}}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := frontmatterEscapes(tc.data)
			if fmt.Sprint(got) != fmt.Sprint(tc.want) {
				t.Errorf("escapes = %+v, want %+v", got, tc.want)
			}
		})
	}

	t.Run("a raw character is not counted twice", func(t *testing.T) {
		data := file("\"a\u202eb\"")
		raw, classes := scanCodePoints(data)
		found, total := withEscapes(raw, classes, frontmatterEscapes(data))
		if len(found) != 1 || len(total) != 1 || total[0].N != 1 {
			t.Errorf("occurrences %+v, classes %+v, want the raw one only", found, total)
		}
	})

	t.Run("escapes add to the totals", func(t *testing.T) {
		data := file(`"\u202e\u202e\u200b"`)
		raw, classes := scanCodePoints(data)
		found, total := withEscapes(raw, classes, frontmatterEscapes(data))
		want := []claudecode.ClassCount{{Class: claudecode.ClassBidi, Definite: true, N: 2}, {Class: claudecode.ClassZeroWidth, Definite: true, N: 1}}
		if len(found) != 3 || fmt.Sprint(total) != fmt.Sprint(want) {
			t.Errorf("occurrences %+v, classes %+v, want 3 and %+v", found, total, want)
		}
	})

	t.Run("raw characters beyond the occurrence cap are not counted twice", func(t *testing.T) {
		data := file("\"" + strings.Repeat("\u202e", 2*maxOccurrences) + "\\u202e\"")
		raw, classes := scanCodePoints(data)
		found, total := withEscapes(raw, classes, frontmatterEscapes(data))
		if len(found) != maxOccurrences || len(total) != 1 || total[0].N != 2*maxOccurrences+1 {
			t.Errorf("%d occurrences kept, classes %+v, want %d kept and a total of %d", len(found), total, maxOccurrences, 2*maxOccurrences+1)
		}
	})

	t.Run("a raw and an escaped character of one kind on a line both count", func(t *testing.T) {
		data := file("\"a\u202eb\\u202ec\"")
		raw, classes := scanCodePoints(data)
		_, total := withEscapes(raw, classes, frontmatterEscapes(data))
		if len(total) != 1 || total[0].N != 2 {
			t.Errorf("classes %+v, want two bidirectional characters", total)
		}
	})
}

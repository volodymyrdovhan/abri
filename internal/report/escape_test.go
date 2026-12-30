package report

import (
	"testing"
	"unicode/utf8"
)

func TestTerminalEscaping(t *testing.T) {
	r := func(c rune) string { return string(c) }
	tests := map[string]string{
		"plain ~/.claude/settings.json":          "plain ~/.claude/settings.json",
		"esc " + r(0x1b) + "[31mred":             `esc \x1b[31mred`,
		"newline" + r(0x0a) + "tab" + r(0x09):    `newline\x0atab\x09`,
		"del " + r(0x7f):                         `del \x7f`,
		"c1 " + r(0x85):                          `c1 \u0085`,
		"bidi " + r(0x202e) + "evil":             `bidi \u202eevil`,
		"isolate " + r(0x2066) + "x" + r(0x2069): `isolate \u2066x\u2069`,
		"zero" + r(0x200b) + "width":             `zero\u200bwidth`,
		"bom " + r(0xfeff):                       `bom \ufeff`,
		"arabic mark " + r(0x061c):               `arabic mark \u061c`,
		"separators " + r(0x2028) + r(0x2029):    `separators \u2028\u2029`,
		"tag " + r(0xe0041):                      `tag \U000e0041`,
		"bad " + string([]byte{0xff}) + " byte":  `bad \xff byte`,
		`back\slash`:                             `back\\slash`,
		"caf" + r(0xe9):                          "caf" + r(0xe9),
	}
	for in, want := range tests {
		got := Escape(in)
		if got != want {
			t.Errorf("Escape(%q) = %q, want %q", in, got, want)
		}
		for _, r := range got {
			if hidden(r) {
				t.Errorf("Escape(%q) left a hidden character %U", in, r)
			}
		}
		if !utf8.ValidString(got) {
			t.Errorf("Escape(%q) is not valid UTF-8", in)
		}
	}
}

func TestHostileExtensionNameEscaping(t *testing.T) {
	input := "../server\x1b]0;title\x07\u202eunsafe"
	got := Escape(input)
	if got != `../server\x1b]0;title\x07\u202eunsafe` {
		t.Fatalf("escaped extension name: %q", got)
	}
}

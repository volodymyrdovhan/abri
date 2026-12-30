package collect

import (
	"slices"
	"strings"
	"testing"

	"github.com/volodymyrdovhan/abri/internal/agents/codex"
)

// Rule files that Codex writes and accepts hold every Starlark escape, mostly in justification and
// examples; one of them must not hide the whole file.
func TestParseRulesEscapes(t *testing.T) {
	tests := []struct {
		name, source string
		want         []string
	}{
		{"newline in an example", `prefix_rule(pattern=["gh"], decision="allow", match=["gh a\nb"])`, []string{"gh"}},
		{"newline in a word", `prefix_rule(pattern=["bash", "-lc", "cd x\nmake"])`, []string{"bash -lc " + codex.Reduced}},
		{"tab, return and unknown escape", `prefix_rule(pattern=["gh"], justification="a\tb\rc\qd\/e")`, []string{"gh"}},
		{"hex, unicode and octal", `prefix_rule(pattern=["\x67\u0068", "\U00000061", "\142"])`, []string{"gh a b"}},
		{"joined lines", "prefix_rule(pattern=[\"g\\\nh\"])", []string{"gh"}},
		{"short hex", `prefix_rule(pattern=["\x6"])`, nil},
		{"surrogate", `prefix_rule(pattern=["\ud800"])`, nil},
		{"open string", `prefix_rule(pattern=["gh\"])`, nil},
		{"raw newline", "prefix_rule(pattern=[\"g\nh\"])", nil},
		{"examples that hold", `prefix_rule(pattern=["git", ["push", "pull"]], match=["git push 'a b'", ["/usr/bin/git", "pull"]], not_match=["git log", "git"])`, []string{"git push", "git pull"}},
		{"an example that does not match", `prefix_rule(pattern=["gh"], match=["git push"])`, nil},
		{"a negative example that matches", `prefix_rule(pattern=["gh"], not_match=["gh pr"])`, nil},
		{"an example with an open quote", `prefix_rule(pattern=["gh"], match=["gh 'x"])`, nil},
		{"an empty example", `prefix_rule(pattern=["gh"], match=[""])`, nil},
		{"an example that is only a comment", `prefix_rule(pattern=["gh"], match=["# gh"])`, nil},
		{"an empty justification", `prefix_rule(pattern=["gh"], justification=" ")`, nil},
		{"a call that is not a rule", `load("x", "y")`, nil},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			rules, ok := parseRules([]byte(tt.source))
			var got []string
			for _, r := range rules {
				got = append(got, strings.Join(r.Prefix, " "))
			}
			if ok != (tt.want != nil) || !slices.Equal(got, tt.want) {
				t.Errorf("parseRules = %q, %v, want %q", got, ok, tt.want)
			}
		})
	}
}

func TestSplitCommand(t *testing.T) {
	tests := []struct {
		line string
		want []string
		ok   bool
	}{
		{" a  b\tc\n", []string{"a", "b", "c"}, true},
		{`a 'b "c' "d 'e"f`, []string{"a", `b "c`, `d 'ef`}, true},
		{`a\ b "\$\x" '\'`, []string{"a b", `$\x`, `\`}, true},
		{"a#b #c\nd", []string{"a#b", "d"}, true},
		{`a ""`, []string{"a", ""}, true},
		{`a "b`, nil, false},
		{`a \`, nil, false},
	}
	for _, tt := range tests {
		if got, ok := splitCommand(tt.line); ok != tt.ok || !slices.Equal(got, tt.want) {
			t.Errorf("splitCommand(%q) = %q, %v, want %q", tt.line, got, ok, tt.want)
		}
	}
}

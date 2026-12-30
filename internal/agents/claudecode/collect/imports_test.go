package collect

import (
	"fmt"
	"strings"
	"testing"
)

func TestFR3C07Tokens(t *testing.T) {
	type tok struct {
		path    string
		unknown bool
	}
	cases := []struct {
		name string
		text string
		want []tok
	}{
		{"imports in running text", "See @README and @docs/a.md.\n", []tok{{"README", false}, {"docs/a.md.", false}}},
		{"at the start of a line and in a list", "@a.md\n- git workflow @docs/git.md\n", []tok{{"a.md", false}, {"docs/git.md", false}}},
		{"an address is not an import", "mail user@example.com or (@x) or [a](@b)\n", nil},
		{"an escaped space stays in the path", "@Design\\ Docs/api.md next\n", []tok{{"Design Docs/api.md", false}}},
		{"an unescaped space ends the path", "@Design Docs/api.md\n", []tok{{"Design", false}}},
		{"quoted paths are not imports", "@\"docs/a b.md\" and @'x.md' and \"@y.md\"\n", nil},
		{"nothing after the at sign", "@\n@ x\nend @\n", nil},
		{"a code span hides an import", "` @README` and @real\n", []tok{{"real", false}}},
		{"a double-backtick span hides an import", "`` @README `` and @real\n", []tok{{"real", false}}},
		{"an unclosed backtick is literal text", "` @README\n", []tok{{"README", false}}},
		{"a span can cross lines", "`a\n@b` @c\n", []tok{{"c", false}}},
		{"a blank line ends a span", "`a\n\n@b`\n", []tok{{"b`", false}}},
		{"a fenced block hides imports", "```\n@a.md\n```\n@b.md\n", []tok{{"b.md", false}}},
		{"a tilde fence and a longer fence", "~~~\n@a\n~~~\n````\n```\n@b\n```\n````\n@c\n", []tok{{"c", false}}},
		{"an unclosed fence runs to the end", "@a\n```\n@b\n@c\n", []tok{{"a", false}}},
		{"a fence opener indented four spaces is not a fence", "    ```\n@a\n", []tok{{"a", false}}},
		{"a block comment makes its imports unknown", "<!-- @a.md -->\n@b.md\n", []tok{{"a.md", true}, {"b.md", false}}},
		{"a comment across lines", "<!--\n@a\n-->\n@b\n", []tok{{"a", true}, {"b", false}}},
		{"an unclosed comment runs to the end", "<!--\n@a\n@b\n", []tok{{"a", true}, {"b", true}}},
		{"line feed and carriage return end a path", "@a.md\r\n@b.md\r\n", []tok{{"a.md", false}, {"b.md", false}}},
		{"a comment inside a fence is code", "```\n<!--\n```\n@a\n", []tok{{"a", false}}},
	}
	for _, tt := range cases {
		t.Run(tt.name, func(t *testing.T) {
			got, _ := scanImports(tt.text, 1)
			var gotText []string
			for i, g := range got {
				if g.Ordinal != i+1 {
					t.Errorf("ordinal %d at position %d", g.Ordinal, i)
				}
				gotText = append(gotText, fmt.Sprintf("%s/%v", g.Path, g.Unknown))
			}
			var wantText []string
			for _, w := range tt.want {
				wantText = append(wantText, fmt.Sprintf("%s/%v", w.path, w.unknown))
			}
			if strings.Join(gotText, "|") != strings.Join(wantText, "|") {
				t.Fatalf("tokens = %q, want %q", gotText, wantText)
			}
		})
	}
}

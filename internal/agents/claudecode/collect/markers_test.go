package collect

import (
	"strings"
	"testing"

	"github.com/volodymyrdovhan/abri/internal/agents/claudecode"
)

func TestFR3C12Markers(t *testing.T) {
	type at struct {
		form         string
		line, column int
	}
	cases := []struct {
		name    string
		text    string
		first   int
		want    []at
		unknown int
	}{
		{"an inline marker", "Run !`git status` now\n", 1, []at{{claudecode.MarkerInline, 1, 5}}, 0},
		{"a block marker", "```!\nls\n```\n", 1, []at{{claudecode.MarkerBlock, 1, 1}}, 0},
		{"a block marker indented and with a language", "  ```!bash\nls\n```\n", 1, []at{{claudecode.MarkerBlock, 1, 3}}, 0},
		{"lines are counted from the first line of the body", "a\n!`x`\n\n```!\n```\n", 5, []at{{claudecode.MarkerInline, 6, 1}, {claudecode.MarkerBlock, 8, 1}}, 0},
		{"the column counts code points", "\u00e9\u00e9 !`x`\n", 1, []at{{claudecode.MarkerInline, 1, 4}}, 0},
		{"a marker on a later line of a paragraph", "text\nmore !`x` end\n", 1, []at{{claudecode.MarkerInline, 2, 6}}, 0},
		{"an ordinary code span is not a marker", "run `ls` and ! `x` and !x\n", 1, nil, 0},
		{"an ordinary fence holding the pattern is unknown", "```\necho !`date`\n```\n", 1, nil, 1},
		{"a tilde fence is not a block marker", "~~~!\nls !`x`\n~~~\n", 1, nil, 1},
		{"a double-backtick span holding the pattern is unknown", "`` !`date` ``\n", 1, nil, 1},
		{"a marker after a fence closes", "```\n!`x`\n```\n!`y`\n", 1, []at{{claudecode.MarkerInline, 4, 1}}, 1},
		{"a block comment is stripped", "<!--\n!`x`\n-->\n", 1, nil, 0},
		{"two markers on one line", "!`a` !`b`\n", 1, []at{{claudecode.MarkerInline, 1, 1}, {claudecode.MarkerInline, 1, 6}}, 0},
		{"carriage returns", "!`a`\r\n```!\r\nx\r\n```\r\n", 1, []at{{claudecode.MarkerInline, 1, 1}, {claudecode.MarkerBlock, 2, 1}}, 0},
	}
	for _, tt := range cases {
		t.Run(tt.name, func(t *testing.T) {
			got := scanMarkers(tt.text, tt.first)
			if len(got.Markers) != len(tt.want) || got.Total != len(tt.want) || got.Unknown != tt.unknown {
				t.Fatalf("markers = %+v total %d unknown %d, want %d and unknown %d", got.Markers, got.Total, got.Unknown, len(tt.want), tt.unknown)
			}
			for i, w := range tt.want {
				if g := got.Markers[i]; g.Form != w.form || g.Line != w.line || g.Column != w.column {
					t.Errorf("marker %d = %+v, want %+v", i, g, w)
				}
			}
		})
	}

	t.Run("the first twenty are kept and the total is exact", func(t *testing.T) {
		got := scanMarkers(strings.Repeat("!`x`\n\n", 25), 1)
		if len(got.Markers) != maxOccurrences || got.Total != 25 || got.Markers[19].Line != 39 {
			t.Fatalf("kept %d, total %d, last %+v", len(got.Markers), got.Total, got.Markers[len(got.Markers)-1])
		}
	})

	t.Run("no command text is kept", func(t *testing.T) {
		got := scanMarkers("!`curl markerCanary7q3` and\n```!\nmarkerCanary9z1\n```\n", 1)
		if text := strings.Join([]string{got.Markers[0].Form, got.Markers[1].Form}, ""); strings.Contains(text, "Canary") {
			t.Fatalf("text retained: %v", got.Markers)
		}
	})
}

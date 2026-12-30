package collect

import (
	"strings"

	"github.com/volodymyrdovhan/abri/internal/agents/claudecode"
)

// markerScan is what the body scan keeps of shell-command markers: the first maxOccurrences in
// order, the exact total of definite markers, and the number of occurrences in ordinary code whose
// effect is not decided. No command text is kept (spec FR-3C12).
type markerScan struct {
	Markers []claudecode.Marker
	Total   int
	Unknown int
}

func (m *markerScan) add(form string, line, column int) {
	m.Total++
	if len(m.Markers) < maxOccurrences {
		m.Markers = append(m.Markers, claudecode.Marker{Form: form, Line: line, Column: column})
	}
}

// scanMarkers finds the shell commands a skill or command body asks Claude Code to run when it is
// invoked: an exclamation mark directly before a code span, and a fenced block whose information
// string starts with an exclamation mark (research C78). The same pattern inside an ordinary fenced
// block, or inside a code span written with more than one backtick, is counted as unknown: whether
// it runs is not documented. body is the file text from firstLine.
func scanMarkers(body string, firstLine int) markerScan {
	var out markerScan
	for _, block := range parseMarkdown(body, firstLine) {
		switch block.kind {
		case mdComment:
			// Claude Code strips block-level comments, so nothing in one runs.
		case mdFence:
			if block.char == '`' && strings.HasPrefix(block.info, "!") {
				out.add(claudecode.MarkerBlock, block.openLine, block.openColumn)
				continue
			}
			for _, l := range block.lines {
				out.Unknown += bangTicks(l.text)
			}
		case mdParagraph:
			text, position := paragraphText(block.lines)
			for _, s := range codeSpans(text) {
				if s.ticks > 1 {
					out.Unknown += bangTicks(text[s.open+s.ticks : s.end-s.ticks])
					if s.open > 0 && text[s.open-1] == '!' {
						out.Unknown++
					}
					continue
				}
				if s.open > 0 && text[s.open-1] == '!' {
					if len(out.Markers) >= maxOccurrences {
						// Only the first few are placed; the rest are counted, which costs nothing.
						out.Total++
						continue
					}
					line, column := position(s.open - 1)
					out.add(claudecode.MarkerInline, line, column)
				}
			}
		}
	}
	return out
}

// bangTicks counts the places in text where an exclamation mark is followed by a code span that
// closes on the same line.
func bangTicks(text string) int {
	n := 0
	for i := 0; i+1 < len(text); i++ {
		if text[i] == '!' && text[i+1] == '`' && strings.IndexByte(text[i+2:], '`') >= 0 {
			n++
		}
	}
	return n
}

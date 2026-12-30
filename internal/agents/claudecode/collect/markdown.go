package collect

import (
	"sort"
	"strings"
	"unicode/utf8"
)

// The tokenisers for imports and shell markers need only the block structure that decides whether
// a character is code: fenced blocks, code spans and block-level HTML comments. This walker finds
// those and nothing else. Its input is body text held in memory for one scan; it keeps positions,
// never copies of text, beyond the call.

type mdKind int

const (
	mdParagraph mdKind = iota
	mdFence
	mdComment
)

// mdLine is one line: its number in the file and its text without the line end.
type mdLine struct {
	no   int
	text string
}

// mdBlock is a run of lines of one kind. A fence also carries its opener.
type mdBlock struct {
	kind  mdKind
	lines []mdLine
	// For a fence: the fence character, its information string, and the line and column of the
	// opener. Its lines are the content between the opener and the closer.
	char                 byte
	info                 string
	openLine, openColumn int
}

// parseMarkdown splits text into paragraphs, fenced blocks and block-level HTML comments. firstLine
// is the file line number of the first line of text. An unclosed fence or comment runs to the end.
func parseMarkdown(text string, firstLine int) []mdBlock {
	var (
		blocks   []mdBlock
		para     []mdLine
		open     *mdBlock
		fenceLen int
	)
	flush := func() {
		if len(para) > 0 {
			blocks = append(blocks, mdBlock{kind: mdParagraph, lines: para})
			para = nil
		}
	}
	closeOpen := func() {
		blocks = append(blocks, *open)
		open = nil
	}
	no := firstLine
	for rest := text; rest != ""; no++ {
		var raw string
		raw, rest, _ = strings.Cut(rest, "\n")
		line := strings.TrimRight(raw, "\r")
		current := mdLine{no: no, text: line}
		switch {
		case open != nil && open.kind == mdFence:
			if closesFence(line, open.char, fenceLen) {
				closeOpen()
			} else {
				open.lines = append(open.lines, current)
			}
		case open != nil:
			open.lines = append(open.lines, current)
			if strings.Contains(line, "-->") {
				closeOpen()
			}
		default:
			if char, n, info, indent, ok := opensFence(line); ok {
				flush()
				open = &mdBlock{kind: mdFence, char: char, info: info, openLine: no, openColumn: indent + 1}
				fenceLen = n
				continue
			}
			if indent := leadingSpaces(line); indent <= 3 && strings.HasPrefix(line[indent:], "<!--") {
				flush()
				open = &mdBlock{kind: mdComment, lines: []mdLine{current}}
				if strings.Contains(line[indent+4:], "-->") {
					closeOpen()
				}
				continue
			}
			if strings.TrimSpace(line) == "" {
				flush()
				continue
			}
			para = append(para, current)
		}
	}
	if open != nil {
		closeOpen()
	}
	flush()
	return blocks
}

func leadingSpaces(line string) int {
	n := 0
	for n < len(line) && line[n] == ' ' {
		n++
	}
	return n
}

// opensFence reports a fence opener: up to three spaces, then three or more backticks or tildes. A
// backtick fence's information string holds no backtick. indent is the number of leading spaces.
func opensFence(line string) (char byte, n int, info string, indent int, ok bool) {
	indent = leadingSpaces(line)
	if indent > 3 || indent == len(line) || line[indent] != '`' && line[indent] != '~' {
		return 0, 0, "", 0, false
	}
	char = line[indent]
	for indent+n < len(line) && line[indent+n] == char {
		n++
	}
	if n < 3 {
		return 0, 0, "", 0, false
	}
	info = strings.TrimSpace(line[indent+n:])
	if char == '`' && strings.IndexByte(info, '`') >= 0 {
		return 0, 0, "", 0, false
	}
	return char, n, info, indent, true
}

// closesFence reports a closing fence: up to three spaces, at least as many fence characters as the
// opener, and nothing else.
func closesFence(line string, char byte, n int) bool {
	indent := leadingSpaces(line)
	if indent > 3 {
		return false
	}
	run := 0
	for indent+run < len(line) && line[indent+run] == char {
		run++
	}
	return run >= n && strings.TrimSpace(line[indent+run:]) == ""
}

// codeSpan is an inline code span of a paragraph: it covers text[open:end], with ticks backticks at
// each end.
type codeSpan struct {
	open, end, ticks int
}

// codeSpans finds the code spans of a paragraph's text, left to right. A run of n backticks opens a
// span that the next run of exactly n closes; a run that is never closed is literal, and so is one
// that a backslash escapes.
func codeSpans(text string) []codeSpan {
	// Work on the runs of backticks, so a run that is never closed costs one lookup, not a rescan
	// of the rest of the paragraph: next[k] is the following run of the same length as run k.
	type run struct{ start, n int }
	var runs []run
	for i := 0; i < len(text); {
		if text[i] != '`' {
			i++
			continue
		}
		n := 0
		for i+n < len(text) && text[i+n] == '`' {
			n++
		}
		runs = append(runs, run{start: i, n: n})
		i += n
	}
	next := make([]int, len(runs))
	last := map[int]int{}
	for k := len(runs) - 1; k >= 0; k-- {
		if j, ok := last[runs[k].n]; ok {
			next[k] = j
		} else {
			next[k] = -1
		}
		last[runs[k].n] = k
	}
	var spans []codeSpan
	for k := 0; k < len(runs); k++ {
		r := runs[k]
		if r.start > 0 && text[r.start-1] == '\\' || next[k] < 0 {
			continue
		}
		closer := runs[next[k]]
		spans = append(spans, codeSpan{open: r.start, end: closer.start + closer.n, ticks: r.n})
		k = next[k]
	}
	return spans
}

// inSpan reports whether offset i lies inside any span. The spans are in order and do not overlap.
func inSpan(spans []codeSpan, i int) bool {
	k := sort.Search(len(spans), func(k int) bool { return spans[k].end > i })
	return k < len(spans) && spans[k].open <= i
}

// paragraphText joins a paragraph's lines with line feeds and returns, for any offset in it, the
// file line and the column in code points.
func paragraphText(lines []mdLine) (string, func(int) (line, column int)) {
	var b strings.Builder
	starts := make([]int, len(lines))
	for i, l := range lines {
		starts[i] = b.Len()
		b.WriteString(l.text)
		b.WriteByte('\n')
	}
	text := b.String()
	return text, func(off int) (int, int) {
		i := max(sort.SearchInts(starts, off+1)-1, 0)
		return lines[i].no, utf8.RuneCountInString(text[starts[i]:off]) + 1
	}
}

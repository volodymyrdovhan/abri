package collect

import "strings"

// importToken is one @ import found in a memory file. Path is the written path with escaped
// spaces unescaped: it exists only while the collector resolves the import and is dropped unless
// the target turns out to be an existing file inside the roots (spec FR-3C07). Unknown says the
// token sits in a block-level HTML comment, which Claude Code strips, so whether it imports is not
// decided.
type importToken struct {
	Path    string
	Ordinal int
	Unknown bool
}

// scanImports finds the imports of a memory file, in order. An import is an @ at the start of a
// line or after whitespace, followed by a path that ends at the first whitespace that is not
// escaped with a backslash. A path in quotes is not an import, and neither is anything in a fenced
// block or a code span (research C73). body is the file text from firstLine. Only the
// first maxImportsPerFile+1 tokens are kept, so one hostile file cannot hold every path in it; total
// is exact.
func scanImports(body string, firstLine int) (tokens []importToken, total int) {
	add := func(path string, unknown bool) {
		total++
		if total <= maxImportsPerFile+1 {
			tokens = append(tokens, importToken{Path: path, Ordinal: total, Unknown: unknown})
		}
	}
	for _, block := range parseMarkdown(body, firstLine) {
		switch block.kind {
		case mdFence:
		case mdComment:
			text, _ := paragraphText(block.lines)
			for _, path := range importPaths(text, nil) {
				add(path, true)
			}
		case mdParagraph:
			text, _ := paragraphText(block.lines)
			for _, path := range importPaths(text, codeSpans(text)) {
				add(path, false)
			}
		}
	}
	return tokens, total
}

// importPaths returns the import paths in text outside the given code spans.
func importPaths(text string, spans []codeSpan) []string {
	var paths []string
	for i := 0; i < len(text); i++ {
		if text[i] != '@' || i > 0 && !isBlank(text[i-1]) || inSpan(spans, i) {
			continue
		}
		path, next, ok := readImportPath(text, i+1)
		if !ok {
			continue
		}
		paths = append(paths, path)
		i = next - 1
	}
	return paths
}

// readImportPath reads the path that starts at offset i, ending at an unescaped blank. A path that
// is empty or starts with a quote is not an import.
func readImportPath(text string, i int) (path string, next int, ok bool) {
	if i >= len(text) || isBlank(text[i]) || strings.IndexByte("\"'`", text[i]) >= 0 {
		return "", i, false
	}
	var b strings.Builder
	j := i
	for j < len(text) {
		c := text[j]
		if c == '\\' && j+1 < len(text) && text[j+1] == ' ' {
			b.WriteByte(' ')
			j += 2
			continue
		}
		if isBlank(c) {
			break
		}
		b.WriteByte(c)
		j++
	}
	return b.String(), j, true
}

func isBlank(c byte) bool { return c == ' ' || c == '\t' || c == '\n' || c == '\r' }

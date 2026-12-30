package collect

import (
	"path"
	"slices"
	"strings"
)

// Codex checks the examples of a command rule when it reads the file, and a wrong one makes the file
// fail to parse (research X39).

// examplesHold says whether every example of match starts with one of the prefixes and none of
// notMatch does.
func examplesHold(prefixes [][]string, match, notMatch any) bool {
	matches := func(words []string) bool {
		return slices.ContainsFunc(prefixes, func(prefix []string) bool {
			if len(words) < len(prefix) || !slices.Equal(prefix[1:], words[1:len(prefix)]) {
				return false
			}
			// An absolute path to the program counts as its name.
			return words[0] == prefix[0] || path.IsAbs(words[0]) && path.Base(words[0]) == prefix[0]
		})
	}
	wanted, ok := examples(match)
	unwanted, valid := examples(notMatch)
	return ok && valid && !slices.ContainsFunc(unwanted, matches) &&
		!slices.ContainsFunc(wanted, func(words []string) bool { return !matches(words) })
}

// examples reads a list whose items are a command line or a list of words, none of them empty.
func examples(v any) ([][]string, bool) {
	if v == nil {
		return nil, true
	}
	list, ok := v.([]any)
	if !ok {
		return nil, false
	}
	var out [][]string
	for _, item := range list {
		var words []string
		switch e := item.(type) {
		case string:
			if words, ok = splitCommand(e); !ok {
				return nil, false
			}
		case []any:
			for _, word := range e {
				w, ok := word.(string)
				if !ok {
					return nil, false
				}
				words = append(words, w)
			}
		}
		if len(words) == 0 {
			return nil, false
		}
		out = append(out, words)
	}
	return out, true
}

// splitCommand splits a command line into words as Codex does (the shlex crate, 1.3.0). ok is false
// for an open quote or a backslash at the end.
func splitCommand(s string) (words []string, ok bool) {
	const blanks = " \t\n"
	for i := 0; i < len(s); {
		switch {
		case strings.IndexByte(blanks, s[i]) >= 0:
			i++
			continue
		case s[i] == '#':
			// A comment, which only starts where a word would.
			end := strings.IndexByte(s[i:], '\n')
			if end < 0 {
				return words, true
			}
			i += end
			continue
		}
		var word strings.Builder
		quote := byte(0)
		for ; i < len(s) && (quote != 0 || strings.IndexByte(blanks, s[i]) < 0); i++ {
			c := s[i]
			switch {
			case c == quote:
				quote = 0
			case quote == 0 && (c == '"' || c == '\''):
				quote = c
			case c == '\\' && quote != '\'':
				i++
				if i == len(s) {
					return nil, false
				}
				if quote == '"' && strings.IndexByte("$`\"\\\n", s[i]) < 0 {
					word.WriteByte('\\')
				}
				if s[i] != '\n' {
					word.WriteByte(s[i])
				}
			default:
				word.WriteByte(c)
			}
		}
		if quote != 0 {
			return nil, false
		}
		words = append(words, word.String())
	}
	return words, true
}

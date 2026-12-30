package collect

import (
	"slices"
	"strconv"
	"strings"
	"unicode/utf8"

	"github.com/volodymyrdovhan/abri/internal/agents/codex"
	"github.com/volodymyrdovhan/abri/internal/agents/reduce"
)

// Command rule files are Starlark. Abri never runs them: it reads only calls of prefix_rule whose
// arguments are literal strings and lists, and anything else makes the whole file unknown
// (research X16).

const (
	maxRules        = 500
	maxAlternatives = 64
	maxListDepth    = 3
)

// parseRules reads a rule file. ok is false when it holds anything Abri does not understand.
func parseRules(data []byte) (rules []codex.Rule, ok bool) {
	p := &ruleParser{text: string(data)}
	for {
		p.space()
		if p.pos >= len(p.text) {
			return rules, true
		}
		if p.name() != "prefix_rule" || !p.take('(') {
			return nil, false
		}
		var pattern []any
		var match, notMatch any
		decision := codex.DecisionAllow
		for !p.take(')') {
			key := p.name()
			if key == "" || !p.take('=') {
				return nil, false
			}
			v, valid := p.value(0)
			if !valid {
				return nil, false
			}
			switch key {
			case "pattern":
				list, isList := v.([]any)
				if !isList {
					return nil, false
				}
				pattern = list
			case "decision":
				word, isWord := v.(string)
				if !isWord || !slices.Contains([]string{codex.DecisionAllow, codex.DecisionPrompt, codex.DecisionForbidden}, word) {
					return nil, false
				}
				decision = word
			case "justification":
				if word, isWord := v.(string); !isWord || strings.TrimSpace(word) == "" {
					return nil, false
				}
			case "match":
				match = v
			case "not_match":
				notMatch = v
			default:
				return nil, false
			}
			if !p.take(',') {
				if !p.take(')') {
					return nil, false
				}
				break
			}
		}
		prefixes, valid := expand(pattern)
		if !valid || !examplesHold(prefixes, match, notMatch) {
			return nil, false
		}
		for _, prefix := range prefixes {
			rules = append(rules, codex.Rule{Prefix: reduce.Words(prefix), Decision: decision})
		}
		if len(rules) > maxRules {
			return nil, false
		}
	}
}

// expand turns a pattern, whose elements are words or lists of alternative words, into the word
// prefixes it matches.
func expand(pattern []any) ([][]string, bool) {
	if len(pattern) == 0 {
		return nil, false
	}
	out := [][]string{{}}
	for _, element := range pattern {
		var words []string
		switch e := element.(type) {
		case string:
			words = []string{e}
		case []any:
			for _, item := range e {
				w, ok := item.(string)
				if !ok {
					return nil, false
				}
				words = append(words, w)
			}
		}
		if len(words) == 0 || len(out)*len(words) > maxAlternatives {
			return nil, false
		}
		var next [][]string
		for _, prefix := range out {
			for _, w := range words {
				next = append(next, append(slices.Clone(prefix), w))
			}
		}
		out = next
	}
	return out, true
}

type ruleParser struct {
	text string
	pos  int
}

// space skips blanks and comments.
func (p *ruleParser) space() {
	for p.pos < len(p.text) {
		switch p.text[p.pos] {
		case ' ', '\t', '\r', '\n':
			p.pos++
		case '#':
			for p.pos < len(p.text) && p.text[p.pos] != '\n' {
				p.pos++
			}
		default:
			return
		}
	}
}

func (p *ruleParser) take(c byte) bool {
	p.space()
	if p.pos < len(p.text) && p.text[p.pos] == c {
		p.pos++
		return true
	}
	return false
}

func (p *ruleParser) name() string {
	p.space()
	start := p.pos
	for p.pos < len(p.text) {
		c := p.text[p.pos]
		if c != '_' && (c < 'a' || c > 'z') && (c < 'A' || c > 'Z') {
			break
		}
		p.pos++
	}
	return p.text[start:p.pos]
}

// simpleEscapes are the one-letter escapes of a Starlark string.
var simpleEscapes = map[byte]byte{'n': '\n', 'r': '\r', 't': '\t', 'a': '\a', 'b': '\b', 'f': '\f', 'v': '\v', '"': '"', '\'': '\'', '\\': '\\'}

// escape reads what follows a backslash, the position being on it, as Codex's Starlark lexer
// does (starlark_syntax 0.14.2): an unknown escape keeps its backslash, and a backslash before a
// line end joins the lines. The position is left on the last byte read.
func (p *ruleParser) escape(b *strings.Builder) bool {
	p.pos++
	if p.pos >= len(p.text) {
		return false
	}
	c := p.text[p.pos]
	if r, ok := simpleEscapes[c]; ok {
		b.WriteByte(r)
		return true
	}
	switch {
	case c == '\n':
		return true
	case c == '\r':
		p.pos++
		return p.pos < len(p.text) && p.text[p.pos] == '\n'
	case c == 'x':
		return p.codePoint(b, p.pos+1, 2, 2, 16)
	case c == 'u':
		return p.codePoint(b, p.pos+1, 4, 4, 16)
	case c == 'U':
		return p.codePoint(b, p.pos+1, 8, 8, 16)
	case c >= '0' && c <= '7':
		return p.codePoint(b, p.pos, 1, 3, 8)
	}
	b.WriteByte('\\')
	b.WriteByte(c)
	return true
}

// codePoint writes the character written as between least and most digits from start.
func (p *ruleParser) codePoint(b *strings.Builder, start, least, most, base int) bool {
	end := start
	for end < len(p.text) && end-start < most {
		if _, err := strconv.ParseUint(p.text[end:end+1], base, 8); err != nil {
			break
		}
		end++
	}
	if end-start < least {
		return false
	}
	n, err := strconv.ParseUint(p.text[start:end], base, 32)
	if err != nil || n > utf8.MaxRune || !utf8.ValidRune(rune(n)) {
		return false
	}
	b.WriteRune(rune(n))
	p.pos = end - 1
	return true
}

// value reads a string or a list of values.
func (p *ruleParser) value(depth int) (any, bool) {
	p.space()
	if p.pos >= len(p.text) {
		return nil, false
	}
	switch quote := p.text[p.pos]; quote {
	case '"', '\'':
		var b strings.Builder
		for p.pos++; p.pos < len(p.text); p.pos++ {
			switch c := p.text[p.pos]; c {
			case quote:
				p.pos++
				return b.String(), true
			case '\n':
				return nil, false
			case '\\':
				if !p.escape(&b) {
					return nil, false
				}
			default:
				b.WriteByte(c)
			}
		}
		return nil, false
	case '[':
		if depth >= maxListDepth {
			return nil, false
		}
		p.pos++
		list := []any{}
		for !p.take(']') {
			v, ok := p.value(depth + 1)
			if !ok {
				return nil, false
			}
			list = append(list, v)
			if !p.take(',') {
				if !p.take(']') {
					return nil, false
				}
				break
			}
		}
		return list, true
	default:
		return nil, false
	}
}

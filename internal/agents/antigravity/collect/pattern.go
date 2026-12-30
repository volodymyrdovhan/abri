package collect

import (
	"path"
	"regexp"
	"regexp/syntax"
	"slices"
	"strings"

	"github.com/volodymyrdovhan/abri/internal/agents/antigravity"
	"github.com/volodymyrdovhan/abri/internal/agents/reduce"
)

// pattern is the text of a regex: command rule. The documentation describes two readings, one pattern
// for each word a command starts with and one for the whole line (research G10); either may be the one
// that lets a command run. The text is not kept.
type pattern struct {
	text string
	line *regexp.Regexp
	// words are nil when one of them is no pattern by itself.
	words []*regexp.Regexp
}

func anchored(text string) *regexp.Regexp {
	re, err := regexp.Compile("^(?:" + text + ")$")
	if err != nil {
		return nil
	}
	return re
}

func newPattern(text string) pattern {
	p := pattern{text: text, line: anchored(text)}
	for _, word := range strings.Fields(text) {
		re := anchored(word)
		if re == nil {
			p.words = nil
			break
		}
		p.words = append(p.words, re)
	}
	return p
}

func (p pattern) matches(command string) bool {
	if p.line != nil && p.line.MatchString(command) {
		return true
	}
	words := strings.Fields(command)
	if len(p.words) == 0 || len(p.words) > len(words) {
		return false
	}
	for i, re := range p.words {
		if !re.MatchString(words[i]) {
			return false
		}
	}
	return true
}

// every says whether the pattern is written to take in any text, such as .* or ^(.+)$.
func (p pattern) every() bool {
	re, err := syntax.Parse(p.text, syntax.Perl)
	return err == nil && anyText(re.Simplify())
}

func anyText(re *syntax.Regexp) bool {
	parts := []*syntax.Regexp{re}
	if re.Op == syntax.OpConcat {
		parts = slices.DeleteFunc(slices.Clone(re.Sub), func(s *syntax.Regexp) bool {
			return s.Op == syntax.OpBeginText || s.Op == syntax.OpEndText
		})
	}
	if len(parts) != 1 {
		return false
	}
	part := parts[0]
	if part.Op == syntax.OpCapture {
		return anyText(part.Sub[0])
	}
	repeated := part.Op == syntax.OpStar || part.Op == syntax.OpPlus
	return repeated && (part.Sub[0].Op == syntax.OpAnyCharNotNL || part.Sub[0].Op == syntax.OpAnyChar)
}

// anyName says whether the pattern takes in a program that does not exist, so that it names none.
func (p pattern) anyName() bool {
	return slices.ContainsFunc([]string{"abriprobe", "abriprobe x", "abri-probe --x /y"}, p.matches)
}

// prints says whether the pattern lets a program that prints files run on any file, or perhaps on some.
func (p pattern) prints(readers []string) antigravity.Printing {
	out := antigravity.PrintsNothing
	for _, reader := range readers {
		for _, program := range []string{reader, "/bin/" + reader, "/usr/bin/" + reader} {
			if p.matches(program + " /abri/probe") {
				return antigravity.PrintsAny
			}
			// Without a pattern for the first word, one that names the program may start with it.
			if len(p.words) > 0 && p.words[0].MatchString(program) || len(p.words) == 0 && strings.Contains(p.text, reader) {
				out = antigravity.PrintsSome
			}
		}
	}
	return out
}

// wordsPrint says the same of the words a command starts with: a rule that names a file lets others
// follow it, and a program whose name was not kept may be any.
func wordsPrint(words, readers []string) antigravity.Printing {
	switch {
	case len(words) == 0:
		return antigravity.PrintsNothing
	case words[0] == reduce.Reduced:
		return antigravity.PrintsSome
	case !slices.Contains(readers, path.Base(words[0])):
		return antigravity.PrintsNothing
	case len(words) == 1:
		return antigravity.PrintsAny
	}
	return antigravity.PrintsSome
}

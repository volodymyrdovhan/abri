// Package reduce holds the reductions every agent applies to untrusted configuration before it
// becomes a fact: it drops secret values, keeps their form, and recognises package runners. It
// does no I/O.
package reduce

import (
	"crypto/sha256"
	"encoding/hex"
	"net/url"
	"path"
	"regexp"
	"slices"
	"strings"
)

// Forms of a value. The value itself is never kept.
const (
	FormReference          = "reference"
	FormReferenceDefault   = "reference-with-default"
	FormTemplatedReference = "templated-reference"
	FormTemplatedDefault   = "templated-reference-with-default"
	FormUnknown            = "unknown"
	FormLiteral            = "literal"
	FormEmpty              = "empty"
)

// Forms a reduced value takes in command text (research R15).
const (
	maskLiteral         = "<literal>"
	maskReference       = "<reference>"
	maskRefDefault      = "<reference-with-default>"
	maskTemplate        = "<templated-reference>"
	maskTemplateDefault = "<templated-reference-with-default>"
	maskUnknown         = "<unknown>"
	maskEmpty           = "<empty>"
)

var (
	// urlUserInfo covers the entire user-info field, including a username without a password.
	urlUserInfo = regexp.MustCompile(`([A-Za-z][A-Za-z0-9+.-]*://)[^/\s?#]*@`)
	// queryParameter is one name=value pair of a URL query string.
	queryParameter = regexp.MustCompile(`([?&])([^=&#\s"']+)=([^&#\s"']*)`)
	// assignment is a NAME=value word or a --flag=value word.
	assignment = regexp.MustCompile(`^-{0,2}[A-Za-z_][A-Za-z0-9_-]*$`)
	// bareFlag is a word that is only a flag, whose value is the next word.
	bareFlag = regexp.MustCompile(`^-{1,2}[A-Za-z][A-Za-z0-9-]*$`)
	// ShellReference is a whole value that is $VAR.
	ShellReference = regexp.MustCompile(`^\$[A-Za-z_][A-Za-z0-9_]*$`)
	// referencePattern accepts one expansion without nested expressions. The default is never kept.
	referencePattern     = regexp.MustCompile(`^\$\{([A-Za-z_][A-Za-z0-9_]*)(:-([^{}$]*))?\}$`)
	referenceNamePattern = regexp.MustCompile(`\$\{([A-Za-z_][A-Za-z0-9_]*)`)
)

// Arguments applies the same cross-word flag masking to every source.
func Arguments(args, names []string) []string {
	var out []string
	maskNext := false
	for _, arg := range args {
		if maskNext {
			out = append(out, Mask(arg))
			maskNext = false
			continue
		}
		word, next := Word(arg, names)
		out = append(out, Command(word, names))
		maskNext = next
	}
	return out
}

func HasCredentialReference(value string, names []string) bool {
	for _, match := range referenceNamePattern.FindAllStringSubmatch(value, -1) {
		if CredentialNamed(match[1], names) {
			return true
		}
	}
	return false
}

// ValueForm retains only the form and variable name, never the default or the whole value.
// Settings env is still copied as written by Claude Code: a reference is a structural form.
func ValueForm(value string) (string, string) {
	if value == "" {
		return FormEmpty, ""
	}
	templated := len(value) >= len("Bearer ") && strings.EqualFold(value[:len("Bearer ")], "Bearer ")
	if templated {
		value = value[len("Bearer "):]
		if ShellReference.MatchString(value) {
			return FormTemplatedReference, value[1:]
		}
	}
	match := referencePattern.FindStringSubmatch(value)
	if len(match) > 0 {
		if templated {
			if match[3] != "" {
				return FormTemplatedDefault, match[1]
			}
			return FormTemplatedReference, match[1]
		}
		if match[3] != "" {
			return FormReferenceDefault, match[1]
		}
		return FormReference, match[1]
	}
	if strings.Contains(value, "${") {
		return FormUnknown, ""
	}
	return FormLiteral, ""
}

// CredentialNamed matches a setting name against the rule pack's patterns, ignoring case.
func CredentialNamed(name string, patterns []string) bool {
	upper := strings.ToUpper(name)
	for _, p := range patterns {
		if ok, err := path.Match(strings.ToUpper(p), upper); err == nil && ok {
			return true
		}
	}
	return false
}

// Command drops the secret-bearing parts of a command-like string and keeps the rest
// (research R15): the user-info password of a URL, the value of a credential-named query
// parameter, the value of a credential-named NAME=value or --flag=value word, the value after a
// credential-named flag, and the value of a credential-named header. Each becomes its form.
// Wildcards stay, so the text still classifies as it did.
func Command(text string, credentialNames []string) string {
	text = urlUserInfo.ReplaceAllString(text, "${1}"+maskLiteral+"@")
	text = queryParameter.ReplaceAllStringFunc(text, func(m string) string {
		parts := queryParameter.FindStringSubmatch(m)
		name, nameErr := url.QueryUnescape(parts[2])
		value, valueErr := url.QueryUnescape(parts[3])
		if nameErr != nil || valueErr != nil {
			return parts[1] + parts[2] + "=" + maskUnknown
		}
		if mustMask(name, value, credentialNames) {
			return parts[1] + parts[2] + "=" + Mask(value)
		}
		return m
	})
	var b strings.Builder
	maskNext := false
	ForEachSegment(text, func(seg Segment) {
		word := seg.Text
		switch {
		case seg.Blank:
		case maskNext:
			// Whatever follows a credential-named flag is its value, even when it starts with a
			// dash: failing closed costs a masked flag at worst.
			word, maskNext = Mask(word), false
		default:
			word, maskNext = Word(word, credentialNames)
		}
		b.WriteString(word)
	})
	return b.String()
}

// Word reduces one word; expectValue says the next word is the value of a credential-named
// flag.
func Word(word string, credentialNames []string) (reduced string, expectValue bool) {
	quote, inner := "", word
	if word != "" && (word[0] == '"' || word[0] == '\'') {
		quote = word[:1]
		inner = strings.TrimSuffix(word[1:], quote)
	}
	if name, value, ok := strings.Cut(inner, "="); ok && assignment.MatchString(name) && mustMask(name, value, credentialNames) {
		return quote + name + "=" + Mask(value) + quote, false
	}
	if name, value, ok := strings.Cut(inner, ":"); ok && !strings.HasPrefix(value, "//") && assignment.MatchString(name) && CredentialNamed(Normalise(name), credentialNames) {
		return quote + name + ": " + Mask(strings.TrimSpace(value)) + quote, false
	}
	if mustMask("", inner, credentialNames) {
		return quote + Mask(inner) + quote, false
	}
	if bareFlag.MatchString(word) && CredentialNamed(Normalise(word), credentialNames) {
		return word, true
	}
	return word, false
}

// mustMask includes credential-named variables in references even under an ordinary field name.
// Ambiguous expansion syntax is masked rather than copied into a report.
func mustMask(name, value string, credentialNames []string) bool {
	form, variable := ValueForm(strings.Trim(value, `"'`))
	return CredentialNamed(Normalise(name), credentialNames) ||
		CredentialNamed(variable, credentialNames) || form == "unknown"
}

// Mask gives the form of a value, keeping its wildcards.
func Mask(value string) string {
	bare := strings.Trim(value, `"'`)
	switch {
	case bare == "":
		return maskEmpty
	case ShellReference.MatchString(bare):
		return maskReference
	}
	form, _ := ValueForm(bare)
	switch form {
	case "reference":
		return maskReference
	case "reference-with-default":
		return maskRefDefault
	case "templated-reference":
		return maskTemplate
	case "templated-reference-with-default":
		return maskTemplateDefault
	case "unknown":
		return maskUnknown
	}
	var b strings.Builder
	inLiteral := false
	for _, r := range value {
		if r == '*' {
			if inLiteral {
				b.WriteString(maskLiteral)
				inLiteral = false
			}
			b.WriteByte('*')
		} else {
			inLiteral = true
		}
	}
	if inLiteral {
		b.WriteString(maskLiteral)
	}
	return b.String()
}

// Normalise makes a flag, header or variable name comparable with the credential patterns:
// --api-key and X-Api-Key become API_KEY forms.
func Normalise(name string) string {
	return strings.ReplaceAll(strings.TrimLeft(name, "-"), "-", "_")
}

// Segment is a run of blanks or a word; a quoted stretch stays inside its word.
type Segment struct {
	Text  string
	Blank bool
}

func ForEachSegment(s string, emit func(Segment)) {
	var quote rune
	start, blank := 0, false
	for i, r := range s {
		isBlank := quote == 0 && (r == ' ' || r == '\t')
		switch {
		case quote != 0:
			if r == quote {
				quote = 0
			}
		case r == '"' || r == '\'':
			quote = r
		}
		if i > 0 && isBlank != blank {
			emit(Segment{s[start:i], blank})
			start = i
		}
		blank = isBlank
	}
	if s != "" {
		emit(Segment{s[start:], blank})
	}
}

// NameListFingerprint identifies a credential-name list: identities computed under different
// lists are not compared.
func NameListFingerprint(names []string) string {
	sorted := slices.Clone(names)
	slices.Sort(sorted)
	sum := sha256.Sum256([]byte(strings.Join(sorted, "\n")))
	return hex.EncodeToString(sum[:])
}

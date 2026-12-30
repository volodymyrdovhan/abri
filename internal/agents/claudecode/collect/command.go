package collect

import (
	"net/url"
	"regexp"
	"strings"

	"github.com/volodymyrdovhan/abri/internal/agents/claudecode"
	"github.com/volodymyrdovhan/abri/internal/agents/reduce"
)

var (
	bareFlag   = regexp.MustCompile(`^-{1,2}[A-Za-z][A-Za-z0-9-]*$`)
	assignment = regexp.MustCompile(`^-{0,2}[A-Za-z_][A-Za-z0-9_-]*$`)
)

// credentialValue retains only a field name and form. It never returns value.
func credentialValue(name, value string, patterns []string, force bool) (claudecode.EnvEntry, bool) {
	value = strings.Trim(value, `"'`)
	form, variable := valueForm(value)
	if shellReference.MatchString(value) {
		form, variable = claudecode.FormReference, value[1:]
	}
	named := force || credentialNamed(normalise(name), patterns) || credentialNamed(variable, patterns) || hasCredentialReference(value, patterns)
	return claudecode.EnvEntry{Name: name, Form: form, CredentialNamed: named}, named
}

// commandCredentials recognises named flags and assignments, not arbitrary
// positional arguments. It runs before the command text is reduced.
func commandCredentials(words []string, patterns []string) []claudecode.EnvEntry {
	var out []claudecode.EnvEntry
	for i := 0; i < len(words); i++ {
		word := strings.Trim(words[i], `"'`)
		if strings.Contains(word, "://") {
			out = append(out, urlCredentials(word, patterns)...)
			continue
		}
		if name, value, ok := strings.Cut(word, "="); ok && assignment.MatchString(name) {
			if entry, keep := credentialValue(name, value, patterns, false); keep {
				out = append(out, entry)
			}
			continue
		}
		form, variable := valueForm(word)
		if variable != "" && credentialNamed(variable, patterns) || hasCredentialReference(word, patterns) {
			name := variable
			if name == "" {
				name = "reference"
			}
			out = append(out, claudecode.EnvEntry{Name: name, Form: form, CredentialNamed: true})
			continue
		}
		if bareFlag.MatchString(word) && credentialNamed(normalise(word), patterns) {
			value := ""
			if i+1 < len(words) {
				i++
				value = words[i]
			}
			entry, _ := credentialValue(word, value, patterns, true)
			out = append(out, entry)
		}
	}
	return out
}

func textCommandCredentials(text string, patterns []string) []claudecode.EnvEntry {
	var words []string
	overLimit := false
	forEachSegment(text, func(part segment) {
		if !part.Blank {
			if len(words) < maxExtensionEntries {
				words = append(words, part.Text)
			} else {
				overLimit = true
			}
		}
	})
	out := commandCredentials(words, patterns)
	if overLimit {
		out = append(out, claudecode.EnvEntry{Name: "command", Form: claudecode.FormUnknown, CredentialNamed: true})
	}
	return out
}

func credentialLocation(entries []claudecode.EnvEntry, key string) []claudecode.EnvEntry {
	for i := range entries {
		entries[i].Key = key
	}
	return entries
}

// urlCredentials retains no URL path, user-info or query value.
func urlCredentials(value string, patterns []string) []claudecode.EnvEntry {
	var out []claudecode.EnvEntry
	if u, err := url.Parse(value); err == nil && u.User != nil {
		entry, _ := credentialValue("url-userinfo", u.User.String(), patterns, true)
		out = append(out, entry)
	} else if err != nil {
		_, authority, hasScheme := strings.Cut(value, "://")
		if hasScheme {
			authority, _, _ = strings.Cut(authority, "/")
			authority, _, _ = strings.Cut(authority, "?")
			if _, _, hasUser := strings.Cut(authority, "@"); hasUser {
				out = append(out, claudecode.EnvEntry{Name: "url-userinfo", Form: claudecode.FormUnknown, CredentialNamed: true})
			}
		}
	}
	_, query, found := strings.Cut(value, "?")
	if !found {
		return out
	}
	query, _, _ = strings.Cut(query, "#")
	for i := 0; query != ""; i++ {
		if i >= maxExtensionEntries {
			out = append(out, claudecode.EnvEntry{Name: "url-query", Form: claudecode.FormUnknown, CredentialNamed: true})
			break
		}
		item, rest, _ := strings.Cut(query, "&")
		query = rest
		name, raw, ok := strings.Cut(item, "=")
		if !ok {
			continue
		}
		decodedName, nameErr := url.QueryUnescape(name)
		decodedValue, valueErr := url.QueryUnescape(raw)
		if nameErr != nil {
			out = append(out, claudecode.EnvEntry{Name: "url-query", Form: claudecode.FormUnknown, CredentialNamed: true})
			continue
		}
		entry, keep := credentialValue(decodedName, decodedValue, patterns, false)
		if valueErr != nil && (credentialNamed(normalise(decodedName), patterns) || hasCredentialReference(raw, patterns)) {
			entry.Form, entry.CredentialNamed, keep = claudecode.FormUnknown, true, true
		}
		if keep {
			out = append(out, entry)
		}
	}
	return out
}

// reduceRule reduces the command-like text inside a permission rule such as Bash(...), keeping
// the tool name and the brackets.
func reduceRule(rule string, credentialNames []string) string {
	if open := strings.IndexByte(rule, '('); open > 0 && strings.HasSuffix(rule, ")") {
		return rule[:open+1] + reduceCommand(rule[open+1:len(rule)-1], credentialNames) + ")"
	}
	return reduceCommand(rule, credentialNames)
}

func reduceCommand(text string, credentialNames []string) string {
	return reduce.Command(text, credentialNames)
}

func reduceArguments(args, names []string) []string { return reduce.Arguments(args, names) }

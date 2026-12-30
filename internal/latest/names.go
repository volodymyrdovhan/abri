package latest

import (
	"regexp"
	"strings"

	"github.com/volodymyrdovhan/abri/internal/agents/reduce"
	"github.com/volodymyrdovhan/abri/internal/facts"
)

var (
	// npmName is the form of a name the public npm registry accepts for new packages: it never
	// starts with a dot or an underscore, so no name can be a relative path.
	npmName = regexp.MustCompile(`^(@[a-z0-9~-][a-z0-9._~-]*/)?[a-z0-9~-][a-z0-9._~-]*$`)
	// pypiName is the form of the packaging specification, and separators are what its
	// normalisation folds into one hyphen.
	pypiName   = regexp.MustCompile(`^[A-Za-z0-9]([A-Za-z0-9._-]*[A-Za-z0-9])?$`)
	separators = regexp.MustCompile(`[-_.]+`)
)

// maxName is the npm registry's limit, applied to PyPI names too.
const maxName = 214

// parse gives the package a use references, with the version it fixes when it fixes one.
func parse(u facts.PackageUse) (Package, string, bool) {
	if u.Reference == "" || u.Reference == "unknown" || withheld(u.Reference) {
		return Package{}, "", false
	}
	program, _, _ := strings.Cut(u.Launcher, " ")
	switch reduce.Ecosystem(program) {
	case "npm":
		name, version := cutNPM(u.Reference)
		return Package{facts.RegistryNPM, name}, version, validNPM(name)
	case "python":
		name, version := cutPython(u.Reference)
		normalised, ok := NormalisePyPI(name)
		return Package{facts.RegistryPyPI, normalised}, version, ok
	case facts.RegistryDocker, facts.RegistryGo:
		// Listed as not checked; nothing of them is ever sent.
		return Package{program, u.Reference}, "", len(u.Reference) <= maxName
	}
	return Package{}, "", false
}

// candidates are the names a word could be, on either registry.
func candidates(word string) []Package {
	if withheld(word) {
		return nil
	}
	var out []Package
	// A short option may carry its value attached, as -p@acme/tool.
	if len(word) > 2 && word[0] == '-' && word[1] != '-' {
		out = candidates(word[2:])
	}
	// An alias, as alias@npm:@acme/tool, names the package after "npm:".
	if _, target, ok := strings.Cut(word, "@npm:"); ok {
		out = append(out, candidates(target)...)
	}
	if name, _ := cutNPM(strings.TrimPrefix(word, "npm:")); validNPM(name) {
		out = append(out, Package{facts.RegistryNPM, name})
	}
	if name, _ := cutPython(word); name != "" {
		if normalised, ok := NormalisePyPI(name); ok {
			out = append(out, Package{facts.RegistryPyPI, normalised})
		}
	}
	return out
}

// withheld says a text holds a part Abri masked or keeps from outputs.
func withheld(s string) bool {
	return strings.ContainsAny(s, "<>$") && (strings.Contains(s, "<literal>") || strings.Contains(s, "<unknown>") ||
		strings.Contains(s, "$") || strings.Contains(s, reduce.IdentityPlaceholder)) ||
		reduce.ProtectIdentity(s) != s
}

func cutNPM(spec string) (name, version string) {
	// A scope also starts with "@", so the version follows the last one that is not first.
	if i := strings.LastIndexByte(spec, '@'); i > 0 {
		return spec[:i], spec[i+1:]
	}
	return spec, ""
}

func validNPM(name string) bool { return len(name) <= maxName && npmName.MatchString(name) }

// cutPython splits a requirement or a uvx target into its name and the one version it fixes, if
// the offline parser said it fixes one.
func cutPython(spec string) (name, version string) {
	i := strings.IndexAny(spec, "@=<>~![")
	if i < 0 {
		return spec, ""
	}
	rest := spec[i:]
	// Extras, as in pkg[e]@1.0, are no part of the version.
	if end := strings.IndexByte(rest, ']'); rest[0] == '[' && end >= 0 {
		rest = rest[end+1:]
	}
	return spec[:i], strings.TrimPrefix(strings.TrimPrefix(rest, "@"), "==")
}

// NormalisePyPI folds a name as the packaging specification says, and reports false for a text that
// is no name.
func NormalisePyPI(name string) (string, bool) {
	if len(name) > maxName || !pypiName.MatchString(name) {
		return "", false
	}
	return strings.ToLower(separators.ReplaceAllString(name, "-")), true
}

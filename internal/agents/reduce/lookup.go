package reduce

import (
	"slices"
	"strings"

	"github.com/volodymyrdovhan/abri/internal/facts"
)

// Lookup says what the latest version check may make of one launch command (spec v0.1-12 FR-004).
// The offline parser's verdict is not enough: a name may be looked up only when nothing before the
// started command can change where the package comes from. It reports false for a command that
// names no package runner and no other tool that installs packages; such a tool gives only the
// words that must be held back. shell says the command is a line a shell runs, as a hook's is.
func Lookup(command string, args, supported []string, shell bool) (facts.PackageUse, bool) {
	words, metacharacters := []string{command}, false
	if shell {
		words = strings.Fields(command)
		metacharacters = strings.ContainsAny(command, ";&|`$\n\r<>\\\"'(){}*?")
	}
	if len(words) == 0 {
		return facts.PackageUse{}, false
	}
	program, rest := words[0], append(slices.Clone(words[1:]), args...)
	parsed := PackageRunner(program, rest, supported)
	// A runner that is not the command itself, as after env, cd or sh -c, was read by nothing.
	inner := innerRunner(append(slices.Clone(words), args...), supported)
	if !parsed.Recognised && inner == "" {
		// npm exec or uv tool run may name a private source: its words are never sent.
		all := hintWords(words, args)
		i := slices.IndexFunc(all, installs)
		if i < 0 {
			return facts.PackageUse{}, false
		}
		return facts.PackageUse{Launcher: base(all[i]), Fixed: "unknown", Words: all}, true
	}
	use := facts.PackageUse{Launcher: parsed.Launcher, Fixed: "unknown"}
	if parsed.Recognised && parsed.Pkg != "unknown" {
		use.Reference, use.Fixed = parsed.Pkg, parsed.Result
	}
	if !parsed.Recognised {
		use.Launcher = inner
	}
	use.Unsupported = parsed.Recognised && !covered(parsed.Launcher)
	simple := parsed.Recognised && !metacharacters && use.Reference != "" && (use.Fixed == "yes" || use.Fixed == "no")
	switch {
	case use.Unsupported:
		// Nothing of another launcher is ever sent. A command in a simple form says nothing about
		// the source, so it holds no name back.
		if !simple {
			use.Words = hintWords(words, args)
		}
	case simple && eligible(parsed.Launcher, rest):
		use.Lookup = true
	default:
		use.Words = hintWords(words, args)
	}
	return use, true
}

// covered are the launchers whose references are looked up.
func covered(launcher string) bool {
	return launcher == "npx" || launcher == "uvx" || launcher == "pipx run"
}

// eligible allows only -y, --yes and -- before an npx package, and no option before a uvx or pipx
// package but --from or --spec, whose next two words are the package and a command that is not an
// option.
func eligible(launcher string, args []string) bool {
	source := ""
	switch launcher {
	case "npx":
		for len(args) > 0 && (args[0] == "-y" || args[0] == "--yes" || args[0] == "--") {
			args = args[1:]
		}
		return len(args) > 0 && !strings.HasPrefix(args[0], "-")
	case "uvx":
		source = "--from"
	case "pipx run":
		if len(args) == 0 || args[0] != "run" {
			return false
		}
		args, source = args[1:], "--spec"
	default:
		return false
	}
	if len(args) == 0 {
		return false
	}
	if args[0] == source {
		return len(args) >= 3 && !strings.HasPrefix(args[1], "-") && !strings.HasPrefix(args[2], "-")
	}
	return !strings.HasPrefix(args[0], "-")
}

// innerRunner names the first word that is a supported runner, wherever it stands.
func innerRunner(words, supported []string) string {
	for _, word := range hintWords(words, nil) {
		name := base(word)
		if name != "go" && name != "docker" && slices.Contains(supported, name) {
			return name
		}
	}
	return ""
}

func base(word string) string { return word[strings.LastIndexByte(word, '/')+1:] }

// installs says a word names a tool that installs packages but is no covered runner.
func installs(word string) bool {
	switch base(word) {
	case "npm", "pnpm", "yarn", "bun", "uv", "pip", "pip3", "poetry", "pdm":
		return true
	}
	return false
}

// hintWords splits a command into everything that could be a package name: at blanks, quotes,
// shell separators and the equals sign of an option.
func hintWords(words, args []string) []string {
	var out []string
	for _, word := range append(slices.Clone(words), args...) {
		out = append(out, strings.FieldsFunc(word, func(r rune) bool { return strings.ContainsRune(" \t\r\n\"'`;&|()=<>{}", r) })...)
	}
	return out
}

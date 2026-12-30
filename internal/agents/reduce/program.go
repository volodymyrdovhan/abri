package reduce

import (
	"slices"
	"strings"
)

// UnknownProgram stands for a program whose name cannot be told apart from a path or an argument.
const UnknownProgram = maskUnknown

// notInAName are the characters that show a word is more than a program's name: shell syntax, an
// assignment, a URL or a path with an escaped space.
const notInAName = "/\\=$(){};&|<>\"'` \t\r\n"

// Program keeps at most the base name of the program a server or notify entry starts, which is one
// word of the entry, so a space in it belongs to a folder or an argument.
func Program(path string, credentialNames []string) string {
	if path == "" {
		return ""
	}
	name := path
	if words := strings.Fields(path); len(words) != 1 || words[0] != path {
		// Which part is the program is not knowable once a path is involved.
		switch {
		case len(words) == 0:
			return UnknownProgram
		case !strings.ContainsAny(path, `/\`):
			name = words[0]
		case !inBundle(path, words):
			return UnknownProgram
		}
	}
	if strings.Contains(name, "://") {
		return UnknownProgram
	}
	name = name[strings.LastIndexByte(name, '/')+1:]
	if name == "" || strings.ContainsAny(name, notInAName) {
		return UnknownProgram
	}
	return Command(name, credentialNames)
}

// inBundle says whether the spaces of an absolute path are all in the folders of a macOS
// application, so that what follows the last separator is the program and not an argument.
func inBundle(path string, words []string) bool {
	i := strings.LastIndex(path, ".app/")
	return i >= 0 && path[0] == '/' && !strings.ContainsAny(path[i:], " \t\r\n") &&
		!slices.ContainsFunc(words[1:], func(w string) bool { return w[0] == '/' || w[0] == '-' })
}

// ShellProgram is Program for a command line that a shell runs: its first word.
func ShellProgram(command string, credentialNames []string) string {
	first := ""
	ForEachSegment(command, func(s Segment) {
		if first == "" && !s.Blank {
			first = s.Text
		}
	})
	if n := len(first); n > 1 && (first[0] == '"' || first[0] == '\'') && first[n-1] == first[0] {
		first = first[1 : n-1]
	}
	// An assignment before the program holds a value, not a name.
	if strings.Contains(first, "=") {
		return UnknownProgram
	}
	return Program(first, credentialNames)
}

// RecoverProgram gives the base name of a command an older Abri kept with its folders. That Abri
// cut a command at its first space, so the last part may be a folder such as a user's name: it is
// taken for a program only in a bin folder or with the ending of a script.
func RecoverProgram(kept string) (string, bool) {
	// An assignment holds a value, whatever its end looks like.
	if strings.Contains(kept, "=") {
		return "", false
	}
	name := Program(kept, nil)
	folders := strings.Split(kept, "/")
	inBin := len(folders) > 1 && (folders[len(folders)-2] == "bin" || folders[len(folders)-2] == "sbin")
	if name == UnknownProgram || !inBin && !scriptFile.MatchString(name) {
		return "", false
	}
	return name, true
}

// IsProgramName says whether a kept command is a bare name or a mask, as Program gives it. An
// older Abri kept the first word with its folders.
func IsProgramName(kept string) bool {
	switch kept {
	case "", maskUnknown, maskLiteral, maskReference:
		return true
	}
	return !strings.ContainsAny(kept, notInAName)
}

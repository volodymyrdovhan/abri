package claudecode

import (
	"path"
	"strings"
)

// PathBases says what the paths of one settings file are relative to (spec FR-223, FR-229).
// A directory that is empty is not known where the file is read: a path relative to it is
// uncertain. Nothing here touches the file system: paths are only joined and compared as text.
type PathBases struct {
	// Home is the user's home directory.
	Home string
	// HomeAsNamed is the home as the environment names it, when its letter case is not that of Home.
	// An absolute path in that spelling is taken for one below Home.
	HomeAsNamed string
	// SettingsDir is what a "/path" rule specifier is relative to: the primary working directory
	// in project and local files, the configuration home in user settings.
	SettingsDir string
	// CwdDir is what a relative rule specifier or additional directory is relative to: the
	// project, and unknown in user and managed settings.
	CwdDir string
	// SandboxDir is what a relative sandbox path is relative to: the project root in project
	// files and the configuration home in user settings.
	SandboxDir string
}

// absolute is an absolute path without its leading slashes, with the home spelled as Home is.
func (pc PathBases) absolute(text string) string {
	pattern := strings.TrimLeft(text, "/")
	if pc.HomeAsNamed == "" {
		return pattern
	}
	if rest, ok := strings.CutPrefix("/"+pattern, pc.HomeAsNamed); ok && (rest == "" || rest[0] == '/') {
		return strings.TrimLeft(pc.Home, "/") + rest
	}
	return pattern
}

// Rule resolves a Read or Edit path specifier by the permissions page's anchors:
// "//x" is absolute, "~/x" is under the home directory, "/x" is under the settings source's
// directory and "x" or "./x" under the working directory.
func (pc PathBases) Rule(text string) PathEntry {
	e := PathEntry{Text: text}
	switch {
	case strings.HasPrefix(text, "//"):
		e.Anchor, e.Base, e.Pattern = AnchorAbsolute, "/", pc.absolute(text)
	case text == "~" || strings.HasPrefix(text, "~/"):
		e.Anchor, e.Base, e.Pattern = AnchorHome, pc.Home, strings.TrimPrefix(strings.TrimPrefix(text, "~"), "/")
	case strings.HasPrefix(text, "/"):
		e.Anchor, e.Base, e.Pattern = AnchorSettings, pc.SettingsDir, strings.TrimPrefix(text, "/")
	default:
		e.Anchor, e.Base, e.Pattern = AnchorCwd, pc.CwdDir, strings.TrimPrefix(text, "./")
	}
	return e
}

// Sandbox resolves a sandbox filesystem path: "/x" is absolute, "~/x" is under the home
// directory, and "." or a relative path is under the project root or the configuration home.
func (pc PathBases) Sandbox(text string) PathEntry {
	e := PathEntry{Text: text}
	switch {
	case strings.HasPrefix(text, "/"):
		e.Anchor, e.Base, e.Pattern = AnchorAbsolute, "/", pc.absolute(text)
	case text == "~" || strings.HasPrefix(text, "~/"):
		e.Anchor, e.Base, e.Pattern = AnchorHome, pc.Home, strings.TrimPrefix(strings.TrimPrefix(text, "~"), "/")
	default:
		e.Anchor, e.Base, e.Pattern = AnchorSettings, pc.SandboxDir, strings.TrimPrefix(text, "./")
	}
	if e.Pattern == "." {
		e.Pattern = ""
	}
	return e
}

// Directory resolves an additionalDirectories entry and classifies it lexically, with no link
// resolved: the home directory, an ancestor of it (including "/"), or another directory. An entry
// that cannot be resolved (empty, or relative where no project is known) is unknown.
func (pc PathBases) Directory(text string) PathEntry {
	e := PathEntry{Text: text, Class: ClassUnknown}
	switch {
	case text == "":
		return e
	case strings.HasPrefix(text, "/"):
		e.Anchor, e.Base, e.Pattern = AnchorAbsolute, "/", pc.absolute(text)
	case text == "~" || strings.HasPrefix(text, "~/"):
		e.Anchor, e.Base, e.Pattern = AnchorHome, pc.Home, strings.TrimPrefix(strings.TrimPrefix(text, "~"), "/")
	default:
		e.Anchor, e.Base, e.Pattern = AnchorCwd, pc.CwdDir, strings.TrimPrefix(text, "./")
	}
	if e.Base == "" {
		return e
	}
	abs := path.Clean(path.Join(e.Base, e.Pattern))
	home := path.Clean(pc.Home)
	switch {
	case abs == home:
		e.Class = ClassHome
	case isAncestor(abs, home):
		e.Class = ClassContainsHome
	default:
		e.Class = ClassOther
	}
	return e
}

// isAncestor reports whether dir is a proper ancestor of p, "/" included. Both are slash-separated
// absolute paths.
func isAncestor(dir, p string) bool {
	if dir == p {
		return false
	}
	if dir == "/" {
		return strings.HasPrefix(p, "/")
	}
	return strings.HasPrefix(p, dir+"/")
}

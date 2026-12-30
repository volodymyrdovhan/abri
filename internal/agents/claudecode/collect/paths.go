package collect

import (
	"path/filepath"
	"strings"

	"github.com/volodymyrdovhan/abri/internal/agents/claudecode"
)

// userPaths is the path context of a configuration home's settings.
func (c *collector) userPaths(configHome string) claudecode.PathBases {
	return claudecode.PathBases{Home: c.userHome, HomeAsNamed: c.homeAsNamed, SettingsDir: configHome, SandboxDir: configHome}
}

// projectPaths is the path context of a named project's shared and local files.
func (c *collector) projectPaths(project string) claudecode.PathBases {
	return claudecode.PathBases{Home: c.userHome, HomeAsNamed: c.homeAsNamed, SettingsDir: project, CwdDir: project, SandboxDir: project}
}

// managedPaths is the path context of managed documents: nothing relative is anchored.
func (c *collector) managedPaths() claudecode.PathBases {
	return claudecode.PathBases{Home: c.userHome, HomeAsNamed: c.homeAsNamed}
}

// reducePaths reduces the text of path entries (ADR 0002) and resolves each with resolve.
func reducePaths(l claudecode.List, credentialNames []string, resolve func(string) claudecode.PathEntry) claudecode.Paths {
	out := claudecode.Paths{State: l.State}
	for _, item := range l.Items {
		out.Items = append(out.Items, resolve(reduceCommand(item, credentialNames)))
	}
	return out
}

// onDisk spells a path below the user's home as the home is on disk. Settings, plugin records and
// variables hold the home as the environment names it, and its letter case may differ. It compares
// text only; any other path is returned as given.
func onDisk(path, homeAsNamed, home string) string {
	if homeAsNamed == "" || !filepath.IsAbs(path) {
		return path
	}
	clean := filepath.Clean(path)
	if rest, ok := strings.CutPrefix(clean, homeAsNamed); ok && (rest == "" || rest[0] == filepath.Separator) {
		return home + rest
	}
	return path
}

func (c *collector) onDisk(path string) string { return onDisk(path, c.homeAsNamed, c.userHome) }

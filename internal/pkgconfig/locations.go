package pkgconfig

import "github.com/volodymyrdovhan/abri/internal/platform"

// table is one operating system's row of the package manager configuration files the latest
// version check reads (spec v0.1-12 plan). Paths are slash-separated: home below the user's home
// directory, system below the platform root. The project files are the same everywhere.
type table struct {
	npmHome, npmSystem, pipHome, pipSystem, uvHome, uvSystem []string
}

var tables = map[platform.OS]table{
	platform.MacOS: {
		npmHome:   []string{npmFile},
		npmSystem: []string{"usr/local/etc/npmrc", "opt/homebrew/etc/npmrc"},
		pipHome:   []string{"Library/Application Support/pip/pip.conf", ".config/pip/pip.conf", ".pip/pip.conf"},
		pipSystem: []string{"Library/Application Support/pip/pip.conf", "etc/pip.conf"},
		uvHome:    []string{".config/uv/uv.toml"},
		uvSystem:  []string{"etc/uv/uv.toml"},
	},
	platform.Linux: {
		npmHome:   []string{npmFile},
		npmSystem: []string{"usr/local/etc/npmrc", "usr/etc/npmrc", "etc/npmrc"},
		pipHome:   []string{".config/pip/pip.conf", ".pip/pip.conf"},
		pipSystem: []string{"etc/pip.conf", "etc/xdg/pip/pip.conf"},
		uvHome:    []string{".config/uv/uv.toml"},
		uvSystem:  []string{"etc/uv/uv.toml", "etc/xdg/uv/uv.toml"},
	},
}

// Names of the files read in a project and its ancestors, and below a PREFIX.
const (
	npmFile       = ".npmrc"
	uvFile        = "uv.toml"
	pyprojectFile = "pyproject.toml"
	prefixNPMFile = "etc/npmrc"
	gitEntry      = ".git"
)

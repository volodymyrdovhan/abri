// Package fake is a test platform: it simulates an operating system over a temporary tree laid
// out as the fixtures are (user/, system/, managed-prefs/), so every OS row can be tested in the
// Linux dev container. Tests only.
package fake

import (
	"context"
	"errors"
	"io/fs"
	"path/filepath"
	"slices"
	"strings"

	"github.com/volodymyrdovhan/abri/internal/facts"
	"github.com/volodymyrdovhan/abri/internal/platform"
	"github.com/volodymyrdovhan/abri/internal/safefs"
)

// Platform maps anchors into Root.
type Platform struct {
	Root    string
	System  platform.OS
	Version string
	// NotOwned lists the base names of files and directories the simulated user does not own;
	// everything else is owned. A fixture lists them in modes.json (notOwned).
	NotOwned []string
	// Safefs are the options of the file reads the platform makes itself.
	Safefs safefs.Options
}

// New returns a fake platform of the given OS over root.
func New(root string, os platform.OS) Platform {
	return Platform{Root: filepath.Clean(root), System: os, Version: "test"}
}

// OS is the simulated operating system.
func (p Platform) OS() platform.OS { return p.System }

// Anchor maps an anchor into the tree.
func (p Platform) Anchor(a platform.Anchor) (string, bool) {
	switch a {
	case platform.AnchorRoot:
		return p.Root, true
	case platform.AnchorHome:
		return filepath.Join(p.Root, "user"), true
	case platform.AnchorSystemConfig, platform.AnchorProgramFiles:
		return filepath.Join(p.Root, "system"), true
	case platform.AnchorManagedPreferences:
		return filepath.Join(p.Root, "managed-prefs"), true
	case platform.AnchorUserState:
		return filepath.Join(p.Root, "abri-state"), true
	case platform.AnchorSystemVersionFile:
		return filepath.Join(p.Root, "system", "SystemVersion.plist"), true
	case platform.AnchorHomeAsNamed:
		return "", false
	default:
		return "", false
	}
}

// OwnedByUser is true unless the file's base name is listed in NotOwned.
func (p Platform) OwnedByUser(info fs.FileInfo) bool {
	return !slices.Contains(p.NotOwned, info.Name())
}

// UserAccess applies the owner bits of the file when the simulated user owns it and the other bits
// when it does not, so a fixture can deny read or search with chmod and notOwned.
func (p Platform) UserAccess(info fs.FileInfo) (read, search bool) {
	class := info.Mode().Perm() >> 6
	if !p.OwnedByUser(info) {
		class = info.Mode().Perm()
	}
	return class&0o4 != 0, class&0o1 != 0
}

// PolicyStorePresent checks for <managed-prefs>/<name>.plist from metadata.
func (p Platform) PolicyStorePresent(ps platform.PolicyStore) facts.State {
	if ps.Kind == platform.PolicyNone {
		return facts.StateNotFound
	}
	prefs, _ := p.Anchor(platform.AnchorManagedPreferences)
	file := filepath.Join(prefs, ps.Name+".plist")
	_, err := safefs.New(nil, []string{file}, p.Safefs).Lstat(file)
	switch {
	case err == nil:
		return facts.StatePresent
	case errors.Is(err, safefs.ErrNotFound):
		return facts.StateNotFound
	default:
		return facts.StateUnknown
	}
}

// DisplayPath shows paths under user/ relative to ~ and others relative to the tree, as if the
// tree were the root of the file system.
func (p Platform) DisplayPath(abs string) string {
	abs = filepath.Clean(abs)
	home, _ := p.Anchor(platform.AnchorHome)
	if abs == home {
		return "~"
	}
	if rel, ok := strings.CutPrefix(abs, home+string(filepath.Separator)); ok {
		return "~/" + filepath.ToSlash(rel)
	}
	if rel, ok := strings.CutPrefix(abs, p.Root+string(filepath.Separator)); ok {
		return "/" + filepath.ToSlash(rel)
	}
	return filepath.ToSlash(abs)
}

// Info returns the simulated OS with a fixed version, so golden output is stable.
func (p Platform) Info(context.Context) (facts.Platform, error) {
	return facts.Platform{OS: string(p.System), Version: p.Version}, nil
}

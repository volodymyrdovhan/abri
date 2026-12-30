// Package linux is the Linux platform: anchor directories and the distribution version. It works
// over an injected root, so tests run it on any operating system.
package linux

import (
	"context"
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"syscall"

	"github.com/volodymyrdovhan/abri/internal/facts"
	"github.com/volodymyrdovhan/abri/internal/platform"
	"github.com/volodymyrdovhan/abri/internal/platform/darwin"
	"github.com/volodymyrdovhan/abri/internal/safefs"
)

// Platform resolves Linux anchors under Root ("/" in production) and the user's Home.
type Platform struct {
	// posix answers what is the same on both systems: ownership, permission bits and how paths are
	// shown.
	posix darwin.Platform
	// uid is the user Abri runs as.
	uid int
	// Safefs are the options of the file reads the platform makes itself.
	Safefs safefs.Options
}

// New returns the Linux platform for a root and the user's home directory.
func New(root, home string) Platform {
	return Platform{posix: darwin.New(root, home), uid: os.Getuid()}
}

// WithSafefs returns the platform with the options for its own file reads.
func (p Platform) WithSafefs(opt safefs.Options) Platform {
	p.Safefs = opt
	return p
}

// WithNamedHome returns the platform with the home as the environment names it.
func (p Platform) WithNamedHome(home string) Platform {
	p.posix = p.posix.WithNamedHome(home)
	return p
}

// OS is Linux.
func (Platform) OS() platform.OS { return platform.Linux }

// Anchor resolves an anchor to an absolute path. Linux has no managed preferences and no program
// files directory.
func (p Platform) Anchor(a platform.Anchor) (string, bool) {
	switch a {
	case platform.AnchorRoot, platform.AnchorHome, platform.AnchorHomeAsNamed:
		return p.posix.Anchor(a)
	case platform.AnchorSystemConfig:
		return filepath.Join(p.posix.Root, "etc"), true
	case platform.AnchorUserState:
		// Directly in the home: Abri creates no folder outside its own, and ~/.local/state is
		// often missing.
		return filepath.Join(p.posix.Home, ".abri"), true
	case platform.AnchorSystemVersionFile:
		return filepath.Join(p.posix.Root, "etc", "os-release"), true
	case platform.AnchorManagedPreferences, platform.AnchorProgramFiles:
		return "", false
	default:
		return "", false
	}
}

// PolicyStorePresent is not found: no policy store outside the file system is documented for Linux.
func (Platform) PolicyStorePresent(platform.PolicyStore) facts.State { return facts.StateNotFound }

// OwnedByUser says from lstat metadata whether the user running Abri owns the file.
func (p Platform) OwnedByUser(info fs.FileInfo) bool { return p.posix.OwnedByUser(info) }

// UserAccess says from lstat metadata whether the user may read the file and search the directory.
// Access control lists are not read. A container can take from the super-user the capabilities that
// pass over the bits (capabilities(7)), and files do not show it, so root is given what the bits
// give and no more.
func (p Platform) UserAccess(info fs.FileInfo) (read, search bool) {
	if p.uid != 0 {
		return p.posix.UserAccess(info)
	}
	st, ok := info.Sys().(*syscall.Stat_t)
	if !ok {
		return false, false
	}
	groups, _ := os.Getgroups()
	perm := info.Mode().Perm()
	switch {
	case st.Uid == 0:
		perm >>= 6
	case int(st.Gid) == os.Getgid() || slices.Contains(groups, int(st.Gid)):
		perm >>= 3
	}
	return perm&0o4 != 0, perm&0o1 != 0
}

// AbsolutePath turns a display path back into the absolute path it stands for.
func (p Platform) AbsolutePath(display string) (string, bool) { return p.posix.AbsolutePath(display) }

// DisplayPath shows a path relative to ~ under the home directory.
func (p Platform) DisplayPath(abs string) string { return p.posix.DisplayPath(abs) }

// Info returns Linux and the distribution's ID and version from os-release; what cannot be read is
// "unknown". os-release(5) names /etc/os-release, which usually links to /usr/lib/os-release, and
// the second as the fallback for when the first does not exist. Only the two usual spellings of that
// link are followed, /etc must be a folder or missing, and no other failure falls back, so the
// vendor's file never stands in for a local one.
func (p Platform) Info(context.Context) (facts.Platform, error) {
	version := "unknown"
	if data, err := p.osRelease(); err == nil {
		version = release(data)
	}
	return facts.Platform{OS: string(platform.Linux), Version: version}, nil
}

func (p Platform) osRelease() ([]byte, error) {
	local, _ := p.Anchor(platform.AnchorSystemVersionFile)
	vendor := filepath.Join(p.posix.Root, "usr", "lib", "os-release")
	etc := filepath.Dir(local)
	fsys := safefs.New([]string{local, vendor}, []string{etc, local}, p.Safefs)
	// Checked first: a file in place of /etc reads as "not found" below, and through a link there the
	// relative link to the vendor's file may lead elsewhere.
	dir, err := fsys.Lstat(etc)
	switch {
	case errors.Is(err, safefs.ErrNotFound):
		return fsys.ReadFile(vendor)
	case err != nil:
		return nil, err
	case !dir.IsDir():
		return nil, safefs.ErrNotDirectory
	}
	info, err := fsys.Lstat(local)
	switch {
	case errors.Is(err, safefs.ErrNotFound):
		return fsys.ReadFile(vendor)
	case err != nil:
		return nil, err
	case info.Mode()&fs.ModeSymlink == 0:
		return fsys.ReadFile(local)
	}
	target, err := fsys.Readlink(local)
	if err != nil {
		return nil, err
	}
	// The text is compared as written: cleaning it would pass over a folder that does not exist.
	if target != "../usr/lib/os-release" && target != "/usr/lib/os-release" {
		return nil, safefs.ErrOutsideScope
	}
	return fsys.ReadFile(vendor)
}

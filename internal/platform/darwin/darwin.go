// Package darwin is the macOS platform: anchor directories, policy-store presence and the macOS
// version. It works over an injected root, so tests run it on any operating system.
package darwin

import (
	"context"
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"syscall"

	"github.com/volodymyrdovhan/abri/internal/facts"
	"github.com/volodymyrdovhan/abri/internal/platform"
	"github.com/volodymyrdovhan/abri/internal/safefs"
)

// Platform resolves macOS anchors under Root ("/" in production) and the user's Home.
type Platform struct {
	Root string
	Home string
	// Named is the home as the environment names it, when that is not how Home spells it.
	Named string
	// Safefs are the options of the file reads the platform makes itself, so an observer sees them
	// like every other read (spec FR-412).
	Safefs safefs.Options
}

// New returns the macOS platform for a root and the user's home directory.
func New(root, home string) Platform {
	return Platform{Root: filepath.Clean(root), Home: filepath.Clean(home)}
}

// WithSafefs returns the platform with the options for its own file reads.
func (p Platform) WithSafefs(opt safefs.Options) Platform {
	p.Safefs = opt
	return p
}

// WithNamedHome returns the platform with the home as the environment names it, so that a path in
// that spelling is shown relative to ~ too.
func (p Platform) WithNamedHome(home string) Platform {
	p.Named = filepath.Clean(home)
	return p
}

// OS is macOS.
func (Platform) OS() platform.OS { return platform.MacOS }

// Anchor resolves an anchor to an absolute path.
func (p Platform) Anchor(a platform.Anchor) (string, bool) {
	switch a {
	case platform.AnchorRoot:
		return p.Root, true
	case platform.AnchorHome:
		return p.Home, true
	case platform.AnchorHomeAsNamed:
		return p.Named, p.Named != ""
	case platform.AnchorSystemConfig:
		return filepath.Join(p.Root, "Library", "Application Support"), true
	case platform.AnchorManagedPreferences:
		return filepath.Join(p.Root, "Library", "Managed Preferences"), true
	case platform.AnchorUserState:
		return filepath.Join(p.Home, "Library", "Application Support", "abri"), true
	case platform.AnchorSystemVersionFile:
		return filepath.Join(p.Root, "System", "Library", "CoreServices", "SystemVersion.plist"), true
	case platform.AnchorProgramFiles:
		return "", false
	default:
		return "", false
	}
}

// OwnedByUser says from lstat metadata whether the user running Abri owns the file. A file whose
// owner cannot be read is not owned, so the caller takes the cautious path.
func (Platform) OwnedByUser(info fs.FileInfo) bool {
	st, ok := info.Sys().(*syscall.Stat_t)
	return ok && int64(st.Uid) == int64(os.Getuid())
}

// UserAccess says from lstat metadata alone whether the user running Abri may read the file and
// search the directory, from the owner, group and other permission bits. Access control lists are
// not read, so a list could still grant or deny what the bits say; the caller treats denying bits
// as undecided (spec FR-224). A file whose owner cannot be read gives no access.
func (Platform) UserAccess(info fs.FileInfo) (read, search bool) {
	st, ok := info.Sys().(*syscall.Stat_t)
	if !ok {
		return false, false
	}
	groups, _ := os.Getgroups()
	member := make([]uint32, len(groups))
	for i, g := range groups {
		member[i] = uint32(g) //nolint:gosec // G115: group ids are non-negative
	}
	return bitsAccess(info.Mode().Perm(), st.Uid, st.Gid, uint32(os.Getuid()), uint32(os.Getgid()), member) //nolint:gosec // G115: ids are non-negative
}

// bitsAccess applies owner, group and other permission bits for a user and its groups. The
// super-user reads and searches everything.
func bitsAccess(perm fs.FileMode, owner, group, uid, gid uint32, groups []uint32) (read, search bool) {
	if uid == 0 {
		return true, true
	}
	var class fs.FileMode
	switch {
	case owner == uid:
		class = perm >> 6
	case group == gid || slices.Contains(groups, group):
		class = perm >> 3
	default:
		class = perm
	}
	return class&0o4 != 0, class&0o1 != 0
}

// PolicyStorePresent says from metadata alone whether a configuration-profile domain has a
// managed preferences file (research R13). It never opens the file.
func (p Platform) PolicyStorePresent(ps platform.PolicyStore) facts.State {
	if ps.Kind != platform.PolicyProfileDomain {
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

// AbsolutePath is the inverse of DisplayPath: it turns a display path back into the absolute path
// it stands for. A display path that is not under the home directory or the root is already
// absolute.
func (p Platform) AbsolutePath(display string) (string, bool) {
	switch {
	case display == "~":
		return p.Home, true
	case strings.HasPrefix(display, "~/"):
		return filepath.Join(p.Home, filepath.FromSlash(display[2:])), true
	case strings.HasPrefix(display, "/") && p.Root != string(filepath.Separator):
		return filepath.Join(p.Root, filepath.FromSlash(display)), true
	case strings.HasPrefix(display, "/"):
		return filepath.Clean(display), true
	}
	return "", false
}

// DisplayPath shows a path relative to ~ under the home directory, and otherwise as the absolute
// path below the root (FR-021).
func (p Platform) DisplayPath(abs string) string {
	if p.Named != "" {
		if shown := display(p.Root, p.Named, abs); shown == "~" || strings.HasPrefix(shown, "~/") {
			return shown
		}
	}
	return display(p.Root, p.Home, abs)
}

// display applies the FR-021 rule for a root and a home directory.
func display(root, home, abs string) string {
	abs = filepath.Clean(abs)
	if abs == home {
		return "~"
	}
	if rel, ok := strings.CutPrefix(abs, home+string(filepath.Separator)); ok {
		return "~/" + filepath.ToSlash(rel)
	}
	if root != string(filepath.Separator) {
		if rel, ok := strings.CutPrefix(abs, root+string(filepath.Separator)); ok {
			return "/" + filepath.ToSlash(rel)
		}
	}
	return filepath.ToSlash(abs)
}

// Info returns macOS and its version from the system version file (research R20); a version
// that cannot be read is "unknown".
func (p Platform) Info(context.Context) (facts.Platform, error) {
	file, _ := p.Anchor(platform.AnchorSystemVersionFile)
	data, err := safefs.New([]string{file}, nil, p.Safefs).ReadFile(file)
	if err != nil {
		return facts.Platform{OS: string(platform.MacOS), Version: "unknown"}, nil
	}
	return facts.Platform{OS: string(platform.MacOS), Version: productVersion(data)}, nil
}

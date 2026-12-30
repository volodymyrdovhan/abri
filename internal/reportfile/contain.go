package reportfile

import (
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"strings"

	"github.com/volodymyrdovhan/abri/internal/safefs"
)

// RefuseInside refuses every target whose folder is the state directory or lies below it, at any
// depth and through any link, with the reason `is-a-source` (spec FR-517): the state directory
// holds Abri's own snapshots, and a report must never be written among them. Both sides are
// resolved link by link, so a symbolic alias of the state directory is caught. Letter case is
// ignored in the comparison, because the volume may fold it; a folder that differs only in case
// is refused too. The folder the path resolves to must be the folder that was pinned, else the
// target is refused as changed. A target that was already refused keeps its first reason.
func RefuseInside(targets []*Target, stateDir string) {
	state := resolvedFolder(stateDir)
	for _, t := range targets {
		if t.refusal != nil {
			continue
		}
		folder, err := safefs.EvalSymlinks(filepath.Dir(t.Display), nil)
		if err != nil {
			// Pinning would have refused a folder that cannot be resolved.
			continue
		}
		// The write goes through the folder that was pinned, so the folder the path resolves to now
		// must be that one: a link repointed after pinning must not make the check look elsewhere.
		if info, err := os.Stat(folder); err != nil || !sameFolder(info, t.parent) {
			t.refusal = &Error{ReasonChanged}
			continue
		}
		if within(folder, state) {
			t.refusal = &Error{ReasonIsSource}
		}
	}
}

// InsideAsWritten says, without a look at the file system, whether a report path names a file in
// the state directory or below it, comparing the paths as written (spec FR-516, FR-517). A scan
// with --no-snapshot uses it before any report target is opened, so the state directory is not
// touched; a target that reaches it through a link is not caught.
func InsideAsWritten(path, stateDir string) bool {
	return within(filepath.Dir(filepath.Clean(path)), filepath.Clean(stateDir))
}

// NewRefused is a report target that was refused without being opened: nothing is looked at, and
// writing it fails with the reason.
func NewRefused(path string, reason Reason) *Target {
	abs := filepath.Clean(path)
	return &Target{Display: abs, name: filepath.Base(abs), refusal: &Error{reason}}
}

// resolvedFolder resolves the links of a folder that may not exist yet: the folder itself when it
// exists, else its parent with the last name appended, else the path as written.
func resolvedFolder(path string) string {
	path = filepath.Clean(path)
	if resolved, err := safefs.EvalSymlinks(path, nil); err == nil {
		return resolved
	} else if !errors.Is(err, safefs.ErrNotFound) {
		return path
	}
	if parent, err := safefs.EvalSymlinks(filepath.Dir(path), nil); err == nil {
		return filepath.Join(parent, filepath.Base(path))
	}
	return path
}

func sameFolder(info fs.FileInfo, want fileID) bool {
	id, ok := idOf(info)
	return ok && id == want
}

// within says whether folder is dir or below it.
func within(folder, dir string) bool {
	if strings.EqualFold(folder, dir) {
		return true
	}
	prefix := dir
	if !strings.HasSuffix(prefix, string(filepath.Separator)) {
		prefix += string(filepath.Separator)
	}
	return len(folder) >= len(prefix) && strings.EqualFold(folder[:len(prefix)], prefix)
}

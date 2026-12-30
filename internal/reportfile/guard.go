package reportfile

import (
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strings"

	"github.com/volodymyrdovhan/abri/internal/safefs"
)

// Guard compares every file access of the scan with the pinned targets and marks a target as
// touched when the scan read or checked it. A touched target is refused as a source (spec
// FR-412). The comparison uses metadata only and keeps nothing but the flag: no path and no
// identity of anything the scan read is retained, so a protected plugin path segment is compared
// and forgotten in the same call.
type Guard struct {
	targets []*Target
}

// NewGuard guards the targets that were not refused at pinning.
func NewGuard(targets []*Target) *Guard {
	g := &Guard{}
	for _, t := range targets {
		if t.refusal == nil {
			g.targets = append(g.targets, t)
		}
	}
	return g
}

// Observe is passed to safefs as its Observe option: it is told of every open, metadata check, link
// read and directory listing before it happens, with the path as safefs requested it.
func (g *Guard) Observe(_ safefs.Op, path string) {
	var p *probe
	for _, t := range g.targets {
		if t.touched.Load() {
			continue
		}
		if p == nil {
			p = newProbe(filepath.Clean(path))
		}
		if t.matches(p) {
			t.touched.Store(true)
		}
	}
}

// Reported marks every target that names a location the scan reports on, whether or not the scan
// opened it: a file the scan declined to read, because it lies outside the project or because a
// setting stops it, is still a source of the scan, and a report must not replace it (spec FR-412).
// It compares paths and keeps nothing.
func (g *Guard) Reported(paths []string) {
	for _, p := range paths {
		g.Observe(safefs.OpLstat, p)
	}
}

// Opened is passed to safefs as its Opened option: it is told the identity of every file safefs
// actually opened, so a name swapped between the check and the open is still compared.
func (g *Guard) Opened(_ string, info fs.FileInfo) {
	id, ok := idOf(info)
	if !ok {
		return
	}
	for _, t := range g.targets {
		if t.file != nil && *t.file == id {
			t.touched.Store(true)
		}
	}
}

// probe is an accessed path with the identities the comparison needs, each looked up once and
// shared by every target, because the guard runs on every file access of the scan.
type probe struct {
	path string
	// dir is the identity of the folder holding the path.
	dir   fileID
	dirOK bool
	// files are the identities of the path itself, as a final link is and is not followed.
	files       []fileID
	filesLooked bool
}

func newProbe(path string) *probe {
	p := &probe{path: path}
	if info, err := os.Stat(filepath.Dir(path)); err == nil {
		p.dir, p.dirOK = idOf(info)
	}
	return p
}

// identities looks the path itself up on first use: only a target that is an existing file needs it.
func (p *probe) identities() []fileID {
	if !p.filesLooked {
		p.filesLooked = true
		for _, stat := range []func(string) (fs.FileInfo, error){os.Lstat, os.Stat} {
			if info, err := stat(p.path); err == nil {
				if id, ok := idOf(info); ok {
					p.files = append(p.files, id)
				}
			}
		}
	}
	return p.files
}

// matches reports whether an access names the target: the same name in the same folder (compared
// the way the volume may compare it), or the same file by identity whether the access follows a
// final link or not.
func (t *Target) matches(p *probe) bool {
	if p.dirOK && p.dir == t.parent {
		// A name that is not plain ASCII may be the target's name under Unicode normalisation,
		// which is not modelled, so it counts as an alias.
		if base := filepath.Base(p.path); strings.EqualFold(base, t.name) || !isASCII(base) {
			return true
		}
	}
	return t.file != nil && slices.Contains(p.identities(), *t.file)
}

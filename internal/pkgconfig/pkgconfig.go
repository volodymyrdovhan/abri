// Package pkgconfig reads the configuration files of npm, pip and uv for `scan --check-latest`
// alone, to hold back the package names that may not come from the public registries (spec
// v0.1-12 FR-006, FR-007). It keeps which keys exist and whether a registry value is the public
// default. It never keeps, returns or stores a value, and its errors quote none.
package pkgconfig

import (
	"errors"
	"io/fs"
	"path/filepath"

	"github.com/volodymyrdovhan/abri/internal/facts"
	"github.com/volodymyrdovhan/abri/internal/latest"
	"github.com/volodymyrdovhan/abri/internal/platform"
	"github.com/volodymyrdovhan/abri/internal/safefs"
)

// maxBytes bounds one configuration file; a larger one holds its ecosystem back.
const maxBytes = 1 << 20

// Request names what to read.
type Request struct {
	OS platform.OS
	// Root is the platform root, Home the user's home and Projects the assessed projects, all
	// absolute.
	Root, Home string
	Projects   []string
	// Prefix is the value of the PREFIX variable of the Abri process, "" when unset.
	Prefix string
	// Protected says from a link-free path that a file is never opened. It is applied to every file
	// but the .npmrc paths of the table, for which it is applied to their folder.
	Protected func(path string) bool
	// Observe and Opened are told of every access, as for every other read of a scan.
	Observe func(op safefs.Op, path string)
	Opened  func(path string, info fs.FileInfo)
}

type fileState int

const (
	absent fileState = iota
	read
	unreadable
)

type reader struct {
	Request
	holds latest.Holds
}

// Holds reads every file of the table that exists and says what they hold back. A file that exists
// and cannot be read, parsed or bounded holds its ecosystem back.
func Holds(req Request) latest.Holds {
	r := &reader{Request: req}
	t, ok := tables[req.OS]
	if !ok {
		r.holds.HoldNPM(facts.HeldUnreadableConfig)
		r.holds.HoldPyPI(facts.HeldUnreadableConfig)
		return r.holds
	}
	for _, p := range t.npmHome {
		r.npmrc(filepath.Join(r.Home, p))
	}
	for _, p := range t.npmSystem {
		r.npmrc(filepath.Join(r.Root, p))
	}
	if r.Prefix != "" {
		if filepath.IsAbs(r.Prefix) {
			r.npmrc(filepath.Join(r.Root, r.Prefix, prefixNPMFile))
		} else {
			r.holds.HoldNPM(facts.HeldEnvironment)
		}
	}
	for _, p := range t.pipHome {
		r.pip(filepath.Join(r.Home, p))
	}
	for _, p := range t.pipSystem {
		r.pip(filepath.Join(r.Root, p))
	}
	for _, p := range t.uvHome {
		r.uv(filepath.Join(r.Home, p))
	}
	for _, p := range t.uvSystem {
		r.uv(filepath.Join(r.Root, p))
	}
	for _, p := range r.Projects {
		r.project(p)
	}
	return r.holds
}

// project reads the files of a project. npm's are read up to the repository root, or in the
// project alone outside a repository; one that lies further up is only seen to exist, and holds npm
// back unread. uv looks in every ancestor.
func (r *reader) project(dir string) {
	ancestors := r.ancestors(dir)
	last := 0
	for i, d := range ancestors {
		if r.exists(filepath.Join(d, gitEntry)) {
			last = i
			break
		}
	}
	for i, d := range ancestors {
		npm := filepath.Join(d, npmFile)
		switch {
		case i <= last:
			r.npmrc(npm)
		case d != r.Home && r.exists(npm):
			r.holds.HoldNPM(facts.HeldUnreadableConfig)
		}
		r.uv(filepath.Join(d, uvFile))
		r.pyproject(filepath.Join(d, pyprojectFile))
	}
}

// ancestors are dir and the folders above it, up to the platform root.
func (r *reader) ancestors(dir string) []string {
	var out []string
	for d := filepath.Clean(dir); ; d = filepath.Dir(d) {
		out = append(out, d)
		if d == r.Root || d == filepath.Dir(d) {
			return out
		}
	}
}

// exists looks at metadata alone and opens nothing. Anything but a clear absence counts as present.
func (r *reader) exists(path string) bool {
	_, err := safefs.EvalSymlinks(path, r.Observe)
	return !errors.Is(err, safefs.ErrNotFound)
}

// load reads one file into memory. exception marks the .npmrc paths of the table, which the
// protected-name rule would refuse (FR-007, ADR 0021): the folder is then still checked, and the
// file itself may not be a link to a file under another name.
func (r *reader) load(path string, exception bool) ([]byte, fileState) {
	resolved, err := safefs.EvalSymlinks(path, r.Observe)
	switch {
	case errors.Is(err, safefs.ErrNotFound):
		return nil, absent
	case err != nil:
		return nil, unreadable
	}
	var named string
	if exception {
		dir, err := safefs.EvalSymlinks(filepath.Dir(path), r.Observe)
		if err != nil {
			return nil, unreadable
		}
		named = filepath.Join(dir, filepath.Base(path))
	}
	deny := func(p string, _ fs.FileInfo) bool {
		if r.Protected == nil || !r.Protected(p) {
			return false
		}
		return !exception || p != named || r.Protected(filepath.Join(filepath.Dir(p), "neutral"))
	}
	if deny(resolved, nil) {
		return nil, unreadable
	}
	rel, err := filepath.Rel(r.Root, filepath.Dir(resolved))
	if err != nil {
		return nil, unreadable
	}
	dir, err := safefs.OpenVerifiedRoot(r.Root, rel, safefs.Options{
		Limits: safefs.Limits{MaxFileBytes: maxBytes}, Observe: r.Observe, Opened: r.Opened, Deny: deny, SingleName: true,
	})
	if err != nil {
		return nil, unreadable
	}
	defer func() { _ = dir.Close() }()
	file, err := dir.Resolve(filepath.Base(resolved))
	if err != nil {
		return nil, unreadable
	}
	data, err := dir.ReadResolved(file)
	if err != nil {
		return nil, unreadable
	}
	return data, read
}

// file reads one file and gives it to parse; one that cannot be read is told to hold.
func (r *reader) file(path string, exception bool, parse func([]byte, *latest.Holds), hold func(facts.LatestReason)) {
	switch data, state := r.load(path, exception); state {
	case read:
		parse(data, &r.holds)
	case unreadable:
		hold(facts.HeldUnreadableConfig)
	case absent:
	}
}

func (r *reader) npmrc(path string) {
	r.file(path, filepath.Base(path) == npmFile, parseNPMRC, r.holds.HoldNPM)
}

func (r *reader) pip(path string) { r.file(path, false, parsePip, r.holds.HoldPyPI) }

func (r *reader) uv(path string) { r.file(path, false, parseUV, r.holds.HoldPyPI) }

func (r *reader) pyproject(path string) { r.file(path, false, parsePyproject, r.holds.HoldPyPI) }

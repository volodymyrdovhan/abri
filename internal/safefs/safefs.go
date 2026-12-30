// Package safefs is the only package that opens inspected files. It reads inside fixed roots,
// checks containment after resolving every symbolic link itself, and enforces the size and
// symlink-hop limits of NFR-004. Paths found in configuration never add a root (FR-030).
package safefs

import (
	"errors"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"syscall"
)

// Errors. Callers map them to the facts reasons.
var (
	ErrNotFound     = errors.New("not found")
	ErrOutsideScope = errors.New("outside the read boundary")
	ErrSymlinkLoop  = errors.New("too many symbolic links")
	ErrOverLimit    = errors.New("over the size limit")
	ErrNotRegular   = errors.New("not a regular file")
	ErrNotDirectory = errors.New("not a directory")
	ErrUnreadable   = errors.New("unreadable")
	// ErrChanged says a file resolved earlier is no longer the same file when it is opened.
	ErrChanged = errors.New("changed after it was checked")
	// ErrProtected says the target is one Options.Deny refuses; it was not opened or listed.
	ErrProtected = errors.New("a protected target")
	// ErrHardLinked says the file has more than one name on disk and Options.SingleName is set.
	ErrHardLinked = errors.New("more than one name on disk")
)

// Op is an access the observer is told about.
type Op string

// Accesses.
const (
	OpOpen     Op = "open"
	OpLstat    Op = "lstat"
	OpReadlink Op = "readlink"
	OpReadDir  Op = "readdir"
)

// Options configure an FS.
type Options struct {
	Limits Limits
	// Observe, when set, is told about every open and metadata check, before it happens.
	Observe func(op Op, path string)
	// Opened, when set, is told the metadata of every handle safefs opened, as the handle reports
	// it, so a caller can compare the file that was really opened and not only the path that was
	// checked. It runs after the open and before anything is read.
	Opened func(path string, info fs.FileInfo)
	// Deny, when set, names the files and directories that are never read or listed. It is given
	// the link-free path and its metadata before anything is opened, so a link or a hard link to
	// a protected file is refused too.
	Deny func(path string, info fs.FileInfo) bool
	// SingleName refuses a regular file with more than one name on disk: another of its names may be
	// one Deny would refuse, which no path shows.
	SingleName bool
	// AfterValidate, when set, runs in OpenVerifiedRoot between validating a directory and
	// opening it, so tests can swap the directory at that moment. Tests only.
	AfterValidate func()
}

// FS reads files inside its roots and answers metadata questions for its roots and its
// metadata-only paths.
type FS struct {
	roots []string
	meta  map[string]bool
	opt   Options
}

// refused is the reason the target may not be opened or listed, or nil.
func (o Options) refused(path string, info fs.FileInfo) error {
	switch {
	case o.Deny != nil && o.Deny(path, info):
		return ErrProtected
	case o.SingleName && info.Mode().IsRegular() && links(info) > 1:
		return ErrHardLinked
	}
	return nil
}

// New returns an FS over absolute roots (directories or single files) and metadata-only paths.
// Relative paths are ignored, so a relative path can never become a root.
func New(roots, metaPaths []string, opt Options) *FS {
	opt.Limits = opt.Limits.withDefaults()
	f := &FS{meta: map[string]bool{}, opt: opt}
	for _, r := range roots {
		if filepath.IsAbs(r) {
			f.roots = append(f.roots, filepath.Clean(r))
		}
	}
	for _, m := range metaPaths {
		if filepath.IsAbs(m) {
			f.meta[filepath.Clean(m)] = true
		}
	}
	return f
}

// ReadFile reads a regular file inside a root, within the size limit.
func (f *FS) ReadFile(path string) ([]byte, error) {
	resolved, err := f.resolve(path)
	if err != nil {
		return nil, err
	}
	// Refuse anything but a regular file before opening it: opening a named pipe for reading
	// blocks until a writer appears, which a hostile configuration could use to hang the scan.
	f.observe(OpLstat, resolved)
	pre, err := os.Lstat(resolved)
	if err != nil {
		return nil, mapError(err)
	}
	if !pre.Mode().IsRegular() {
		return nil, ErrNotRegular
	}
	if err := f.opt.refused(resolved, pre); err != nil {
		return nil, err
	}
	f.observe(OpOpen, resolved)
	dir, name := f.rootOf(resolved), ""
	if dir == resolved {
		dir, name = filepath.Dir(resolved), filepath.Base(resolved)
	} else {
		name, _ = filepath.Rel(dir, resolved)
	}
	root, err := os.OpenRoot(dir)
	if err != nil {
		return nil, mapError(err)
	}
	defer func() { _ = root.Close() }()
	// O_NONBLOCK closes the race between the check above and the open.
	file, err := root.OpenFile(name, os.O_RDONLY|syscall.O_NONBLOCK, 0) //nolint:forbidigo // read-only open (os.O_RDONLY)
	if err != nil {
		return nil, mapError(err)
	}
	defer func() { _ = file.Close() }()
	info, err := file.Stat()
	if err != nil {
		return nil, mapError(err)
	}
	f.opened(resolved, info)
	if !info.Mode().IsRegular() {
		return nil, ErrNotRegular
	}
	// The name may have been swapped since the check above; nothing is read from a denied file.
	if err := f.opt.refused(resolved, info); err != nil {
		return nil, err
	}
	limit := f.opt.Limits.MaxFileBytes
	if info.Size() > limit {
		return nil, ErrOverLimit
	}
	data, err := io.ReadAll(io.LimitReader(file, limit+1))
	if err != nil {
		return nil, mapError(err)
	}
	if int64(len(data)) > limit {
		return nil, ErrOverLimit
	}
	return data, nil
}

// Lstat returns metadata without following a final symbolic link, for a path inside a root or
// a registered metadata-only path. It never opens the file.
func (f *FS) Lstat(path string) (fs.FileInfo, error) {
	p := filepath.Clean(path)
	if !filepath.IsAbs(p) {
		return nil, ErrOutsideScope
	}
	if !f.meta[p] {
		if f.rootOf(p) == "" {
			return nil, ErrOutsideScope
		}
		parent, err := f.resolve(filepath.Dir(p))
		if err != nil {
			return nil, err
		}
		p = filepath.Join(parent, filepath.Base(p))
		if f.rootOf(p) == "" {
			return nil, ErrOutsideScope
		}
	}
	f.observe(OpLstat, p)
	info, err := os.Lstat(p)
	if err != nil {
		return nil, mapError(err)
	}
	return info, nil
}

// Readlink returns the text of a symbolic link without following it, for a registered
// metadata-only path. It never opens the link or its target.
func (f *FS) Readlink(path string) (string, error) {
	p := filepath.Clean(path)
	if !filepath.IsAbs(p) || !f.meta[p] {
		return "", ErrOutsideScope
	}
	f.observe(OpReadlink, p)
	target, err := os.Readlink(p)
	if err != nil {
		return "", mapError(err)
	}
	return target, nil
}

// rootOf returns the root that contains p, or "".
func (f *FS) rootOf(p string) string {
	best := ""
	for _, r := range f.roots {
		if within(p, r) && len(r) > len(best) {
			best = r
		}
	}
	return best
}

func within(p, root string) bool {
	if p == root {
		return true
	}
	prefix := root
	if !strings.HasSuffix(prefix, string(filepath.Separator)) {
		prefix += string(filepath.Separator)
	}
	return strings.HasPrefix(p, prefix)
}

func (f *FS) observe(op Op, path string) {
	if f.opt.Observe != nil {
		f.opt.Observe(op, path)
	}
}

func (f *FS) opened(path string, info fs.FileInfo) {
	if f.opt.Opened != nil {
		f.opt.Opened(path, info)
	}
}

func mapError(err error) error {
	switch {
	case errors.Is(err, fs.ErrNotExist), errors.Is(err, syscall.ENOTDIR):
		return ErrNotFound
	case errors.Is(err, syscall.ELOOP):
		return ErrSymlinkLoop
	case errors.Is(err, fs.ErrPermission):
		return ErrUnreadable
	default:
		return errors.Join(ErrUnreadable, err)
	}
}

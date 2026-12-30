package safefs

import (
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"syscall"
)

// VerifiedRoot is a directory that was checked component by component and then opened as one
// held os.Root, so every later listing and read goes through that handle. A link swapped in for
// the directory, or for one of its parents, after the check cannot redirect them.
type VerifiedRoot struct {
	root *os.Root
	path string
	opt  Options
}

// OpenVerifiedRoot opens the directory rel below platformRoot without following any symbolic
// link: it walks the components with lstat, refuses a link or a non-directory (ErrOutsideScope),
// opens the directory and compares the opened directory with the last lstat result. The platform
// root itself is trusted: "/" in production, the fixture tree in tests.
func OpenVerifiedRoot(platformRoot, rel string, opt Options) (*VerifiedRoot, error) {
	opt.Limits = opt.Limits.withDefaults()
	cur := filepath.Clean(platformRoot)
	if !filepath.IsAbs(cur) || filepath.IsAbs(rel) || escapes(filepath.Clean(rel)) {
		return nil, ErrOutsideScope
	}
	var last fs.FileInfo
	for _, part := range splitPath(filepath.Clean(rel)) {
		cur = filepath.Join(cur, part)
		if opt.Observe != nil {
			opt.Observe(OpLstat, cur)
		}
		info, err := os.Lstat(cur)
		if err != nil {
			return nil, mapError(err)
		}
		if !info.IsDir() {
			return nil, ErrOutsideScope
		}
		last = info
	}
	if last == nil {
		return nil, ErrOutsideScope
	}
	if opt.AfterValidate != nil {
		opt.AfterValidate()
	}
	root, err := os.OpenRoot(cur)
	if err != nil {
		return nil, mapError(err)
	}
	opened, err := root.Stat(".")
	if err != nil || !os.SameFile(last, opened) {
		_ = root.Close()
		return nil, ErrOutsideScope
	}
	if opt.Opened != nil {
		opt.Opened(cur, opened)
	}
	return &VerifiedRoot{root: root, path: cur, opt: opt}, nil
}

// Close releases the held directory.
func (v *VerifiedRoot) Close() error { return v.root.Close() }

// ReadDir lists a directory inside the root, sorted by name in byte order. A listing of more
// than MaxEntries entries is ErrOverLimit. It never opens a file.
func (v *VerifiedRoot) ReadDir(rel string) ([]fs.DirEntry, error) {
	resolved, err := v.resolve(rel, false)
	if err != nil {
		return nil, err
	}
	if v.opt.Deny != nil {
		v.observe(OpLstat, resolved)
		pre, err := v.root.Lstat(resolved)
		if err != nil {
			return nil, v.mapRootError(err)
		}
		if err := v.refused(resolved, pre); err != nil {
			return nil, err
		}
	}
	v.observe(OpReadDir, resolved)
	dir, err := v.root.Open(resolved)
	if err != nil {
		return nil, v.mapRootError(err)
	}
	defer func() { _ = dir.Close() }()
	info, err := dir.Stat()
	if err != nil {
		return nil, v.mapRootError(err)
	}
	v.opened(resolved, info)
	if !info.IsDir() {
		return nil, ErrNotDirectory
	}
	limit := v.opt.Limits.MaxEntries
	entries, err := dir.ReadDir(limit + 1)
	if err != nil && !errors.Is(err, io.EOF) {
		return nil, v.mapRootError(err)
	}
	if len(entries) > limit {
		return nil, ErrOverLimit
	}
	slices.SortFunc(entries, func(a, b fs.DirEntry) int { return strings.Compare(a.Name(), b.Name()) })
	return entries, nil
}

// ReadFile reads a regular file inside the root within the size limit. A symbolic link that
// stays inside the root is followed (at most MaxHops of them); one that leaves it is
// ErrOutsideScope.
func (v *VerifiedRoot) ReadFile(rel string) ([]byte, error) {
	return v.ReadFileUpTo(rel, v.opt.Limits.MaxFileBytes)
}

// ReadFileUpTo is ReadFile with a smaller limit: a file over budget bytes is ErrOverLimit and no more
// than budget bytes are read, so a caller with a total budget can enforce it.
func (v *VerifiedRoot) ReadFileUpTo(rel string, budget int64) ([]byte, error) {
	resolved, err := v.resolve(rel, true)
	if err != nil {
		return nil, err
	}
	v.observe(OpLstat, resolved)
	pre, err := v.root.Lstat(resolved)
	if err != nil {
		return nil, v.mapRootError(err)
	}
	if !pre.Mode().IsRegular() {
		return nil, ErrNotRegular
	}
	if err := v.refused(resolved, pre); err != nil {
		return nil, err
	}
	v.observe(OpOpen, resolved)
	file, err := v.root.OpenFile(resolved, os.O_RDONLY|syscall.O_NONBLOCK, 0) //nolint:forbidigo // read-only open (os.O_RDONLY)
	if err != nil {
		return nil, v.mapRootError(err)
	}
	defer func() { _ = file.Close() }()
	info, err := file.Stat()
	if err != nil {
		return nil, v.mapRootError(err)
	}
	v.opened(resolved, info)
	if !info.Mode().IsRegular() {
		return nil, ErrNotRegular
	}
	if err := v.refused(resolved, info); err != nil {
		return nil, err
	}
	limit := min(budget, v.opt.Limits.MaxFileBytes)
	if info.Size() > limit {
		return nil, ErrOverLimit
	}
	data, err := io.ReadAll(io.LimitReader(file, limit+1))
	if err != nil {
		return nil, v.mapRootError(err)
	}
	if int64(len(data)) > limit {
		return nil, ErrOverLimit
	}
	return data, nil
}

// Resolved is a regular file inside a verified root that was resolved to a link-free path. It
// carries the lstat taken while resolving, which ReadResolved compares with the file it opens.
type Resolved struct {
	rel  string
	path string
	info fs.FileInfo
}

// Path is the file's absolute, link-free path: the root's path joined with the resolved name. It
// is what a caller compares with protected locations and uses to read each file once.
func (r Resolved) Path() string { return r.path }

// Identity names the file as the system does, by device and inode, so two spellings of one path
// (letter case on a case-insensitive volume) or two hard links to one file have the same identity.
// It is empty where the system does not report one.
func (r Resolved) Identity() string {
	st, ok := r.info.Sys().(*syscall.Stat_t)
	if !ok {
		return ""
	}
	return fmt.Sprintf("%x:%x", st.Dev, st.Ino)
}

// Links is the number of names the file has on disk. A file with more than one may be another name
// for a file the caller must not open, which the path alone does not show. It is 1 where the system
// does not report it.
func (r Resolved) Links() uint64 { return links(r.info) }

func links(info fs.FileInfo) uint64 {
	if st, ok := info.Sys().(*syscall.Stat_t); ok {
		return widen(st.Nlink)
	}
	return 1
}

// widen converts a link count whose width differs by platform (16 bits on darwin, 32 on
// linux/arm64, 64 on linux/amd64) without a conversion that is redundant on some of them.
func widen[T ~uint16 | ~uint32 | ~uint64](n T) uint64 { return uint64(n) }

// Resolve follows every symbolic link in rel inside the root and returns the link-free file with
// its lstat. It opens nothing. A link that leaves the root is ErrOutsideScope, and a target that
// is not a regular file is ErrNotRegular.
func (v *VerifiedRoot) Resolve(rel string) (Resolved, error) {
	resolved, err := v.resolve(rel, true)
	if err != nil {
		return Resolved{}, err
	}
	v.observe(OpLstat, resolved)
	info, err := v.root.Lstat(resolved)
	if err != nil {
		return Resolved{}, v.mapRootError(err)
	}
	if !info.Mode().IsRegular() {
		return Resolved{}, ErrNotRegular
	}
	return Resolved{rel: resolved, path: filepath.Join(v.path, resolved), info: info}, nil
}

// ResolveDir follows every symbolic link in rel inside the root and returns the link-free name of the
// directory, relative to the root. It opens nothing. A link that leaves the root is ErrOutsideScope,
// and a target that is not a directory is ErrNotDirectory.
func (v *VerifiedRoot) ResolveDir(rel string) (string, error) {
	resolved, err := v.resolve(rel, false)
	if err != nil {
		return "", err
	}
	v.observe(OpLstat, resolved)
	info, err := v.root.Lstat(resolved)
	if err != nil {
		return "", v.mapRootError(err)
	}
	if !info.IsDir() {
		return "", ErrNotDirectory
	}
	return resolved, nil
}

// ReadResolved reads a file that Resolve returned. It opens the link-free name without following
// a final link and refuses with ErrChanged unless the opened file is the one that was resolved,
// so a swap between the two calls cannot redirect the read. Folders between the root and the
// file are followed only inside the root, and a swapped folder that leads to a different file is
// caught by the same comparison.
func (v *VerifiedRoot) ReadResolved(r Resolved) ([]byte, error) {
	if err := v.refused(r.rel, r.info); err != nil {
		return nil, err
	}
	v.observe(OpOpen, r.rel)
	file, err := v.root.OpenFile(r.rel, os.O_RDONLY|syscall.O_NONBLOCK|syscall.O_NOFOLLOW, 0) //nolint:forbidigo // read-only open (os.O_RDONLY)
	if err != nil {
		if errors.Is(err, syscall.ELOOP) {
			return nil, ErrChanged
		}
		return nil, v.mapRootError(err)
	}
	defer func() { _ = file.Close() }()
	info, err := file.Stat()
	if err != nil {
		return nil, v.mapRootError(err)
	}
	v.opened(r.rel, info)
	if !info.Mode().IsRegular() || !os.SameFile(r.info, info) {
		return nil, ErrChanged
	}
	if err := v.refused(r.rel, info); err != nil {
		return nil, err
	}
	limit := v.opt.Limits.MaxFileBytes
	if info.Size() > limit {
		return nil, ErrOverLimit
	}
	data, err := io.ReadAll(io.LimitReader(file, limit+1))
	if err != nil {
		return nil, v.mapRootError(err)
	}
	if int64(len(data)) > limit {
		return nil, ErrOverLimit
	}
	return data, nil
}

// resolve follows every symbolic link in rel inside the root, counting hops, and returns a
// link-free path relative to the root. It uses the held handle, except to ask for the name on disk
// of a component that is not plain ASCII (see FS.walk), which counts only if the handle finds the
// same entry by it.
func (v *VerifiedRoot) resolve(rel string, file bool) (string, error) {
	cur := filepath.Clean(rel)
	if filepath.IsAbs(cur) || escapes(cur) {
		return "", ErrOutsideScope
	}
	hops := 0
	for {
		parts := splitPath(cur)
		depth := len(parts)
		if file && depth > 0 {
			depth--
		}
		if v.opt.Limits.MaxDepth > 0 && depth > v.opt.Limits.MaxDepth {
			return "", ErrOverLimit
		}
		prefix := "."
		restart := false
		for i, part := range parts {
			next := filepath.Join(prefix, part)
			v.observe(OpLstat, next)
			info, err := v.root.Lstat(next)
			if err != nil {
				return "", v.mapRootError(err)
			}
			if info.Mode()&fs.ModeSymlink == 0 {
				if !isASCII(part) {
					next = filepath.Join(prefix, spelled(filepath.Join(v.path, next), info, func(name string) (fs.FileInfo, error) {
						v.observe(OpLstat, filepath.Join(prefix, name))
						return v.root.Lstat(filepath.Join(prefix, name))
					}))
				}
				prefix = next
				continue
			}
			v.observe(OpReadlink, next)
			target, err := v.root.Readlink(next)
			if err != nil {
				return "", v.mapRootError(err)
			}
			if filepath.IsAbs(target) {
				inside, err := filepath.Rel(v.path, target)
				if err != nil {
					return "", ErrOutsideScope
				}
				target = inside
			} else {
				target = filepath.Join(prefix, target)
			}
			cur = filepath.Clean(filepath.Join(append([]string{target}, parts[i+1:]...)...))
			if escapes(cur) {
				return "", ErrOutsideScope
			}
			hops++
			if hops > v.opt.Limits.MaxHops {
				return "", ErrSymlinkLoop
			}
			restart = true
			break
		}
		if !restart {
			return prefix, nil
		}
	}
}

func (v *VerifiedRoot) refused(rel string, info fs.FileInfo) error {
	return v.opt.refused(filepath.Join(v.path, rel), info)
}

func (v *VerifiedRoot) observe(op Op, rel string) {
	if v.opt.Observe != nil {
		v.opt.Observe(op, filepath.Join(v.path, rel))
	}
}

func (v *VerifiedRoot) opened(rel string, info fs.FileInfo) {
	if v.opt.Opened != nil {
		v.opt.Opened(filepath.Join(v.path, rel), info)
	}
}

// mapRootError maps an error from the held root: a path that escapes the root is outside the
// scope, the rest as for any other read.
func (v *VerifiedRoot) mapRootError(err error) error {
	if strings.Contains(err.Error(), "path escapes from parent") {
		return ErrOutsideScope
	}
	return mapError(err)
}

// escapes reports whether a cleaned relative path leaves its root.
func escapes(clean string) bool {
	return clean == ".." || strings.HasPrefix(clean, ".."+string(filepath.Separator))
}

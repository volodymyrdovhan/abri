package safefs

import (
	"io/fs"
	"os"
	"path/filepath"
	"strings"
)

// resolve follows every symbolic link in path, counting hops, and checks after each step that
// the path is still inside a root.
func (f *FS) resolve(path string) (string, error) {
	p := filepath.Clean(path)
	if !filepath.IsAbs(p) {
		return "", ErrOutsideScope
	}
	hops := 0
	for {
		root := f.rootOf(p)
		if root == "" {
			return "", ErrOutsideScope
		}
		rel, err := filepath.Rel(root, p)
		if err != nil {
			return "", ErrOutsideScope
		}
		next, done, err := f.walk(root, splitPath(rel))
		if err != nil || done {
			return next, err
		}
		hops++
		if hops > f.opt.Limits.MaxHops {
			return "", ErrSymlinkLoop
		}
		p = next
	}
}

// walk descends from root through parts. It returns the resolved path and done when no part is
// a symbolic link, or, at the first link, the path to resolve next (the link's target joined
// with the remaining parts). A component that is not plain ASCII gets the name it has on disk, so
// that Options.Deny never sees a protected file under a Unicode variant of its name; plain letter
// case is the matcher's to ignore.
func (f *FS) walk(root string, parts []string) (string, bool, error) {
	cur := root
	for i, part := range parts {
		next := filepath.Join(cur, part)
		f.observe(OpLstat, next)
		info, err := os.Lstat(next)
		if err != nil {
			return "", false, mapError(err)
		}
		if info.Mode()&fs.ModeSymlink == 0 {
			if !isASCII(part) {
				next = filepath.Join(cur, spelled(next, info, func(name string) (fs.FileInfo, error) {
					f.observe(OpLstat, filepath.Join(cur, name))
					return os.Lstat(filepath.Join(cur, name))
				}))
			}
			cur = next
			continue
		}
		f.observe(OpReadlink, next)
		target, err := os.Readlink(next)
		if err != nil {
			return "", false, mapError(err)
		}
		if !filepath.IsAbs(target) {
			target = filepath.Join(cur, target)
		}
		return filepath.Clean(filepath.Join(append([]string{target}, parts[i+1:]...)...)), false, nil
	}
	return cur, true, nil
}

func splitPath(rel string) []string {
	if rel == "." || rel == "" {
		return nil
	}
	return strings.Split(rel, string(filepath.Separator))
}

// maxEvalHops is the most links EvalSymlinks follows, as filepath.EvalSymlinks does.
const maxEvalHops = 255

// EvalSymlinks returns an absolute path with every symbolic link in it resolved, as
// filepath.EvalSymlinks does, and every component spelled as it is on disk, which on a volume that
// ignores letter case may differ from the path as given (Codex looks trust up under that spelling).
// It reports each component it checks and each link it reads to observe before it does so.
// Canonicalising a project or a home is a read of the file system that
// the report guard must see (spec FR-412). A path that does not exist is ErrNotFound.
func EvalSymlinks(path string, observe func(op Op, path string)) (string, error) {
	p := filepath.Clean(path)
	if !filepath.IsAbs(p) {
		return "", ErrOutsideScope
	}
	see := func(op Op, p string) {
		if observe != nil {
			observe(op, p)
		}
	}
	// The path is walked one component at a time from the root. A link's target is put in front of
	// the components still to walk, and ".." goes up from the folder reached so far, as the
	// operating system does, so a ".." after a link is taken from where the link points.
	cur, hops := string(filepath.Separator), 0
	queue := splitPath(strings.TrimPrefix(p, string(filepath.Separator)))
	for len(queue) > 0 {
		part := queue[0]
		queue = queue[1:]
		switch part {
		case "", ".":
			continue
		case "..":
			cur = filepath.Dir(cur)
			continue
		}
		next := filepath.Join(cur, part)
		see(OpLstat, next)
		info, err := os.Lstat(next)
		if err != nil {
			return "", mapError(err)
		}
		if info.Mode()&fs.ModeSymlink == 0 {
			cur = filepath.Join(cur, spelled(next, info, func(name string) (fs.FileInfo, error) {
				see(OpLstat, filepath.Join(cur, name))
				return os.Lstat(filepath.Join(cur, name))
			}))
			continue
		}
		see(OpReadlink, next)
		target, err := os.Readlink(next)
		if err != nil {
			return "", mapError(err)
		}
		hops++
		if hops > maxEvalHops {
			return "", ErrSymlinkLoop
		}
		if filepath.IsAbs(target) {
			cur = string(filepath.Separator)
		}
		queue = append(splitPath(strings.TrimPrefix(target, string(filepath.Separator))), queue...)
	}
	return cur, nil
}

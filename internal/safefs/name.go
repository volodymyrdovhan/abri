package safefs

import (
	"io/fs"
	"os"
	"path/filepath"
	"strings"
)

// spelled returns the name the entry at path, which info describes, has on disk. A volume that
// ignores letter case or Unicode form finds an entry by other names too, and a caller that compares
// paths must see the real one. The name counts only when lstat, given it, finds the same entry;
// otherwise the name stays as written. Only metadata is read.
func spelled(path string, info fs.FileInfo, lstat func(name string) (fs.FileInfo, error)) string {
	written, name := filepath.Base(path), nameOnDisk(path)
	if name == "" || name == written || strings.ContainsRune(name, filepath.Separator) {
		return written
	}
	if found, err := lstat(name); err != nil || !os.SameFile(found, info) {
		return written
	}
	return name
}

// OnDisk returns an absolute path with every component spelled as it is on disk. Unlike
// EvalSymlinks it keeps the links in the path. From the first component that cannot be checked, the
// path stays as written. It reads metadata only and reports each check to observe first.
func OnDisk(path string, observe func(op Op, path string)) string {
	p := filepath.Clean(path)
	if !filepath.IsAbs(p) {
		return p
	}
	lstat := func(p string) (fs.FileInfo, error) {
		if observe != nil {
			observe(OpLstat, p)
		}
		return os.Lstat(p)
	}
	cur := string(filepath.Separator)
	parts := splitPath(strings.TrimPrefix(p, cur))
	for i, part := range parts {
		next := filepath.Join(cur, part)
		info, err := lstat(next)
		if err != nil {
			return filepath.Join(append([]string{cur}, parts[i:]...)...)
		}
		cur = filepath.Join(cur, spelled(next, info, func(name string) (fs.FileInfo, error) { return lstat(filepath.Join(cur, name)) }))
	}
	return cur
}

func isASCII(s string) bool {
	return !strings.ContainsFunc(s, func(r rune) bool { return r >= 0x80 })
}

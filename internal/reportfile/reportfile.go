// Package reportfile writes report files safely or not at all (spec FR-412 to FR-414), and the
// state directory's folders and snapshot files the same way (spec FR-519). It is the only package
// that creates, renames, links, removes or changes the mode of a file or folder, and it does so
// only for the paths the user names with --json and --html and for Abri's own state directory.
//
// A target is pinned before the scan: its parent directory is opened once and every later step
// works through that handle, so replacing a parent component afterwards cannot redirect the write.
// While the scan runs, a Guard compares every file access with the pinned targets, so a report is
// never written over a file the scan read or checked.
package reportfile

import (
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"syscall"
)

// Reason says why a report was not written. The values are the reason classes of spec FR-414.
type Reason string

// Reason classes.
const (
	ReasonSymlink          Reason = "symlink"
	ReasonNotRegular       Reason = "not-regular"
	ReasonDirectoryMissing Reason = "directory-missing"
	ReasonPermissionDenied Reason = "permission-denied"
	ReasonIsSource         Reason = "is-a-source"
	ReasonDuplicate        Reason = "duplicate-output"
	ReasonAmbiguousName    Reason = "ambiguous-name"
	ReasonWriteFailed      Reason = "write-failed"
	// The reasons below belong to the pinned folders of the state directory (spec FR-519).
	ReasonNotDirectory Reason = "not-directory"
	ReasonExists       Reason = "exists"
	ReasonOversized    Reason = "oversized"
	ReasonNotOwned     Reason = "not-owned"
	ReasonChanged      Reason = "changed"
)

// Error is a refused or failed report write. It carries the reason class only: a message built
// from an operating system error could name inspected paths.
type Error struct{ Reason Reason }

func (e *Error) Error() string { return "report not written: " + string(e.Reason) }

// Text says the reason in plain words, for the line on standard error.
func (r Reason) Text() string {
	switch r {
	case ReasonSymlink:
		return "the path is a symbolic link"
	case ReasonNotRegular:
		return "the path is not a regular file"
	case ReasonDirectoryMissing:
		return "the folder does not exist"
	case ReasonPermissionDenied:
		return "permission denied"
	case ReasonIsSource:
		return "the path is a file the scan reads or checks"
	case ReasonDuplicate:
		return "another report names the same file"
	case ReasonAmbiguousName:
		return "a new file name must use plain ASCII letters, digits and punctuation"
	case ReasonWriteFailed:
		return "the file could not be written"
	case ReasonNotDirectory:
		return "the path is not a folder"
	case ReasonExists:
		return "the name is already taken"
	case ReasonOversized:
		return "the file is larger than Abri reads"
	case ReasonNotOwned:
		return "the path is not owned by you"
	case ReasonChanged:
		return "the path changed while Abri used it"
	}
	return string(r)
}

// fileID names a file as the system does, by device and inode.
type fileID struct{ dev, ino uint64 }

func idOf(info fs.FileInfo) (fileID, bool) {
	st, ok := info.Sys().(*syscall.Stat_t)
	if !ok {
		return fileID{}, false
	}
	return fileID{dev: widen(st.Dev), ino: st.Ino}, true
}

// widen converts a device number whose type differs by platform (int32 on darwin, uint64 on linux)
// without a conversion that is redundant on one of them.
func widen[T ~int32 | ~uint64](n T) uint64 { return uint64(n) }

// Target is one report file, pinned.
type Target struct {
	// Display is the absolute path the user named, cleaned. It is the only path that is ever shown.
	Display string
	name    string
	root    *os.Root
	parent  fileID
	// file is the identity of the existing regular file, if there is one.
	file    *fileID
	refusal *Error
	// touched is set by the Guard when the scan read or checked the target.
	touched atomic.Bool
	hooks   Hooks
}

// Refusal is the reason the target was refused, or nil.
func (t *Target) Refusal() *Error { return t.refusal }

// Pin opens and checks each path. A path that cannot be written is returned with its refusal set,
// so the scan and the other reports still go ahead. Close every target when done.
func Pin(paths []string, hooks Hooks) []*Target {
	targets := make([]*Target, 0, len(paths))
	for _, p := range paths {
		targets = append(targets, pin(p, hooks))
	}
	refuseDuplicates(targets)
	if hooks.AfterPin != nil {
		hooks.AfterPin()
	}
	return targets
}

func pin(path string, hooks Hooks) *Target {
	abs := filepath.Clean(path)
	t := &Target{Display: abs, name: filepath.Base(abs), hooks: hooks}
	if !filepath.IsAbs(abs) || t.name == "." || t.name == ".." || t.name == string(filepath.Separator) {
		t.refusal = &Error{ReasonNotRegular}
		return t
	}
	dir := filepath.Dir(abs)
	root, err := os.OpenRoot(dir)
	if err != nil {
		reason := openReason(err)
		// OpenRoot reports a file where a folder was expected with an error no errno matches.
		if info, statErr := os.Stat(dir); reason == ReasonWriteFailed && statErr == nil && !info.IsDir() {
			reason = ReasonDirectoryMissing
		}
		t.refusal = &Error{reason}
		return t
	}
	t.root = root
	dirInfo, err := root.Stat(".")
	if err != nil {
		t.refusal = &Error{openReason(err)}
		return t
	}
	var ok bool
	if t.parent, ok = idOf(dirInfo); !ok {
		t.refusal = &Error{ReasonWriteFailed}
		return t
	}
	info, err := root.Lstat(t.name)
	switch {
	case errors.Is(err, fs.ErrNotExist):
		if !isASCII(t.name) {
			t.refusal = &Error{ReasonAmbiguousName}
		}
	case err != nil:
		t.refusal = &Error{openReason(err)}
	case info.Mode()&fs.ModeSymlink != 0:
		t.refusal = &Error{ReasonSymlink}
	case !info.Mode().IsRegular():
		t.refusal = &Error{ReasonNotRegular}
	default:
		if id, ok := idOf(info); ok {
			t.file = &id
		}
	}
	return t
}

// openReason maps an error from opening a folder or checking a name to a reason class.
func openReason(err error) Reason {
	switch {
	case errors.Is(err, fs.ErrNotExist), errors.Is(err, syscall.ENOTDIR):
		return ReasonDirectoryMissing
	case errors.Is(err, fs.ErrPermission):
		return ReasonPermissionDenied
	default:
		return ReasonWriteFailed
	}
}

func isASCII(s string) bool {
	for i := range len(s) {
		if s[i] >= 0x80 {
			return false
		}
	}
	return true
}

// refuseDuplicates refuses every target that names the same file as another: the same folder and a
// name equal when letter case is ignored (the volume may fold case), or the same existing file by
// identity (a link or a hard link). Both are refused, so no order decides which one is written.
func refuseDuplicates(targets []*Target) {
	for i, a := range targets {
		for _, b := range targets[i+1:] {
			if a.refusal != nil && a.refusal.Reason != ReasonDuplicate || b.refusal != nil && b.refusal.Reason != ReasonDuplicate {
				continue
			}
			sameName := a.parent == b.parent && strings.EqualFold(a.name, b.name)
			sameFile := a.file != nil && b.file != nil && *a.file == *b.file
			if sameName || sameFile {
				a.refusal, b.refusal = &Error{ReasonDuplicate}, &Error{ReasonDuplicate}
			}
		}
	}
}

// Close releases the pinned folder.
func (t *Target) Close() {
	if t.root != nil {
		_ = t.root.Close()
	}
}

// ownedByUser says whether the file's owner is the user running Abri. A file whose owner cannot be
// read is not owned.
func ownedByUser(info fs.FileInfo) bool {
	st, ok := info.Sys().(*syscall.Stat_t)
	return ok && int64(st.Uid) == int64(os.Getuid())
}

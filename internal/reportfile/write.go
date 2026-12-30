package reportfile

import (
	"crypto/rand"
	"encoding/hex"
	"errors"
	"io"
	"io/fs"
	"os"
)

// Hooks let tests produce timing-sensitive cases in process. All are nil in production.
type Hooks struct {
	// AfterPin runs once every target is pinned, so a test can swap a folder at that moment.
	AfterPin func()
	// Writer wraps the temporary file's writer, so a test can fail a write part-way.
	Writer func(io.Writer) io.Writer
	// Sync replaces the temporary file's sync, so a test can fail it.
	Sync func(*os.File) error
	// BeforeRename runs after the temporary file is closed and before it is renamed.
	BeforeRename func()
}

// reportMode is the mode of every report file: readable by its owner only.
const reportMode = 0o600

// attempts bounds the retries for a temporary name that already exists.
const attempts = 8

// Write replaces the target with data in one step: it writes a temporary file in the pinned folder,
// created exclusively with mode 0600, syncs it, checks the final name once more and renames it over
// the target. On any failure the temporary file is removed and the target is left as it was. It
// returns an *Error, never an operating system error, because those can name inspected paths.
func (t *Target) Write(data []byte) error {
	if t.refusal != nil {
		return t.refusal
	}
	if t.touched.Load() {
		return &Error{ReasonIsSource}
	}
	tmp, file, err := t.createTemp()
	if err != nil {
		return err
	}
	// discard removes the temporary file and reports why the write did not happen.
	discard := func(reason Reason) error {
		_ = t.root.Remove(tmp)
		return &Error{reason}
	}
	fail := func(reason Reason) error {
		_ = file.Close()
		return discard(reason)
	}
	// The umask can only narrow the mode the file was created with; this makes it exact.
	if err := file.Chmod(reportMode); err != nil {
		return fail(ReasonWriteFailed)
	}
	var w io.Writer = file
	if t.hooks.Writer != nil {
		w = t.hooks.Writer(w)
	}
	if _, err := w.Write(data); err != nil {
		return fail(ReasonWriteFailed)
	}
	sync := (*os.File).Sync
	if t.hooks.Sync != nil {
		sync = t.hooks.Sync
	}
	if err := sync(file); err != nil {
		return fail(ReasonWriteFailed)
	}
	if err := file.Close(); err != nil {
		return discard(ReasonWriteFailed)
	}
	if t.hooks.BeforeRename != nil {
		t.hooks.BeforeRename()
	}
	// A link or a folder planted since pinning is refused. rename(2) would replace a link rather
	// than follow it, but the target would still not be what the user named.
	if info, err := t.root.Lstat(t.name); err == nil {
		switch {
		case info.Mode()&fs.ModeSymlink != 0:
			return discard(ReasonSymlink)
		case !info.Mode().IsRegular():
			return discard(ReasonNotRegular)
		}
	} else if !errors.Is(err, fs.ErrNotExist) {
		return discard(openReason(err))
	}
	if err := t.root.Rename(tmp, t.name); err != nil {
		return discard(ReasonWriteFailed)
	}
	return nil
}

// createTemp creates a uniquely named file in the pinned folder, exclusively.
func (t *Target) createTemp() (string, *os.File, error) {
	for range attempts {
		var random [8]byte
		if _, err := rand.Read(random[:]); err != nil {
			return "", nil, &Error{ReasonWriteFailed}
		}
		name := ".abri-" + hex.EncodeToString(random[:]) + ".tmp"
		file, err := t.root.OpenFile(name, os.O_WRONLY|os.O_CREATE|os.O_EXCL, reportMode)
		switch {
		case err == nil:
			return name, file, nil
		case errors.Is(err, fs.ErrExist):
		default:
			return "", nil, &Error{openReason(err)}
		}
	}
	return "", nil, &Error{ReasonWriteFailed}
}

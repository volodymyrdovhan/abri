package reportfile

import (
	"crypto/rand"
	"encoding/hex"
	"errors"
	"io"
	"io/fs"
	"os"
	"path/filepath"
)

// Step names a step of the state write path, for fault injection in tests.
type Step string

// Steps of the state write path.
const (
	StepMkdir  Step = "mkdir"
	StepChmod  Step = "chmod"
	StepCreate Step = "create"
	StepWrite  Step = "write"
	StepSync   Step = "sync"
	StepCheck  Step = "check"
	StepLink   Step = "link"
	StepRemove Step = "remove"
)

// DirHooks let tests produce timing-sensitive and failing cases in process. All are nil in
// production.
type DirHooks struct {
	// Fault returns an error to make the named step fail as if the operating system had.
	Fault func(Step) error
	// AfterMkdir runs once a folder is created and recorded, before it is bound, so a test can swap
	// the name at that moment.
	AfterMkdir func(name string)
	// Owner replaces the check that the user owns a path.
	Owner func(fs.FileInfo) bool
	// Observe is told the path of every read and check, so the scan's guard sees them.
	Observe func(path string)
}

// Folder and file modes of the state directory (spec FR-501, NFR-502): readable by the owner only.
const (
	stateDirMode  = 0o700
	stateFileMode = 0o600
)

// Dir is one folder of the state directory, pinned: it is opened once and every later step works
// through that handle, so replacing the folder or one of its parents afterwards cannot redirect a
// read or a write (spec FR-519, ADR 0014). It is also the only way Abri creates a folder, links a
// file under a new name or removes a file.
type Dir struct {
	// Display is the absolute path of the folder, the only path that is ever shown.
	Display string
	root    *os.Root
	id      fileID
	hooks   DirHooks
}

// PinDir opens the folder at an absolute path. The parent is resolved by the operating system once;
// the folder itself must be a real folder, not a link (checked without following it). The folder
// is bound by identity: the handle that was opened must be the folder that was checked.
func PinDir(path string, hooks DirHooks) (*Dir, error) {
	abs := filepath.Clean(path)
	name := filepath.Base(abs)
	if !filepath.IsAbs(abs) || name == "." || name == ".." || name == string(filepath.Separator) {
		return nil, &Error{ReasonNotDirectory}
	}
	parent, err := os.OpenRoot(filepath.Dir(abs))
	if err != nil {
		return nil, &Error{openReason(err)}
	}
	defer func() { _ = parent.Close() }()
	d, err := open(parent, abs, name, hooks)
	if err != nil {
		return nil, err
	}
	return d, nil
}

// PinResolved opens the folder at an absolute path after resolving every link in the path,
// including the last component, once. It pins the parent of a folder that is about to be looked at
// strictly: /tmp is a link on macOS, and the folder under it is what must not be one.
func PinResolved(path string, hooks DirHooks) (*Dir, error) {
	abs := filepath.Clean(path)
	if !filepath.IsAbs(abs) {
		return nil, &Error{ReasonNotDirectory}
	}
	root, err := os.OpenRoot(abs)
	if err != nil {
		return nil, &Error{openReason(err)}
	}
	info, err := root.Stat(".")
	if err != nil {
		_ = root.Close()
		return nil, &Error{openReason(err)}
	}
	id, ok := idOf(info)
	if !ok {
		_ = root.Close()
		return nil, &Error{ReasonWriteFailed}
	}
	return &Dir{Display: abs, root: root, id: id, hooks: hooks}, nil
}

// open binds the folder called name inside root: it is looked at without following a link, opened
// as a root of its own, and refused unless the opened folder is the one that was looked at.
func open(root *os.Root, display, name string, hooks DirHooks) (*Dir, error) {
	if hooks.Observe != nil {
		hooks.Observe(display)
	}
	info, err := root.Lstat(name)
	switch {
	case err != nil:
		return nil, &Error{openReason(err)}
	case info.Mode()&fs.ModeSymlink != 0:
		return nil, &Error{ReasonSymlink}
	case !info.IsDir():
		return nil, &Error{ReasonNotDirectory}
	}
	child, err := root.OpenRoot(name)
	if err != nil {
		return nil, &Error{openReason(err)}
	}
	opened, err := child.Stat(".")
	if err != nil {
		_ = child.Close()
		return nil, &Error{openReason(err)}
	}
	want, wantOK := idOf(info)
	got, gotOK := idOf(opened)
	if !wantOK || !gotOK || want != got {
		_ = child.Close()
		return nil, &Error{ReasonChanged}
	}
	return &Dir{Display: display, root: child, id: got, hooks: hooks}, nil
}

// Close releases the folder.
func (d *Dir) Close() {
	if d.root != nil {
		_ = d.root.Close()
	}
}

// Info describes the pinned folder itself, from its open handle.
func (d *Dir) Info() (fs.FileInfo, error) {
	info, err := d.root.Stat(".")
	if err != nil {
		return nil, &Error{openReason(err)}
	}
	return info, nil
}

// OwnedByUser says whether the user running Abri owns the file or folder. A path whose owner
// cannot be read is not owned.
func (d *Dir) OwnedByUser(info fs.FileInfo) bool {
	if d.hooks.Owner != nil {
		return d.hooks.Owner(info)
	}
	return ownedByUser(info)
}

// Child pins an existing folder inside this one, with the checks of PinDir.
func (d *Dir) Child(name string) (*Dir, error) {
	return open(d.root, filepath.Join(d.Display, name), name, d.hooks)
}

// fault returns the error a test asked for at a step: a write failure, unless the test asked for
// a reason of its own by returning an *Error.
func (d *Dir) fault(step Step) error {
	if d.hooks.Fault == nil {
		return nil
	}
	err := d.hooks.Fault(step)
	if err == nil {
		return nil
	}
	var reason *Error
	if errors.As(err, &reason) {
		return reason
	}
	return &Error{ReasonWriteFailed}
}

// Mkdir creates a folder with mode exactly 0700 and returns it pinned. The folder is recorded at
// once, and the mode is set and checked through the handle that was bound to that record, so the
// name being replaced afterwards cannot make Abri change another folder. A name that is taken
// returns a reason of ReasonExists, for the caller to open and check the folder that is there.
func (d *Dir) Mkdir(name string) (*Dir, error) {
	if err := d.fault(StepMkdir); err != nil {
		return nil, err
	}
	if err := d.root.Mkdir(name, stateDirMode); err != nil {
		if errors.Is(err, fs.ErrExist) {
			return nil, &Error{ReasonExists}
		}
		return nil, &Error{openReason(err)}
	}
	created, err := d.root.Lstat(name)
	if err != nil {
		return nil, &Error{openReason(err)}
	}
	if d.hooks.AfterMkdir != nil {
		d.hooks.AfterMkdir(name)
	}
	child, err := open(d.root, filepath.Join(d.Display, name), name, d.hooks)
	if err != nil {
		return nil, err
	}
	if createdID, ok := idOf(created); !ok || createdID != child.id {
		child.Close()
		return nil, &Error{ReasonChanged}
	}
	if err := d.fault(StepChmod); err != nil {
		child.Close()
		return nil, err
	}
	// The mode the folder was created with is narrowed by the umask; this makes it exact.
	if err := child.root.Chmod(".", stateDirMode); err != nil {
		child.Close()
		return nil, &Error{ReasonWriteFailed}
	}
	info, err := child.Info()
	if err != nil || info.Mode().Perm() != stateDirMode || !child.OwnedByUser(info) {
		child.Close()
		return nil, &Error{ReasonNotOwned}
	}
	return child, nil
}

// Published is the outcome of a save that took effect.
type Published struct {
	// CleanupFailed says the temporary name could not be removed after the file was published. The
	// file is saved; the temporary file is ignored by everything that reads the folder.
	CleanupFailed bool
}

// Publish saves data as a new file called name, readable by its owner only. The file is written
// completely to a temporary name, checked, and then given its final name by a hard link, which
// fails rather than replaces when the name exists: the link is the commit point, so two saves of
// one name cannot overwrite each other. Every property of the file is checked before the link,
// because both names are the same file afterwards. A failure before the link removes the
// temporary file; after it, only removing the temporary name remains, and failing to do that is
// reported in the result, not as an error. A taken name returns a reason of ReasonExists.
func (d *Dir) Publish(name string, data []byte) (Published, error) {
	tmp, file, err := d.createTemp()
	if err != nil {
		return Published{}, err
	}
	discard := func(reason Reason) error {
		_ = d.root.Remove(tmp)
		return &Error{reason}
	}
	fail := func(reason Reason) error {
		_ = file.Close()
		return discard(reason)
	}
	if err := file.Chmod(stateFileMode); err != nil {
		return Published{}, fail(ReasonWriteFailed)
	}
	if err := d.fault(StepWrite); err != nil {
		return Published{}, fail(ReasonWriteFailed)
	}
	if _, err := file.Write(data); err != nil {
		return Published{}, fail(ReasonWriteFailed)
	}
	if err := d.fault(StepSync); err != nil {
		return Published{}, fail(ReasonWriteFailed)
	}
	if err := file.Sync(); err != nil {
		return Published{}, fail(ReasonWriteFailed)
	}
	handle, err := file.Stat()
	if err != nil {
		return Published{}, fail(ReasonWriteFailed)
	}
	if err := file.Close(); err != nil {
		return Published{}, discard(ReasonWriteFailed)
	}
	if err := d.fault(StepCheck); err != nil {
		return Published{}, discard(ReasonWriteFailed)
	}
	// The temporary name must still be the file that was written, regular, ours and private.
	info, err := d.root.Lstat(tmp)
	if err != nil || !info.Mode().IsRegular() || !os.SameFile(info, handle) ||
		info.Mode().Perm() != stateFileMode || !d.OwnedByUser(info) || info.Size() != int64(len(data)) {
		return Published{}, discard(ReasonChanged)
	}
	if err := d.fault(StepLink); err != nil {
		return Published{}, discard(ReasonWriteFailed)
	}
	if err := d.root.Link(tmp, name); err != nil {
		if errors.Is(err, fs.ErrExist) {
			return Published{}, discard(ReasonExists)
		}
		return Published{}, discard(openReason(err))
	}
	// Committed. Removing the temporary name is housekeeping.
	if err := d.fault(StepRemove); err != nil {
		return Published{CleanupFailed: true}, nil
	}
	if err := d.root.Remove(tmp); err != nil {
		return Published{CleanupFailed: true}, nil
	}
	return Published{}, nil
}

// createTemp creates a uniquely named file in the folder, exclusively, with mode 0600.
func (d *Dir) createTemp() (string, *os.File, error) {
	if err := d.fault(StepCreate); err != nil {
		return "", nil, err
	}
	for range attempts {
		var random [8]byte
		if _, err := rand.Read(random[:]); err != nil {
			return "", nil, &Error{ReasonWriteFailed}
		}
		name := ".abri-" + hex.EncodeToString(random[:]) + ".tmp"
		file, err := d.root.OpenFile(name, os.O_WRONLY|os.O_CREATE|os.O_EXCL, stateFileMode)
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

// Entries lists the names in the folder and their types, without following any link.
func (d *Dir) Entries() ([]fs.DirEntry, error) {
	entries, err := fs.ReadDir(d.root.FS(), ".")
	if err != nil {
		return nil, &Error{openReason(err)}
	}
	return entries, nil
}

// Lstat describes a name in the folder without following a link.
func (d *Dir) Lstat(name string) (fs.FileInfo, error) {
	if d.hooks.Observe != nil {
		d.hooks.Observe(filepath.Join(d.Display, name))
	}
	info, err := d.root.Lstat(name)
	if err != nil {
		return nil, &Error{openReason(err)}
	}
	return info, nil
}

// ReadFile reads a regular file in the folder, at most limit bytes. A link or another kind of file
// is refused without being opened, a file larger than the limit is refused, and the file that was
// opened must be the file that was looked at. It returns the opened file's own description, which
// the caller keeps to check the owner and to remove exactly this file later.
func (d *Dir) ReadFile(name string, limit int64) ([]byte, fs.FileInfo, error) {
	info, err := d.Lstat(name)
	if err != nil {
		return nil, nil, err
	}
	switch {
	case info.Mode()&fs.ModeSymlink != 0:
		return nil, nil, &Error{ReasonSymlink}
	case !info.Mode().IsRegular():
		return nil, nil, &Error{ReasonNotRegular}
	case info.Size() > limit:
		return nil, nil, &Error{ReasonOversized}
	}
	file, err := d.root.Open(name)
	if err != nil {
		return nil, nil, &Error{openReason(err)}
	}
	defer func() { _ = file.Close() }()
	opened, err := file.Stat()
	if err != nil {
		return nil, nil, &Error{openReason(err)}
	}
	if !os.SameFile(info, opened) {
		return nil, nil, &Error{ReasonChanged}
	}
	data, err := io.ReadAll(io.LimitReader(file, limit+1))
	switch {
	case err != nil:
		return nil, nil, &Error{openReason(err)}
	case int64(len(data)) > limit:
		return nil, nil, &Error{ReasonOversized}
	}
	return data, opened, nil
}

// RemoveChecked removes a regular file that is still the one that was observed: the name is
// looked at again without following a link, and a file that is a link, another kind, or another
// file than the observed one is left alone.
func (d *Dir) RemoveChecked(name string, observed fs.FileInfo) error {
	if err := d.fault(StepRemove); err != nil {
		return err
	}
	info, err := d.Lstat(name)
	if err != nil {
		return err
	}
	if !info.Mode().IsRegular() || !os.SameFile(info, observed) {
		return &Error{ReasonChanged}
	}
	if err := d.root.Remove(name); err != nil {
		return &Error{openReason(err)}
	}
	return nil
}

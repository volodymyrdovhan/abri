package reportfile

import (
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"syscall"
	"testing"
)

func stateReason(err error) Reason {
	var e *Error
	if errors.As(err, &e) {
		return e.Reason
	}
	return ""
}

func pinState(t *testing.T, path string, hooks DirHooks) *Dir {
	t.Helper()
	d, err := PinDir(path, hooks)
	if err != nil {
		t.Fatalf("PinDir(%s): %v", path, err)
	}
	t.Cleanup(d.Close)
	return d
}

// withUmask runs a test body under a umask and restores the old one.
func withUmask(t *testing.T, mask int, body func()) {
	t.Helper()
	old := syscall.Umask(mask)
	defer syscall.Umask(old)
	body()
}

func modeOf(t *testing.T, path string) fs.FileMode {
	t.Helper()
	info, err := os.Lstat(path)
	if err != nil {
		t.Fatal(err)
	}
	return info.Mode().Perm()
}

func names(t *testing.T, dir string) []string {
	t.Helper()
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	var out []string
	for _, e := range entries {
		out = append(out, e.Name())
	}
	return out
}

func TestPinDir(t *testing.T) {
	root := tempDir(t)
	if err := os.Mkdir(filepath.Join(root, "real"), 0o700); err != nil {
		t.Fatal(err)
	}
	put(t, filepath.Join(root, "file"), "x")
	if err := os.Symlink(filepath.Join(root, "real"), filepath.Join(root, "link")); err != nil {
		t.Fatal(err)
	}
	tests := []struct {
		name, path string
		want       Reason
	}{
		{"a folder", filepath.Join(root, "real"), ""},
		{"a missing folder", filepath.Join(root, "missing"), ReasonDirectoryMissing},
		{"a missing parent", filepath.Join(root, "missing", "real"), ReasonDirectoryMissing},
		{"a file", filepath.Join(root, "file"), ReasonNotDirectory},
		{"a link to a folder", filepath.Join(root, "link"), ReasonSymlink},
		{"a relative path", "real", ReasonNotDirectory},
		{"the root", "/", ReasonNotDirectory},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			d, err := PinDir(tt.path, DirHooks{})
			if d != nil {
				defer d.Close()
			}
			if got := stateReason(err); got != tt.want {
				t.Errorf("reason = %q, want %q (err %v)", got, tt.want, err)
			}
		})
	}
}

func TestPinDirFollowsLinksInTheParentOnly(t *testing.T) {
	root := tempDir(t)
	if err := os.MkdirAll(filepath.Join(root, "real", "state"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(filepath.Join(root, "real"), filepath.Join(root, "alias")); err != nil {
		t.Fatal(err)
	}
	// /tmp is a link on macOS: a link above the folder is resolved once and pinned.
	d := pinState(t, filepath.Join(root, "alias", "state"), DirHooks{})
	if d.Display != filepath.Join(root, "alias", "state") {
		t.Errorf("display = %q", d.Display)
	}
}

func TestChildBindsByIdentity(t *testing.T) {
	root := tempDir(t)
	if err := os.MkdirAll(filepath.Join(root, "a", "b"), 0o700); err != nil {
		t.Fatal(err)
	}
	d := pinState(t, filepath.Join(root, "a"), DirHooks{})
	child, err := d.Child("b")
	if err != nil {
		t.Fatal(err)
	}
	child.Close()
	if _, err := d.Child("missing"); stateReason(err) != ReasonDirectoryMissing {
		t.Errorf("missing child = %v", err)
	}
	put(t, filepath.Join(root, "a", "plain"), "x")
	if _, err := d.Child("plain"); stateReason(err) != ReasonNotDirectory {
		t.Errorf("file child = %v", err)
	}
	if err := os.Symlink(filepath.Join(root, "a", "b"), filepath.Join(root, "a", "ln")); err != nil {
		t.Fatal(err)
	}
	if _, err := d.Child("ln"); stateReason(err) != ReasonSymlink {
		t.Errorf("link child = %v", err)
	}
}

func TestDirMkdir(t *testing.T) {
	for _, mask := range []int{0o077, 0o000, 0o022} {
		withUmask(t, mask, func() {
			root := tempDir(t)
			parent := pinState(t, root, DirHooks{})
			child, err := parent.Mkdir("snapshots")
			if err != nil {
				t.Fatalf("umask %04o: %v", mask, err)
			}
			defer child.Close()
			if got := modeOf(t, filepath.Join(root, "snapshots")); got != 0o700 {
				t.Errorf("umask %04o: mode = %04o, want 0700", mask, got)
			}
			// The returned folder works: a file can be published in it.
			if _, err := child.Publish("a.json", []byte("{}")); err != nil {
				t.Errorf("publish in the new folder: %v", err)
			}
		})
	}
}

func TestDirMkdirNameTaken(t *testing.T) {
	root := tempDir(t)
	if err := os.Mkdir(filepath.Join(root, "taken"), 0o755); err != nil {
		t.Fatal(err)
	}
	parent := pinState(t, root, DirHooks{})
	if _, err := parent.Mkdir("taken"); stateReason(err) != ReasonExists {
		t.Errorf("reason = %v, want exists", err)
	}
	if got := modeOf(t, filepath.Join(root, "taken")); got != 0o755 {
		t.Errorf("an existing folder's mode was changed to %04o", got)
	}
}

func TestDirMkdirFaultsAndOwner(t *testing.T) {
	boom := errors.New("injected")
	for _, step := range []Step{StepMkdir, StepChmod} {
		root := tempDir(t)
		parent := pinState(t, root, DirHooks{Fault: func(s Step) error {
			if s == step {
				return boom
			}
			return nil
		}})
		if _, err := parent.Mkdir("state"); stateReason(err) != ReasonWriteFailed {
			t.Errorf("fault at %s = %v", step, err)
		}
	}
	root := tempDir(t)
	parent := pinState(t, root, DirHooks{Owner: func(fs.FileInfo) bool { return false }})
	if _, err := parent.Mkdir("state"); stateReason(err) != ReasonNotOwned {
		t.Errorf("a folder not owned by the user = %v", err)
	}
}

// TestMkdirSwapBetweenCreateAndBind proves that a name replaced after the folder was created never
// gets its mode changed: the folder that was recorded is the one that is changed, or nothing is.
func TestMkdirSwapBetweenCreateAndBind(t *testing.T) {
	for _, kind := range []string{"link", "folder"} {
		t.Run(kind, func(t *testing.T) {
			root := tempDir(t)
			victim := filepath.Join(root, "victim")
			if err := os.Mkdir(victim, 0o755); err != nil {
				t.Fatal(err)
			}
			parent := pinState(t, root, DirHooks{AfterMkdir: func(name string) {
				path := filepath.Join(root, name)
				if kind == "link" {
					if err := os.Remove(path); err != nil {
						t.Error(err)
					}
					if err := os.Symlink(victim, path); err != nil {
						t.Error(err)
					}
					return
				}
				// A folder made before the old one goes cannot share its inode number.
				other := filepath.Join(root, "other")
				if err := os.Mkdir(other, 0o755); err != nil {
					t.Error(err)
				}
				// os.Rename refuses to replace a folder; the system call does not.
				if err := syscall.Rename(other, path); err != nil {
					t.Error(err)
				}
			}})
			child, err := parent.Mkdir("state")
			if err == nil {
				child.Close()
				t.Fatal("a swapped name must be refused")
			}
			if got := modeOf(t, victim); got != 0o755 {
				t.Errorf("the swapped-in link target's mode became %04o", got)
			}
			if kind == "folder" {
				if got := modeOf(t, filepath.Join(root, "state")); got != 0o755 {
					t.Errorf("the swapped-in folder's mode became %04o", got)
				}
			}
		})
	}
}

func TestDirPublish(t *testing.T) {
	for _, mask := range []int{0o077, 0o000, 0o022} {
		withUmask(t, mask, func() {
			dir := tempDir(t)
			d := pinState(t, dir, DirHooks{})
			res, err := d.Publish("one.json", []byte(`{"a":1}`))
			if err != nil || res.CleanupFailed {
				t.Fatalf("umask %04o: %v %+v", mask, err, res)
			}
			if got := modeOf(t, filepath.Join(dir, "one.json")); got != 0o600 {
				t.Errorf("umask %04o: mode = %04o, want 0600", mask, got)
			}
			if data, _ := os.ReadFile(filepath.Join(dir, "one.json")); string(data) != `{"a":1}` {
				t.Errorf("content = %q", data)
			}
			if got := names(t, dir); len(got) != 1 {
				t.Errorf("umask %04o: the folder holds %v, want the file alone", mask, got)
			}
		})
	}
}

func TestDirPublishNeverReplaces(t *testing.T) {
	dir := tempDir(t)
	d := pinState(t, dir, DirHooks{})
	if _, err := d.Publish("one.json", []byte("first")); err != nil {
		t.Fatal(err)
	}
	if _, err := d.Publish("one.json", []byte("second")); stateReason(err) != ReasonExists {
		t.Errorf("reason = %v, want exists", err)
	}
	if data, _ := os.ReadFile(filepath.Join(dir, "one.json")); string(data) != "first" {
		t.Errorf("the first file was replaced: %q", data)
	}
	if got := names(t, dir); len(got) != 1 {
		t.Errorf("a refused save left %v", got)
	}
}

func TestDirPublishFaults(t *testing.T) {
	boom := errors.New("injected")
	for _, step := range []Step{StepCreate, StepWrite, StepSync, StepCheck, StepLink} {
		t.Run(string(step), func(t *testing.T) {
			dir := tempDir(t)
			put(t, filepath.Join(dir, "old.json"), "old")
			d := pinState(t, dir, DirHooks{Fault: func(s Step) error {
				if s == step {
					return boom
				}
				return nil
			}})
			if _, err := d.Publish("new.json", []byte("new")); stateReason(err) != ReasonWriteFailed {
				t.Fatalf("fault at %s = %v", step, err)
			}
			if got := names(t, dir); len(got) != 1 || got[0] != "old.json" {
				t.Errorf("fault at %s left %v, want the old file alone", step, got)
			}
		})
	}
}

func TestDirPublishCleanupFailureStillSaves(t *testing.T) {
	dir := tempDir(t)
	d := pinState(t, dir, DirHooks{Fault: func(s Step) error {
		if s == StepRemove {
			return errors.New("injected")
		}
		return nil
	}})
	res, err := d.Publish("new.json", []byte("new"))
	if err != nil || !res.CleanupFailed {
		t.Fatalf("result = %+v, %v; want saved with a cleanup warning", res, err)
	}
	if data, _ := os.ReadFile(filepath.Join(dir, "new.json")); string(data) != "new" {
		t.Errorf("content = %q", data)
	}
	var temps int
	for _, n := range names(t, dir) {
		if strings.HasPrefix(n, ".abri-") && strings.HasSuffix(n, ".tmp") {
			temps++
		}
	}
	if temps != 1 {
		t.Errorf("temporary files = %d, want the one left behind", temps)
	}
}

func TestDirPublishConcurrentSameName(t *testing.T) {
	dir := tempDir(t)
	const workers = 8
	results := make(chan error, workers)
	var wg sync.WaitGroup
	for i := range workers {
		wg.Add(1)
		go func() {
			defer wg.Done()
			d, err := PinDir(dir, DirHooks{})
			if err != nil {
				results <- err
				return
			}
			defer d.Close()
			_, err = d.Publish("one.json", []byte(strings.Repeat(string(rune('a'+i)), 1000)))
			results <- err
		}()
	}
	wg.Wait()
	close(results)
	won, taken := 0, 0
	for err := range results {
		switch reason := stateReason(err); {
		case err == nil:
			won++
		case reason == ReasonExists:
			taken++
		default:
			t.Errorf("unexpected error %v", err)
		}
	}
	if won != 1 || taken != workers-1 {
		t.Errorf("won %d taken %d, want 1 and %d", won, taken, workers-1)
	}
	data, _ := os.ReadFile(filepath.Join(dir, "one.json"))
	if len(data) != 1000 || strings.Trim(string(data), string(data[:1])) != "" {
		t.Errorf("the winner's file is not whole: %d bytes", len(data))
	}
	if got := names(t, dir); len(got) != 1 {
		t.Errorf("the folder holds %v", got)
	}
}

func TestDirRemoveChecked(t *testing.T) {
	dir := tempDir(t)
	d := pinState(t, dir, DirHooks{})
	put(t, filepath.Join(dir, "a.json"), "a")
	seen, err := d.Lstat("a.json")
	if err != nil {
		t.Fatal(err)
	}
	if err := d.RemoveChecked("a.json", seen); err != nil {
		t.Fatalf("remove: %v", err)
	}
	if len(names(t, dir)) != 0 {
		t.Error("the file was not removed")
	}

	// A different file under the same name is left alone.
	put(t, filepath.Join(dir, "b.json"), "b")
	seen, _ = d.Lstat("b.json")
	// Written before the old file goes, so it cannot share the old file's inode number.
	put(t, filepath.Join(dir, "b.next"), "replaced")
	if err := os.Rename(filepath.Join(dir, "b.next"), filepath.Join(dir, "b.json")); err != nil {
		t.Fatal(err)
	}
	if stateReason(d.RemoveChecked("b.json", seen)) != ReasonChanged {
		t.Error("a replaced file must be left alone")
	}
	if data, _ := os.ReadFile(filepath.Join(dir, "b.json")); string(data) != "replaced" {
		t.Error("the replacement was removed")
	}

	// A link, a folder and a missing name are left alone.
	if err := os.Symlink(filepath.Join(dir, "b.json"), filepath.Join(dir, "ln")); err != nil {
		t.Fatal(err)
	}
	linkInfo, _ := d.Lstat("ln")
	if d.RemoveChecked("ln", linkInfo) == nil {
		t.Error("a link must not be removed")
	}
	if err := os.Mkdir(filepath.Join(dir, "sub"), 0o700); err != nil {
		t.Fatal(err)
	}
	subInfo, _ := d.Lstat("sub")
	if d.RemoveChecked("sub", subInfo) == nil {
		t.Error("a folder must not be removed")
	}
	if stateReason(d.RemoveChecked("missing", seen)) != ReasonDirectoryMissing {
		t.Error("a missing name must report as missing")
	}
	if err := d.RemoveChecked("b.json", seen); err == nil {
		t.Error("a stale observation must not remove the file")
	}
}

func TestDirRemoveCheckedFault(t *testing.T) {
	dir := tempDir(t)
	put(t, filepath.Join(dir, "a.json"), "a")
	d := pinState(t, dir, DirHooks{Fault: func(s Step) error {
		if s == StepRemove {
			return errors.New("injected")
		}
		return nil
	}})
	info, _ := d.Lstat("a.json")
	if d.RemoveChecked("a.json", info) == nil || len(names(t, dir)) != 1 {
		t.Error("a failed removal must leave the file")
	}
}

func TestDirReadFile(t *testing.T) {
	dir := tempDir(t)
	put(t, filepath.Join(dir, "a.json"), "hello")
	put(t, filepath.Join(dir, "big.json"), strings.Repeat("x", 101))
	if err := os.Mkdir(filepath.Join(dir, "sub"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(filepath.Join(dir, "a.json"), filepath.Join(dir, "ln.json")); err != nil {
		t.Fatal(err)
	}
	var observed []string
	d := pinState(t, dir, DirHooks{Observe: func(p string) { observed = append(observed, p) }})
	data, info, err := d.ReadFile("a.json", 100)
	if err != nil || string(data) != "hello" || !info.Mode().IsRegular() || !d.OwnedByUser(info) {
		t.Fatalf("read = %q %v %v", data, info, err)
	}
	for name, want := range map[string]Reason{
		"big.json": ReasonOversized, "sub": ReasonNotRegular, "ln.json": ReasonSymlink, "missing.json": ReasonDirectoryMissing,
	} {
		if _, _, err := d.ReadFile(name, 100); stateReason(err) != want {
			t.Errorf("%s: %v, want %s", name, err, want)
		}
	}
	if _, _, err := d.ReadFile("big.json", 101); err != nil {
		t.Errorf("a file exactly at the limit must be read: %v", err)
	}
	if len(observed) == 0 {
		t.Error("reads must be reported to the observer")
	}
}

func TestDirEntries(t *testing.T) {
	dir := tempDir(t)
	put(t, filepath.Join(dir, "a.json"), "a")
	if err := os.Symlink(filepath.Join(dir, "a.json"), filepath.Join(dir, "ln")); err != nil {
		t.Fatal(err)
	}
	d := pinState(t, dir, DirHooks{})
	entries, err := d.Entries()
	if err != nil || len(entries) != 2 {
		t.Fatalf("entries = %v %v", entries, err)
	}
	for _, e := range entries {
		if e.Name() == "ln" && e.Type()&fs.ModeSymlink == 0 {
			t.Error("a link must be listed as a link, not followed")
		}
	}
}

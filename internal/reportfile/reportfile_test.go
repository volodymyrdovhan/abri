package reportfile

import (
	"errors"
	"io"
	"os"
	"path/filepath"
	"slices"
	"syscall"
	"testing"
)

// tempDir returns a temporary directory with its own links resolved (macOS puts it behind /var).
func tempDir(t *testing.T) string {
	t.Helper()
	dir, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	return dir
}

func put(t *testing.T, path, content string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(content), 0o644); err != nil {
		t.Fatal(err)
	}
}

func pinOne(t *testing.T, path string, hooks Hooks) *Target {
	t.Helper()
	targets := Pin([]string{path}, hooks)
	t.Cleanup(func() {
		for _, tg := range targets {
			tg.Close()
		}
	})
	return targets[0]
}

func wantReason(t *testing.T, err error, want Reason) {
	t.Helper()
	var e *Error
	if !errors.As(err, &e) || e.Reason != want {
		t.Fatalf("error = %v, want reason %q", err, want)
	}
}

func TestPin(t *testing.T) {
	dir := tempDir(t)
	put(t, filepath.Join(dir, "existing.json"), "old")
	put(t, filepath.Join(dir, "real", "x"), "x")
	if err := os.Symlink(filepath.Join(dir, "existing.json"), filepath.Join(dir, "link.json")); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(filepath.Join(dir, "real"), filepath.Join(dir, "linkdir")); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(filepath.Join(dir, "folder"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := syscall.Mkfifo(filepath.Join(dir, "pipe"), 0o600); err != nil {
		t.Fatal(err)
	}
	put(t, filepath.Join(dir, "café.json"), "old")

	tests := []struct {
		name string
		path string
		want Reason
	}{
		{"new file", filepath.Join(dir, "new.json"), ""},
		{"existing regular file", filepath.Join(dir, "existing.json"), ""},
		{"existing non-ASCII file", filepath.Join(dir, "café.json"), ""},
		{"parent reached through a link", filepath.Join(dir, "linkdir", "new.json"), ""},
		{"final symbolic link", filepath.Join(dir, "link.json"), ReasonSymlink},
		{"final link to a folder", filepath.Join(dir, "linkdir"), ReasonSymlink},
		{"folder", filepath.Join(dir, "folder"), ReasonNotRegular},
		{"named pipe", filepath.Join(dir, "pipe"), ReasonNotRegular},
		{"missing folder", filepath.Join(dir, "nowhere", "new.json"), ReasonDirectoryMissing},
		{"parent is a file", filepath.Join(dir, "existing.json", "new.json"), ReasonDirectoryMissing},
		{"new non-ASCII name", filepath.Join(dir, "résumé.json"), ReasonAmbiguousName},
		{"relative path", "report.json", ReasonNotRegular},
		{"dot", filepath.Join(dir, "."), ReasonNotRegular},
		{"root", "/", ReasonNotRegular},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			tg := pinOne(t, tc.path, Hooks{})
			if tc.want == "" {
				if tg.Refusal() != nil {
					t.Fatalf("refused: %v", tg.Refusal())
				}
				return
			}
			if tg.Refusal() == nil || tg.Refusal().Reason != tc.want {
				t.Fatalf("refusal = %v, want %q", tg.Refusal(), tc.want)
			}
			wantReason(t, tg.Write([]byte("x")), tc.want)
		})
	}
}

func TestPinPermissions(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("permissions do not bind the superuser")
	}
	dir := tempDir(t)
	closed := filepath.Join(dir, "closed")
	if err := os.Mkdir(closed, 0o000); err != nil {
		t.Fatal(err)
	}
	readOnly := filepath.Join(dir, "readonly")
	if err := os.Mkdir(readOnly, 0o500); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chmod(closed, 0o755); _ = os.Chmod(readOnly, 0o755) })

	tg := pinOne(t, filepath.Join(closed, "r.json"), Hooks{})
	if tg.Refusal() == nil || tg.Refusal().Reason != ReasonPermissionDenied {
		t.Errorf("a folder that cannot be entered: refusal = %v", tg.Refusal())
	}
	tg = pinOne(t, filepath.Join(readOnly, "r.json"), Hooks{})
	if tg.Refusal() != nil {
		t.Fatalf("a read-only folder is refused only when written: %v", tg.Refusal())
	}
	wantReason(t, tg.Write([]byte("x")), ReasonPermissionDenied)
	if entries, _ := os.ReadDir(readOnly); len(entries) != 0 {
		t.Errorf("the folder holds %d entries after a refused write", len(entries))
	}
}

func TestDuplicates(t *testing.T) {
	dir := tempDir(t)
	put(t, filepath.Join(dir, "a.json"), "old")
	if err := os.Link(filepath.Join(dir, "a.json"), filepath.Join(dir, "hard.json")); err != nil {
		t.Fatal(err)
	}
	put(t, filepath.Join(dir, "other.json"), "old")
	if err := os.Symlink(dir, filepath.Join(dir, "self")); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(filepath.Join(dir, "sub"), 0o755); err != nil {
		t.Fatal(err)
	}

	tests := []struct {
		name string
		a, b string
		dup  bool
	}{
		{"same spelling", filepath.Join(dir, "x.json"), filepath.Join(dir, "x.json"), true},
		{"different case, absent", filepath.Join(dir, "x.json"), filepath.Join(dir, "X.JSON"), true},
		{"through a link to the folder", filepath.Join(dir, "x.json"), filepath.Join(dir, "self", "x.json"), true},
		{"unclean spelling", filepath.Join(dir, "sub", "..", "x.json"), filepath.Join(dir, "x.json"), true},
		{"hard link to an existing file", filepath.Join(dir, "a.json"), filepath.Join(dir, "hard.json"), true},
		{"different files", filepath.Join(dir, "a.json"), filepath.Join(dir, "other.json"), false},
		{"same name, different folders", filepath.Join(dir, "x.json"), filepath.Join(dir, "sub", "x.json"), false},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			targets := Pin([]string{tc.a, tc.b}, Hooks{})
			defer func() {
				for _, tg := range targets {
					tg.Close()
				}
			}()
			for i, tg := range targets {
				got := tg.Refusal() != nil && tg.Refusal().Reason == ReasonDuplicate
				if got != tc.dup {
					t.Errorf("target %d: duplicate = %v, want %v (refusal %v)", i, got, tc.dup, tg.Refusal())
				}
			}
			if tc.dup {
				for _, tg := range targets {
					wantReason(t, tg.Write([]byte("x")), ReasonDuplicate)
				}
				if _, err := os.Lstat(filepath.Join(dir, "x.json")); err == nil {
					t.Error("a duplicate was written")
				}
			}
		})
	}
}

func TestWrite(t *testing.T) {
	dir := tempDir(t)
	path := filepath.Join(dir, "report.json")
	tg := pinOne(t, path, Hooks{})
	if err := tg.Write([]byte("first")); err != nil {
		t.Fatal(err)
	}
	checkFile(t, path, "first")

	// An existing regular file is replaced in one step, and the result is 0600 whatever it was.
	if err := os.Chmod(path, 0o644); err != nil {
		t.Fatal(err)
	}
	tg2 := pinOne(t, path, Hooks{})
	if err := tg2.Write([]byte("second")); err != nil {
		t.Fatal(err)
	}
	checkFile(t, path, "second")
	assertNoTemporaryFiles(t, dir, "report.json")
}

func checkFile(t *testing.T, path, content string) {
	t.Helper()
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if string(data) != content {
		t.Errorf("%s holds %q, want %q", path, data, content)
	}
	info, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	if info.Mode().Perm() != 0o600 {
		t.Errorf("%s has mode %v, want 0600", path, info.Mode().Perm())
	}
}

// assertNoTemporaryFiles checks that nothing but the named files is left in the folder.
func assertNoTemporaryFiles(t *testing.T, dir string, keep ...string) {
	t.Helper()
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	for _, e := range entries {
		if !slices.Contains(keep, e.Name()) {
			t.Errorf("unexpected entry %q left in %s", e.Name(), dir)
		}
	}
}

func TestUmask(t *testing.T) {
	for _, mask := range []int{0o000, 0o077, 0o277} {
		dir := tempDir(t)
		path := filepath.Join(dir, "r.json")
		old := syscall.Umask(mask)
		err := pinOne(t, path, Hooks{}).Write([]byte("x"))
		syscall.Umask(old)
		if err != nil {
			t.Fatalf("umask %#o: %v", mask, err)
		}
		info, err := os.Stat(path)
		if err != nil {
			t.Fatal(err)
		}
		if info.Mode().Perm() != 0o600 {
			t.Errorf("umask %#o: mode %v, want 0600", mask, info.Mode().Perm())
		}
	}
}

type failingWriter struct {
	w io.Writer
	n int
}

func (f *failingWriter) Write(p []byte) (int, error) {
	n := min(f.n, len(p))
	if n > 0 {
		_, _ = f.w.Write(p[:n])
	}
	return n, errors.New("disk full")
}

func TestWriteFailureLeavesTarget(t *testing.T) {
	failures := map[string]Hooks{
		"write fails part-way": {Writer: func(w io.Writer) io.Writer { return &failingWriter{w: w, n: 3} }},
		"sync fails":           {Sync: func(*os.File) error { return errors.New("sync failed") }},
	}
	for name, hooks := range failures {
		t.Run(name, func(t *testing.T) {
			dir := tempDir(t)
			path := filepath.Join(dir, "report.json")
			put(t, path, "previous")
			wantReason(t, pinOne(t, path, hooks).Write([]byte("replacement text")), ReasonWriteFailed)
			data, err := os.ReadFile(path)
			if err != nil || string(data) != "previous" {
				t.Errorf("the previous file is %q (%v), want it unchanged", data, err)
			}
			assertNoTemporaryFiles(t, dir, "report.json")
		})
	}
}

func TestFinalNameBecomesALinkBeforeRename(t *testing.T) {
	dir := tempDir(t)
	path := filepath.Join(dir, "report.json")
	victim := filepath.Join(dir, "victim.txt")
	put(t, victim, "victim")
	hooks := Hooks{BeforeRename: func() {
		if err := os.Symlink(victim, path); err != nil {
			t.Fatal(err)
		}
	}}
	wantReason(t, pinOne(t, path, hooks).Write([]byte("report")), ReasonSymlink)
	checkVictim, err := os.ReadFile(victim)
	if err != nil || string(checkVictim) != "victim" {
		t.Errorf("the link target holds %q (%v), want it untouched", checkVictim, err)
	}
	assertNoTemporaryFiles(t, dir, "report.json", "victim.txt")
}

// TestParentReplacedAfterPinning shows that the pinned folder handle, not the path, decides where
// the report goes: a folder swapped for a link to somewhere else after pinning is not followed.
func TestParentReplacedAfterPinning(t *testing.T) {
	base := tempDir(t)
	chosen, evil := filepath.Join(base, "chosen"), filepath.Join(base, "evil")
	for _, d := range []string{chosen, evil} {
		if err := os.Mkdir(d, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	moved := filepath.Join(base, "chosen.moved")
	hooks := Hooks{AfterPin: func() {
		if err := os.Rename(chosen, moved); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink(evil, chosen); err != nil {
			t.Fatal(err)
		}
	}}
	tg := pinOne(t, filepath.Join(chosen, "report.json"), hooks)
	if err := tg.Write([]byte("report")); err != nil {
		t.Fatal(err)
	}
	checkFile(t, filepath.Join(moved, "report.json"), "report")
	assertNoTemporaryFiles(t, evil)
}

func TestTouchedTargetIsNotWritten(t *testing.T) {
	dir := tempDir(t)
	path := filepath.Join(dir, "settings.json")
	put(t, path, "source")
	tg := pinOne(t, path, Hooks{})
	NewGuard([]*Target{tg}).Observe("open", path)
	wantReason(t, tg.Write([]byte("report")), ReasonIsSource)
	if data, _ := os.ReadFile(path); string(data) != "source" {
		t.Errorf("the source holds %q after a refused write", data)
	}
	assertNoTemporaryFiles(t, dir, "settings.json")
}

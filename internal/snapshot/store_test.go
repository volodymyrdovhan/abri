package snapshot

import (
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"testing"

	"github.com/volodymyrdovhan/abri/internal/reportfile"
)

const testKey = "0123456789abcdef"

func tempDir(t *testing.T) string {
	t.Helper()
	dir, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	return dir
}

func mkdir(t *testing.T, path string, mode fs.FileMode) {
	t.Helper()
	if err := os.MkdirAll(path, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(path, mode); err != nil {
		t.Fatal(err)
	}
}

// levels creates state/snapshots/<key> with private modes and returns the state directory.
func levels(t *testing.T, root string) string {
	t.Helper()
	state := filepath.Join(root, "state")
	mkdir(t, state, 0o700)
	mkdir(t, filepath.Join(state, "snapshots"), 0o700)
	mkdir(t, filepath.Join(state, "snapshots", testKey), 0o700)
	return state
}

func open(t *testing.T, state string, hooks reportfile.DirHooks) *Store {
	t.Helper()
	s := Open(state, testKey, hooks)
	t.Cleanup(s.Close)
	return s
}

func listing(t *testing.T, dir string) []string {
	t.Helper()
	var out []string
	err := filepath.WalkDir(dir, func(p string, _ fs.DirEntry, err error) error {
		if err == nil && p != dir {
			out = append(out, p)
		}
		return err
	})
	if err != nil {
		t.Fatal(err)
	}
	return out
}

func TestOpenAbsentLevelsCreateNothing(t *testing.T) {
	root := tempDir(t)
	before := listing(t, root)
	for name, state := range map[string]string{
		"no state directory": filepath.Join(root, "state"),
		"no parent":          filepath.Join(root, "missing", "state"),
	} {
		s := open(t, state, reportfile.DirHooks{})
		if s.Refusal() != nil || s.Exists() || s.ScopeDir() != nil {
			t.Errorf("%s: refusal %v exists %v", name, s.Refusal(), s.Exists())
		}
		if c, err := s.List(); err != nil || len(c.Final) != 0 {
			t.Errorf("%s: list = %+v %v", name, c, err)
		}
	}
	if got := listing(t, root); !slices.Equal(got, before) {
		t.Errorf("opening created %v", got)
	}

	// A state directory with levels missing below it.
	state := filepath.Join(root, "state")
	mkdir(t, state, 0o700)
	if s := open(t, state, reportfile.DirHooks{}); s.Refusal() != nil || s.Exists() {
		t.Error("a state directory without snapshots has no scope")
	}
	mkdir(t, filepath.Join(state, "snapshots"), 0o700)
	if s := open(t, state, reportfile.DirHooks{}); s.Refusal() != nil || s.Exists() {
		t.Error("a snapshots folder without the scope has no scope")
	}
}

func TestOpenExistingScope(t *testing.T) {
	root := tempDir(t)
	state := levels(t, root)
	scope := filepath.Join(state, "snapshots", testKey)
	for _, name := range []string{
		"snapshot-20261104T101500.000000002Z-000.json", "snapshot-20261104T101500.000000001Z-000.json",
		".abri-0123456789abcdef.tmp", "notes.txt",
	} {
		if err := os.WriteFile(filepath.Join(scope, name), []byte("x"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	var observed []string
	s := open(t, state, reportfile.DirHooks{Observe: func(p string) { observed = append(observed, p) }})
	if s.Refusal() != nil || !s.Exists() || s.ScopeDir() == nil {
		t.Fatalf("refusal %v exists %v", s.Refusal(), s.Exists())
	}
	c, err := s.List()
	if err != nil || len(c.Final) != 2 || c.Temp != 1 || c.Foreign != 1 || !slices.IsSorted(c.Final) {
		t.Errorf("list = %+v %v", c, err)
	}
	if len(observed) < 3 {
		t.Errorf("every level must be reported to the observer, got %v", observed)
	}
}

func TestOpenFollowsLinksAboveTheStateDirectoryOnly(t *testing.T) {
	root := tempDir(t)
	below := filepath.Join(root, "below")
	mkdir(t, below, 0o755)
	levels(t, below)
	if err := os.Symlink(below, filepath.Join(root, "alias")); err != nil {
		t.Fatal(err)
	}
	if s := open(t, filepath.Join(root, "alias", "state"), reportfile.DirHooks{}); s.Refusal() != nil || !s.Exists() {
		t.Errorf("a link above the state directory must be resolved: %v", s.Refusal())
	}
}

func TestOpenRefusals(t *testing.T) {
	type setup func(t *testing.T, root string) string
	tests := []struct {
		name  string
		setup setup
		hooks reportfile.DirHooks
		want  Reason
		level string
	}{
		{"state directory is a link", func(t *testing.T, root string) string {
			target := levels(t, root)
			link := filepath.Join(root, "linked")
			if err := os.Symlink(target, link); err != nil {
				t.Fatal(err)
			}
			return link
		}, reportfile.DirHooks{}, ReasonSymlink, "linked"},
		{"state directory is a file", func(t *testing.T, root string) string {
			path := filepath.Join(root, "state")
			if err := os.WriteFile(path, []byte("x"), 0o600); err != nil {
				t.Fatal(err)
			}
			return path
		}, reportfile.DirHooks{}, ReasonNotDirectory, "state"},
		{"state directory open to the group", func(t *testing.T, root string) string {
			state := levels(t, root)
			if err := os.Chmod(state, 0o770); err != nil {
				t.Fatal(err)
			}
			return state
		}, reportfile.DirHooks{}, ReasonTooOpen, "state"},
		{"state directory readable by others", func(t *testing.T, root string) string {
			state := levels(t, root)
			if err := os.Chmod(state, 0o755); err != nil {
				t.Fatal(err)
			}
			return state
		}, reportfile.DirHooks{}, ReasonTooOpen, "state"},
		{"snapshots folder open to the group", func(t *testing.T, root string) string {
			state := levels(t, root)
			if err := os.Chmod(filepath.Join(state, "snapshots"), 0o750); err != nil {
				t.Fatal(err)
			}
			return state
		}, reportfile.DirHooks{}, ReasonTooOpen, "snapshots"},
		{"scope folder is a link", func(t *testing.T, root string) string {
			state := levels(t, root)
			scope := filepath.Join(state, "snapshots", testKey)
			other := filepath.Join(root, "elsewhere")
			mkdir(t, other, 0o700)
			if err := os.Remove(scope); err != nil {
				t.Fatal(err)
			}
			if err := os.Symlink(other, scope); err != nil {
				t.Fatal(err)
			}
			return state
		}, reportfile.DirHooks{}, ReasonSymlink, testKey},
		{"folder not owned by the user", levels, reportfile.DirHooks{Owner: func(fs.FileInfo) bool { return false }}, ReasonNotOwned, "state"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			root := tempDir(t)
			state := tt.setup(t, root)
			s := open(t, state, tt.hooks)
			r := s.Refusal()
			if r == nil || r.Reason != tt.want || filepath.Base(r.Path) != tt.level {
				t.Fatalf("refusal = %+v, want %s at %s", r, tt.want, tt.level)
			}
			if s.Exists() || s.ScopeDir() != nil {
				t.Error("a refused store must offer no folder")
			}
			if c, err := s.List(); err != nil || len(c.Final) != 0 {
				t.Errorf("a refused store lists %+v %v", c, err)
			}
		})
	}
}

func TestOpenRefusesAnUnusablePath(t *testing.T) {
	for _, path := range []string{"", "relative/state", "/"} {
		s := Open(path, testKey, reportfile.DirHooks{})
		if s.Refusal() == nil || s.Refusal().Reason != ReasonNotDirectory {
			t.Errorf("%q: refusal = %+v", path, s.Refusal())
		}
		s.Close()
	}
}

func TestOpenDoesNotTouchWhatItRefuses(t *testing.T) {
	root := tempDir(t)
	state := levels(t, root)
	target := filepath.Join(state, "snapshots", testKey, "snapshot-20261104T101500.000000001Z-000.json")
	if err := os.WriteFile(target, []byte("keep"), 0o600); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(root, "linked")
	if err := os.Symlink(target, link); err != nil {
		t.Fatal(err)
	}
	before, _ := os.Stat(target)
	s := open(t, link, reportfile.DirHooks{})
	if s.Refusal() == nil {
		t.Fatal("a linked state directory must be refused")
	}
	after, _ := os.Stat(target)
	if !os.SameFile(before, after) || !before.ModTime().Equal(after.ModTime()) {
		t.Error("a refused store touched the snapshot behind the link")
	}
}

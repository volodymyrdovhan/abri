package reportfile

import (
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"testing"

	"github.com/volodymyrdovhan/abri/internal/safefs"
)

func guarded(t *testing.T, path string) (*Target, *Guard) {
	t.Helper()
	tg := pinOne(t, path, Hooks{})
	if tg.Refusal() != nil {
		t.Fatalf("refused: %v", tg.Refusal())
	}
	return tg, NewGuard([]*Target{tg})
}

func TestGuard(t *testing.T) {
	dir := tempDir(t)
	existing := filepath.Join(dir, "settings.json")
	put(t, existing, "{}")
	if err := os.Link(existing, filepath.Join(dir, "alias.json")); err != nil {
		t.Fatal(err)
	}
	put(t, filepath.Join(dir, "elsewhere", "settings.json"), "{}")
	if err := os.Symlink(existing, filepath.Join(dir, "link.json")); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(dir, filepath.Join(dir, "self")); err != nil {
		t.Fatal(err)
	}
	put(t, filepath.Join(dir, "café.json"), "{}")
	put(t, filepath.Join(dir, "other", "café.json"), "{}")

	tests := []struct {
		name    string
		target  string
		access  string
		touched bool
	}{
		{"same path", existing, existing, true},
		{"same path, other letter case", existing, filepath.Join(dir, "SETTINGS.json"), true},
		{"hard link under another name", existing, filepath.Join(dir, "alias.json"), true},
		{"link to the target", existing, filepath.Join(dir, "link.json"), true},
		{"through a link to the folder", existing, filepath.Join(dir, "self", "settings.json"), true},
		{"unclean spelling", existing, filepath.Join(dir, "elsewhere", "..", "settings.json"), true},
		{"absent file that is never created", filepath.Join(dir, "absent.json"), filepath.Join(dir, "absent.json"), true},
		{"absent file, other letter case", filepath.Join(dir, "absent.json"), filepath.Join(dir, "ABSENT.json"), true},
		{"non-ASCII name in the target's folder", filepath.Join(dir, "absent.json"), filepath.Join(dir, "café.json"), true},
		{"another file", existing, filepath.Join(dir, "other.json"), false},
		{"same name in another folder", existing, filepath.Join(dir, "elsewhere", "settings.json"), false},
		{"non-ASCII name in another folder", filepath.Join(dir, "absent.json"), filepath.Join(dir, "other", "café.json"), false},
		{"the folder itself", existing, dir, false},
		{"a path that does not exist", existing, filepath.Join(dir, "none", "settings.json"), false},
	}
	for _, tc := range tests {
		for _, op := range []safefs.Op{safefs.OpOpen, safefs.OpLstat, safefs.OpReadlink, safefs.OpReadDir} {
			t.Run(tc.name+" "+string(op), func(t *testing.T) {
				tg, g := guarded(t, tc.target)
				g.Observe(op, tc.access)
				if got := tg.touched.Load(); got != tc.touched {
					t.Errorf("touched = %v, want %v", got, tc.touched)
				}
			})
		}
	}
}

func TestGuardOpenedHandle(t *testing.T) {
	dir := tempDir(t)
	target := filepath.Join(dir, "target.json")
	put(t, target, "{}")
	put(t, filepath.Join(dir, "unrelated.json"), "{}")

	tg, g := guarded(t, target)
	other, err := os.Stat(filepath.Join(dir, "unrelated.json"))
	if err != nil {
		t.Fatal(err)
	}
	g.Opened("whatever", other)
	if tg.touched.Load() {
		t.Fatal("an unrelated handle touched the target")
	}
	same, err := os.Stat(target)
	if err != nil {
		t.Fatal(err)
	}
	// The path in the report is irrelevant: the identity of the opened handle decides.
	g.Opened("some/other/spelling", same)
	if !tg.touched.Load() {
		t.Fatal("the handle of the target itself did not touch it")
	}
}

func TestGuardIgnoresRefusedTargets(t *testing.T) {
	dir := tempDir(t)
	if err := os.Mkdir(filepath.Join(dir, "folder"), 0o755); err != nil {
		t.Fatal(err)
	}
	tg := pinOne(t, filepath.Join(dir, "folder"), Hooks{})
	g := NewGuard([]*Target{tg})
	if len(g.targets) != 0 {
		t.Errorf("the guard watches %d refused targets", len(g.targets))
	}
}

// TestGuardKeepsNoPaths pins the shape of what the guard retains: a flag and the identities of the
// targets, never a path or an identity of anything the scan read (ADR 0011).
func TestGuardKeepsNoPaths(t *testing.T) {
	var fields []string
	for _, f := range reflect.VisibleFields(reflect.TypeOf(Guard{})) {
		fields = append(fields, f.Name+" "+f.Type.String())
	}
	if want := []string{"targets []*reportfile.Target"}; !slices.Equal(fields, want) {
		t.Errorf("Guard fields = %v, want %v", fields, want)
	}
	var target []string
	for _, f := range reflect.VisibleFields(reflect.TypeOf(Target{})) {
		target = append(target, f.Name)
	}
	want := []string{"Display", "name", "root", "parent", "file", "refusal", "touched", "hooks"}
	if !slices.Equal(target, want) {
		t.Errorf("Target fields = %v, want %v; a new field must be reviewed against ADR 0011", target, want)
	}
}

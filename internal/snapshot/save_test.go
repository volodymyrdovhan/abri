package snapshot

import (
	"bytes"
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	"github.com/volodymyrdovhan/abri/internal/facts"
	"github.com/volodymyrdovhan/abri/internal/reportfile"
	"github.com/volodymyrdovhan/abri/internal/schematest"
)

func schematestFound(t *testing.T, state string) int { return schematest.StateDir(t, state) }

var epoch = time.Date(2026, 11, 4, 10, 0, 0, 0, time.UTC)

// saveOnce opens the store, saves a snapshot and closes it again, as one scan does.
func saveOnce(t *testing.T, state string, at time.Time, hooks reportfile.DirHooks) (Saved, error) {
	t.Helper()
	s := Open(state, testKey, hooks)
	defer s.Close()
	return s.Save(at, testSnapshot(), nil)
}

func scopeOf(state string) string { return filepath.Join(state, "snapshots", testKey) }

func finalNames(t *testing.T, state string) []string {
	t.Helper()
	var out []string
	for _, n := range names(t, scopeOf(state)) {
		if IsFinal(n) {
			out = append(out, n)
		}
	}
	slices.Sort(out)
	return out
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

func modeOf(t *testing.T, path string) fs.FileMode {
	t.Helper()
	info, err := os.Lstat(path)
	if err != nil {
		t.Fatal(err)
	}
	return info.Mode().Perm()
}

func TestSaveCreatesLevelsWithExactModes(t *testing.T) {
	for _, mask := range []int{0o077, 0o000, 0o022} {
		old := syscall.Umask(mask)
		root := tempDir(t)
		state := filepath.Join(root, "state")
		saved, err := saveOnce(t, state, epoch, reportfile.DirHooks{})
		syscall.Umask(old)
		if err != nil {
			t.Fatalf("umask %04o: %v", mask, err)
		}
		for _, dir := range []string{state, filepath.Join(state, "snapshots"), scopeOf(state)} {
			if got := modeOf(t, dir); got != 0o700 {
				t.Errorf("umask %04o: %s has mode %04o, want 0700", mask, dir, got)
			}
		}
		if got := modeOf(t, filepath.Join(scopeOf(state), saved.Name)); got != 0o600 {
			t.Errorf("umask %04o: the snapshot has mode %04o, want 0600", mask, got)
		}
		if saved.Name != "snapshot-20261104T100000.000000000Z-000.json" || saved.CleanupFailed {
			t.Errorf("saved = %+v", saved)
		}
	}
}

func TestSavedSnapshotCanBeRead(t *testing.T) {
	root := tempDir(t)
	state := filepath.Join(root, "state")
	saved, err := saveOnce(t, state, epoch, reportfile.DirHooks{})
	if err != nil {
		t.Fatal(err)
	}
	snap, reason := readOne2(t, scopeOf(state), saved.Name)
	if reason != "" || snap.Scheme != 1 || len(snap.Identities) != 4 {
		t.Errorf("reading it back: %q %+v", reason, snap.Scheme)
	}
}

// readOne2 reads a named snapshot of a scope.
func readOne2(t *testing.T, dir, name string) (Snapshot, facts.ComparisonReason) {
	t.Helper()
	d, err := reportfile.PinDir(dir, reportfile.DirHooks{})
	if err != nil {
		t.Fatal(err)
	}
	defer d.Close()
	snap, _, reason := Read(d, name, testKey)
	return snap, reason
}

func TestSaveNeverReplacesAndOrdersLast(t *testing.T) {
	state := filepath.Join(tempDir(t), "state")
	var got []string
	for _, at := range []time.Time{epoch, epoch, epoch.Add(-time.Hour), epoch.Add(time.Minute)} {
		saved, err := saveOnce(t, state, at, reportfile.DirHooks{})
		if err != nil {
			t.Fatal(err)
		}
		got = append(got, saved.Name)
	}
	if !slices.IsSorted(got) || len(slices.Compact(slices.Clone(got))) != 4 {
		t.Errorf("names do not order in save order: %v", got)
	}
	if final := finalNames(t, state); !slices.Equal(final, got) {
		t.Errorf("the folder holds %v, want %v", final, got)
	}
}

func TestSaveConcurrentScansKeepOneEach(t *testing.T) {
	state := filepath.Join(tempDir(t), "state")
	// The levels exist first, as after any earlier scan.
	if _, err := saveOnce(t, state, epoch, reportfile.DirHooks{}); err != nil {
		t.Fatal(err)
	}
	const scans = 8
	var wg sync.WaitGroup
	errs := make(chan error, scans)
	for range scans {
		wg.Add(1)
		go func() {
			defer wg.Done()
			// Every scan has the same scan time: they collide on the first name they try.
			_, err := saveOnce(t, state, epoch.Add(time.Second), reportfile.DirHooks{})
			errs <- err
		}()
	}
	wg.Wait()
	close(errs)
	for err := range errs {
		if err != nil {
			t.Errorf("a concurrent save failed: %v", err)
		}
	}
	final := finalNames(t, state)
	if len(final) != scans+1 {
		t.Fatalf("snapshots = %d, want %d: %v", len(final), scans+1, final)
	}
	for _, name := range final {
		if _, reason := readOne2(t, scopeOf(state), name); reason != "" {
			t.Errorf("%s is not a complete snapshot: %s", name, reason)
		}
	}
	for _, n := range names(t, scopeOf(state)) {
		if IsTemp(n) {
			t.Errorf("a temporary file was left: %s", n)
		}
	}
}

func TestSaveWhenAnotherScanCreatedTheLevelFirst(t *testing.T) {
	state := filepath.Join(tempDir(t), "state")
	s := Open(state, testKey, reportfile.DirHooks{})
	defer s.Close()
	// Another scan creates the whole state directory after this one looked.
	if _, err := saveOnce(t, state, epoch, reportfile.DirHooks{}); err != nil {
		t.Fatal(err)
	}
	if _, err := s.Save(epoch.Add(time.Minute), testSnapshot(), nil); err != nil {
		t.Fatalf("save: %v", err)
	}
	if got := len(finalNames(t, state)); got != 2 {
		t.Errorf("snapshots = %d, want 2", got)
	}
}

func TestSaveRefusedWritesNothing(t *testing.T) {
	root := tempDir(t)
	state := levels(t, root)
	if err := os.Chmod(state, 0o770); err != nil {
		t.Fatal(err)
	}
	before := listing(t, root)
	_, err := saveOnce(t, state, epoch, reportfile.DirHooks{})
	var se *SaveError
	if !errors.As(err, &se) || se.Reason != SaveRefused {
		t.Fatalf("err = %v, want refused", err)
	}
	if !slices.Equal(listing(t, root), before) {
		t.Error("a refused save wrote something")
	}
}

func TestSaveWithoutAParentFails(t *testing.T) {
	root := tempDir(t)
	_, err := saveOnce(t, filepath.Join(root, "missing", "state"), epoch, reportfile.DirHooks{})
	var se *SaveError
	if !errors.As(err, &se) || se.Reason != SaveDirectoryMissing {
		t.Fatalf("err = %v, want directory-missing", err)
	}
	if got := listing(t, root); len(got) != 0 {
		t.Errorf("a failed save created %v", got)
	}
}

func TestSaveFaultsLeaveNoSnapshotAndNoTemporaryFile(t *testing.T) {
	boom := errors.New("injected")
	for _, step := range []reportfile.Step{reportfile.StepCreate, reportfile.StepWrite, reportfile.StepSync, reportfile.StepCheck, reportfile.StepLink} {
		t.Run(string(step), func(t *testing.T) {
			root := tempDir(t)
			state := levels(t, root)
			old := filepath.Join(scopeOf(state), "snapshot-20261104T090000.000000000Z-000.json")
			good, _ := Marshal(testSnapshot(), testKey, nil)
			if err := os.WriteFile(old, good, 0o600); err != nil {
				t.Fatal(err)
			}
			before := listing(t, root)
			_, err := saveOnce(t, state, epoch, reportfile.DirHooks{Fault: func(s reportfile.Step) error {
				if s == step {
					return boom
				}
				return nil
			}})
			var se *SaveError
			if !errors.As(err, &se) || se.Reason != SaveFailed {
				t.Fatalf("fault at %s: err = %v", step, err)
			}
			if !slices.Equal(listing(t, root), before) {
				t.Errorf("fault at %s changed the folder: %v", step, listing(t, root))
			}
			if data, _ := os.ReadFile(old); !bytes.Equal(data, good) {
				t.Error("the existing snapshot changed")
			}
		})
	}
}

func TestSaveCleanupFailureStillSaves(t *testing.T) {
	state := filepath.Join(tempDir(t), "state")
	saved, err := saveOnce(t, state, epoch, reportfile.DirHooks{Fault: func(s reportfile.Step) error {
		if s == reportfile.StepRemove {
			return errors.New("injected")
		}
		return nil
	}})
	if err != nil || !saved.CleanupFailed {
		t.Fatalf("saved = %+v, %v; want saved with a cleanup warning", saved, err)
	}
	// The temporary file is ignored: the next scan sees one snapshot and one temporary file.
	s := Open(state, testKey, reportfile.DirHooks{})
	defer s.Close()
	if c, _ := s.List(); len(c.Final) != 1 || c.Temp != 1 {
		t.Errorf("list = %+v", c)
	}
	if _, err := s.Save(epoch.Add(time.Second), testSnapshot(), nil); err != nil {
		t.Errorf("a leftover temporary file must not block the next save: %v", err)
	}
}

// retained saves n snapshots and returns the store's final names.
func savedN(t *testing.T, state string, n int) []string {
	t.Helper()
	for i := range n {
		if _, err := saveOnce(t, state, epoch.Add(time.Duration(i)*time.Second), reportfile.DirHooks{}); err != nil {
			t.Fatal(err)
		}
	}
	return finalNames(t, state)
}

func prune(t *testing.T, state string, keep int, hooks reportfile.DirHooks) Pruned {
	t.Helper()
	s := Open(state, testKey, hooks)
	defer s.Close()
	return s.Prune(keep)
}

func TestPruneKeepsTheNewestTen(t *testing.T) {
	state := filepath.Join(tempDir(t), "state")
	all := savedN(t, state, 12)
	got := prune(t, state, 10, reportfile.DirHooks{})
	if got.Removed != 2 || got.Failed != 0 {
		t.Fatalf("pruned = %+v", got)
	}
	if final := finalNames(t, state); !slices.Equal(final, all[2:]) {
		t.Errorf("kept %v, want the newest ten %v", final, all[2:])
	}
	if again := prune(t, state, 10, reportfile.DirHooks{}); again.Removed != 0 {
		t.Errorf("a second prune removed %d", again.Removed)
	}
}

func TestPruneLeavesWhatIsNotACompleteSnapshotAlone(t *testing.T) {
	state := filepath.Join(tempDir(t), "state")
	all := savedN(t, state, 5)
	scope := scopeOf(state)
	other := filepath.Join(state, "snapshots", "ffffffffffffffff")
	mkdir(t, other, 0o700)
	// Placed among the newest: a damaged snapshot, a snapshot of another scope's key, a link, a
	// folder with a snapshot name, a foreign file and a temporary file.
	damaged := "snapshot-20261104T100003.500000000Z-000.json"
	wrongScope := "snapshot-20261104T100003.600000000Z-000.json"
	partial := "snapshot-20261104T100003.700000000Z-000.json"
	linkName := "snapshot-20261104T100003.800000000Z-000.json"
	dirName := "snapshot-20261104T100003.900000000Z-000.json"
	good, _ := Marshal(testSnapshot(), testKey, nil)
	foreign, _ := Marshal(testSnapshot(), "ffffffffffffffff", nil)
	if err := os.WriteFile(filepath.Join(scope, damaged), []byte("garbage"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(scope, wrongScope), foreign, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(scope, partial), bytes.Replace(good, []byte(`"complete": true`), []byte(`"complete": false`), 1), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(filepath.Join(scope, all[0]), filepath.Join(scope, linkName)); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(filepath.Join(scope, dirName), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(scope, "notes.txt"), []byte("n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(scope, ".abri-0123456789abcdef.tmp"), []byte("t"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(other, all[0]), good, 0o600); err != nil {
		t.Fatal(err)
	}

	// Keep three: two of the five good snapshots are removed, and nothing else.
	got := prune(t, state, 3, reportfile.DirHooks{})
	if got.Removed != 2 {
		t.Fatalf("pruned = %+v", got)
	}
	left := names(t, scope)
	for _, want := range append([]string{damaged, wrongScope, partial, linkName, dirName, "notes.txt", ".abri-0123456789abcdef.tmp"}, all[2:]...) {
		if !slices.Contains(left, want) {
			t.Errorf("%s was removed", want)
		}
	}
	for _, gone := range all[:2] {
		if slices.Contains(left, gone) {
			t.Errorf("%s was not removed", gone)
		}
	}
	if !slices.Contains(names(t, other), all[0]) {
		t.Error("a snapshot of another scope was removed")
	}
	if data, _ := os.ReadFile(filepath.Join(scope, damaged)); string(data) != "garbage" {
		t.Error("the damaged snapshot was changed")
	}
}

func TestPruneDamagedSnapshotDoesNotCountTowardTheKept(t *testing.T) {
	state := filepath.Join(tempDir(t), "state")
	all := savedN(t, state, 4)
	scope := scopeOf(state)
	// The two newest names are damaged: keeping "three" must still keep three good ones.
	for _, n := range []string{"snapshot-20261104T100100.000000000Z-000.json", "snapshot-20261104T100101.000000000Z-000.json"} {
		if err := os.WriteFile(filepath.Join(scope, n), []byte("garbage"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	got := prune(t, state, 3, reportfile.DirHooks{})
	if got.Removed != 1 {
		t.Fatalf("pruned = %+v", got)
	}
	left := finalNames(t, state)
	if len(left) != 5 || slices.Contains(left, all[0]) {
		t.Errorf("left = %v: the oldest good snapshot should go and the damaged ones stay", left)
	}
}

func TestPruneFailureIsCountedAndKeepsTheFile(t *testing.T) {
	state := filepath.Join(tempDir(t), "state")
	all := savedN(t, state, 3)
	got := prune(t, state, 1, reportfile.DirHooks{Fault: func(s reportfile.Step) error {
		if s == reportfile.StepRemove {
			return errors.New("injected")
		}
		return nil
	}})
	if got.Failed != 2 || got.Removed != 0 || !slices.Equal(finalNames(t, state), all) {
		t.Errorf("pruned = %+v, left %v", got, finalNames(t, state))
	}
}

func TestPruneWithoutAScopeDoesNothing(t *testing.T) {
	if got := prune(t, filepath.Join(tempDir(t), "state"), 10, reportfile.DirHooks{}); got != (Pruned{}) {
		t.Errorf("pruned = %+v", got)
	}
}

func TestPruneRefusedStoreDoesNothing(t *testing.T) {
	root := tempDir(t)
	state := levels(t, root)
	good, _ := Marshal(testSnapshot(), testKey, nil)
	for i := range 3 {
		n := strings.Replace("snapshot-20261104T10000X.000000000Z-000.json", "X", string(rune('0'+i)), 1)
		if err := os.WriteFile(filepath.Join(scopeOf(state), n), good, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.Chmod(state, 0o770); err != nil {
		t.Fatal(err)
	}
	if got := prune(t, state, 1, reportfile.DirHooks{}); got != (Pruned{}) || len(finalNames(t, state)) != 3 {
		t.Errorf("a refused store pruned %+v", got)
	}
}

// TestSaveRetriesAfterANameCollision takes the name this save has chosen, between its listing and
// its link, as a second scan would: the save lists again and takes the next name.
func TestSaveRetriesAfterANameCollision(t *testing.T) {
	root := tempDir(t)
	state := levels(t, root)
	taken := ""
	collided := false
	hooks := reportfile.DirHooks{Fault: func(s reportfile.Step) error {
		if s != reportfile.StepLink || collided {
			return nil
		}
		collided = true
		taken = "snapshot-20261104T100000.000000000Z-000.json"
		good, _ := Marshal(testSnapshot(), testKey, nil)
		return os.WriteFile(filepath.Join(scopeOf(state), taken), good, 0o600)
	}}
	saved, err := saveOnce(t, state, epoch, hooks)
	if err != nil {
		t.Fatal(err)
	}
	if !collided || saved.Name != "snapshot-20261104T100000.000000000Z-001.json" {
		t.Fatalf("collided %v, saved %q", collided, saved.Name)
	}
	final := finalNames(t, state)
	if len(final) != 2 || final[0] != taken {
		t.Errorf("snapshots = %v: both must remain, the other scan's first", final)
	}
	for _, n := range names(t, scopeOf(state)) {
		if IsTemp(n) {
			t.Errorf("a temporary file was left: %s", n)
		}
	}
	if schematestFound(t, state) != 2 {
		t.Error("both snapshots must validate against the schema")
	}
}

func TestOpenEmptyScope(t *testing.T) {
	state := levels(t, tempDir(t))
	s := open(t, state, reportfile.DirHooks{})
	if s.Refusal() != nil || !s.Exists() {
		t.Fatalf("an empty scope folder exists: refusal %v", s.Refusal())
	}
	if c, err := s.List(); err != nil || len(c.Final) != 0 || c.Temp != 0 || c.Foreign != 0 {
		t.Errorf("list = %+v %v", c, err)
	}
	if got := s.Prune(10); got != (Pruned{}) {
		t.Errorf("pruned = %+v", got)
	}
}

package main

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"html"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/volodymyrdovhan/abri/internal/app"
	"github.com/volodymyrdovhan/abri/internal/facts"
	"github.com/volodymyrdovhan/abri/internal/reportfile"
	"github.com/volodymyrdovhan/abri/internal/safefs"
	"github.com/volodymyrdovhan/abri/internal/schematest"
)

// The snapshot contract (spec SC-504): what a scan does to the state directory when something goes
// wrong, checked through the real command with the folder, the owner and each save step failing
// on demand.

// tracked is a harness whose scans keep snapshots, with a settings file to scan.
func tracked(t *testing.T) *harness {
	t.Helper()
	h := newHarness(t)
	h.tracking = true
	h.settings(t, settingsText)
	return h
}

func (h *harness) stateDir() string {
	return filepath.Join(h.home, "Library", "Application Support", "abri")
}

// scopeDir is the one scope folder below the state directory.
func (h *harness) scopeDir(t *testing.T) string {
	t.Helper()
	dirs, err := filepath.Glob(filepath.Join(h.stateDir(), "snapshots", "*"))
	if err != nil || len(dirs) != 1 {
		t.Fatalf("scope folders = %v, %v", dirs, err)
	}
	return dirs[0]
}

// firstScan saves the first snapshot and says the scan was clean.
func (h *harness) firstScan(t *testing.T, args ...string) {
	t.Helper()
	code, _, stderr := h.run(append([]string{"scan"}, args...)...)
	if code != exitOK || stderr != "" {
		t.Fatalf("scan: exit %d, stderr %q", code, stderr)
	}
}

// snapshotTree describes every entry below dir: type, mode, size, modification time of a file and
// a digest of the contents, so two trees are equal exactly when nothing was created, removed or changed.
func snapshotTree(t *testing.T, dir string) map[string]string {
	t.Helper()
	out := map[string]string{}
	err := filepath.WalkDir(dir, func(path string, _ fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		info, err := os.Lstat(path)
		if err != nil {
			return err
		}
		digest := ""
		if info.Mode().IsRegular() {
			data, err := os.ReadFile(path)
			if err != nil {
				return err
			}
			sum := sha256.Sum256(data)
			digest = hex.EncodeToString(sum[:])
		}
		// A folder's own modification time moves whenever a name in it is created and removed
		// again, which a failed save does; what must not move is the set of names and every file.
		stamp := info.ModTime().UnixNano()
		if info.IsDir() {
			stamp = 0
		}
		rel, _ := filepath.Rel(dir, path)
		out[rel] = fmt.Sprintf("%s %o %d %d %s", info.Mode().Type(), info.Mode().Perm(), info.Size(), stamp, digest)
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	return out
}

func sameTree(t *testing.T, what string, before, after map[string]string) {
	t.Helper()
	for path, was := range before {
		if now, ok := after[path]; !ok {
			t.Errorf("%s: %q was removed", what, path)
		} else if now != was {
			t.Errorf("%s: %q changed from %q to %q", what, path, was, now)
		}
	}
	for path := range after {
		if _, ok := before[path]; !ok {
			t.Errorf("%s: %q was created", what, path)
		}
	}
}

// diagnostics are the lines of standard error that start with "abri:".
func diagnostics(stderr string) []string {
	var out []string
	for _, line := range strings.Split(strings.TrimSpace(stderr), "\n") {
		if strings.HasPrefix(line, "abri: ") {
			out = append(out, line)
		}
	}
	return out
}

// changesOf reads the change report out of a JSON report file.
func changesOf(t *testing.T, path string) facts.ChangeReport {
	t.Helper()
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var s facts.Scan
	if err := json.Unmarshal(data, &s); err != nil {
		t.Fatal(err)
	}
	return s.Changes
}

// recorder collects every path the scan's file reads report, as the report guard hears them.
type recorder struct {
	mu    sync.Mutex
	paths []string
}

func (r *recorder) wrap(inner func(safefs.Op, string)) func(safefs.Op, string) {
	return func(op safefs.Op, path string) {
		r.mu.Lock()
		r.paths = append(r.paths, path)
		r.mu.Unlock()
		inner(op, path)
	}
}

func (r *recorder) touched(dir string) []string {
	var out []string
	for _, p := range r.paths {
		if p == dir || strings.HasPrefix(p, dir+string(filepath.Separator)) {
			out = append(out, p)
		}
	}
	return out
}

// TestSC504SnapshotFailures: a scan that cannot save, read or trust the state directory keeps its
// outputs, says so once on standard error, and leaves the state directory as it found it.
func TestSC504SnapshotFailures(t *testing.T) {
	t.Run("a failed output exits 1 and the state directory is byte-identical", func(t *testing.T) {
		h := tracked(t)
		h.firstScan(t)
		before := snapshotTree(t, h.stateDir())
		code, _, stderr := h.run("scan", "--json", filepath.Join(h.tree(t), "missing", "r.json"))
		if code != exitFailed {
			t.Errorf("exit %d, want 1; stderr %q", code, stderr)
		}
		sameTree(t, "state directory", before, snapshotTree(t, h.stateDir()))
	})

	t.Run("a refused output exits 1 and the state directory is byte-identical", func(t *testing.T) {
		h := tracked(t)
		h.firstScan(t)
		before := snapshotTree(t, h.stateDir())
		dir := h.tree(t)
		target := filepath.Join(dir, "real.json")
		if err := os.WriteFile(target, []byte("{}"), 0o600); err != nil {
			t.Fatal(err)
		}
		link := filepath.Join(dir, "link.json")
		if err := os.Symlink(target, link); err != nil {
			t.Fatal(err)
		}
		code, _, stderr := h.run("scan", "--json", link)
		refused(t, code, stderr, "JSON", reportfile.ReasonSymlink)
		sameTree(t, "state directory", before, snapshotTree(t, h.stateDir()))
	})

	t.Run("with an absent state directory and a failed output no directory is created", func(t *testing.T) {
		h := tracked(t)
		code, _, _ := h.run("scan", "--json", filepath.Join(h.tree(t), "missing", "r.json"))
		if code != exitFailed {
			t.Errorf("exit %d, want 1", code)
		}
		if _, err := os.Lstat(h.stateDir()); !errors.Is(err, fs.ErrNotExist) {
			t.Errorf("the state directory exists after a failed output: %v", err)
		}
	})

	t.Run("a read-only scope folder keeps the outputs, warns once and exits 3", func(t *testing.T) {
		h := tracked(t)
		out := filepath.Join(h.tree(t), "r.json")
		h.firstScan(t)
		before := snapshotTree(t, h.stateDir())
		h.d.stateHooks.Fault = func(step reportfile.Step) error {
			if step == reportfile.StepCreate {
				return &reportfile.Error{Reason: reportfile.ReasonPermissionDenied}
			}
			return nil
		}
		code, _, stderr := h.run("scan", "--json", out)
		if code != exitPartial {
			t.Errorf("exit %d, want 3; stderr %q", code, stderr)
		}
		if lines := diagnostics(stderr); len(lines) != 1 || !strings.Contains(lines[0], "the snapshot was not saved: permission-denied (") {
			t.Errorf("diagnostics = %q", lines)
		}
		if c := changesOf(t, out); c.Comparable != facts.ComparableYes {
			t.Errorf("the outputs were not kept: %+v", c)
		}
		sameTree(t, "state directory", before, snapshotTree(t, h.stateDir()))
	})

	t.Run("a partial scan saves nothing, reports scan-incomplete and opens no snapshot file", func(t *testing.T) {
		h := tracked(t)
		h.firstScan(t)
		before := snapshotTree(t, h.stateDir())
		h.d.wrapAgent = func(a app.Agent) app.Agent { return failingAgent{a} }
		var seen recorder
		h.d.wrapObserve = seen.wrap
		out := filepath.Join(h.tree(t), "r.json")
		code, _, _ := h.run("scan", "--json", out)
		if code != exitPartial {
			t.Errorf("exit %d, want 3", code)
		}
		if c := changesOf(t, out); c.Comparable != facts.ComparableNotCompared || c.Reason != facts.ComparisonScanIncomplete {
			t.Errorf("changes = %s/%s", c.Comparable, c.Reason)
		}
		if got := seen.touched(h.stateDir()); len(got) != 0 {
			t.Errorf("the scan looked at the state directory: %q", got)
		}
		sameTree(t, "state directory", before, snapshotTree(t, h.stateDir()))
	})

	t.Run("a state directory that is a link is refused and nothing under it is touched", func(t *testing.T) {
		h := tracked(t)
		h.firstScan(t)
		moved := filepath.Join(h.d.root, "elsewhere")
		if err := os.Rename(h.stateDir(), moved); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink(moved, h.stateDir()); err != nil {
			t.Fatal(err)
		}
		before := snapshotTree(t, moved)
		out := filepath.Join(h.tree(t), "r.json")
		code, _, stderr := h.run("scan", "--json", out)
		if code != exitPartial {
			t.Errorf("exit %d, want 3", code)
		}
		if lines := diagnostics(stderr); len(lines) != 1 || !strings.Contains(lines[0], "change tracking unavailable: state-directory-refused (") {
			t.Errorf("diagnostics = %q", lines)
		}
		if c := changesOf(t, out); c.Comparable != facts.ComparableNotCompared || c.Reason != facts.ComparisonStateDirectoryRefused {
			t.Errorf("changes = %s/%s", c.Comparable, c.Reason)
		}
		sameTree(t, "the folder the link points to", before, snapshotTree(t, moved))
	})

	t.Run("a state directory owned by another user is refused", func(t *testing.T) {
		h := tracked(t)
		h.firstScan(t)
		before := snapshotTree(t, h.stateDir())
		h.d.stateHooks.Owner = func(fs.FileInfo) bool { return false }
		code, _, stderr := h.run("scan")
		if code != exitPartial {
			t.Errorf("exit %d, want 3", code)
		}
		if lines := diagnostics(stderr); len(lines) != 1 || !strings.Contains(lines[0], "state-directory-refused") {
			t.Errorf("diagnostics = %q", lines)
		}
		sameTree(t, "state directory", before, snapshotTree(t, h.stateDir()))
	})

	t.Run("a group-writable state directory is refused", func(t *testing.T) {
		h := tracked(t)
		h.firstScan(t)
		if err := os.Chmod(h.stateDir(), 0o770); err != nil {
			t.Fatal(err)
		}
		before := snapshotTree(t, h.stateDir())
		code, _, stderr := h.run("scan")
		if code != exitPartial {
			t.Errorf("exit %d, want 3", code)
		}
		if lines := diagnostics(stderr); len(lines) != 1 || !strings.Contains(lines[0], "state-directory-refused") {
			t.Errorf("diagnostics = %q", lines)
		}
		sameTree(t, "state directory", before, snapshotTree(t, h.stateDir()))
	})

	for _, step := range []reportfile.Step{reportfile.StepCreate, reportfile.StepWrite, reportfile.StepSync, reportfile.StepCheck, reportfile.StepLink} {
		t.Run("a failure at "+string(step)+" leaves no temporary file and no new snapshot", func(t *testing.T) {
			h := tracked(t)
			h.firstScan(t)
			before := snapshotTree(t, h.stateDir())
			h.d.stateHooks.Fault = func(s reportfile.Step) error {
				if s == step {
					return errors.New("disk trouble at /secret/path")
				}
				return nil
			}
			code, _, stderr := h.run("scan")
			if code != exitPartial {
				t.Errorf("exit %d, want 3", code)
			}
			if lines := diagnostics(stderr); len(lines) != 1 || !strings.Contains(lines[0], "the snapshot was not saved: write-failed (") || strings.Contains(stderr, "secret") {
				t.Errorf("diagnostics = %q (an operating system error must not reach standard error)", lines)
			}
			sameTree(t, "state directory", before, snapshotTree(t, h.stateDir()))
		})
	}

	t.Run("a failure to remove the temporary name after the link saves the snapshot and warns", func(t *testing.T) {
		h := tracked(t)
		h.firstScan(t)
		h.d.stateHooks.Fault = func(s reportfile.Step) error {
			if s == reportfile.StepRemove {
				return errors.New("cannot remove")
			}
			return nil
		}
		code, _, stderr := h.run("scan")
		if code != exitOK {
			t.Errorf("exit %d, want 0: the snapshot is saved", code)
		}
		if lines := diagnostics(stderr); len(lines) != 1 || !strings.Contains(lines[0], "cleanup-failed (") {
			t.Errorf("diagnostics = %q", lines)
		}
		var snapshots, temporary int
		entries, _ := os.ReadDir(h.scopeDir(t))
		for _, e := range entries {
			switch {
			case strings.HasPrefix(e.Name(), "snapshot-"):
				snapshots++
			case strings.HasPrefix(e.Name(), ".abri-"):
				temporary++
			}
		}
		if snapshots != 2 || temporary != 1 {
			t.Errorf("%d snapshots and %d temporary files, want 2 and 1", snapshots, temporary)
		}
		if found := schematest.StateDir(t, h.stateDir()); found != 2 {
			t.Errorf("%d snapshots validated, want 2", found)
		}
	})

	t.Run("a temporary file left by a crash is ignored by the next scans", func(t *testing.T) {
		h := tracked(t)
		h.firstScan(t)
		scope := h.scopeDir(t)
		crash := filepath.Join(scope, ".abri-0123456789abcdef.tmp")
		if err := os.WriteFile(crash, []byte("half a snapshot"), 0o600); err != nil {
			t.Fatal(err)
		}
		before := snapshotTree(t, scope)
		for range 2 {
			h.firstScan(t)
		}
		after := snapshotTree(t, scope)
		if after[".abri-0123456789abcdef.tmp"] != before[".abri-0123456789abcdef.tmp"] {
			t.Error("the temporary file was changed")
		}
		if len(after) != len(before)+2 {
			t.Errorf("%d entries, want %d", len(after), len(before)+2)
		}
	})
}

// TestSC504TargetsInsideTheStateDirectory: a report is never written among the snapshots, at any
// depth and through a link (spec FR-517).
func TestSC504TargetsInsideTheStateDirectory(t *testing.T) {
	h := tracked(t)
	h.firstScan(t)
	scope := h.scopeDir(t)
	nested := filepath.Join(h.stateDir(), "snapshots", "nested")
	if err := os.MkdirAll(nested, 0o700); err != nil {
		t.Fatal(err)
	}
	alias := filepath.Join(h.tree(t), "alias")
	if err := os.Symlink(scope, alias); err != nil {
		t.Fatal(err)
	}
	before := snapshotTree(t, h.stateDir())
	for name, target := range map[string]string{
		"in the state directory":       filepath.Join(h.stateDir(), "r.json"),
		"in the snapshots folder":      filepath.Join(h.stateDir(), "snapshots", "r.json"),
		"in the scope folder":          filepath.Join(scope, "r.json"),
		"in a folder below it":         filepath.Join(nested, "r.json"),
		"through a link to the scope":  filepath.Join(alias, "r.json"),
		"through a link, as html":      filepath.Join(alias, "r.html"),
		"spelt with a parent segment":  filepath.Join(h.stateDir(), "snapshots", "..", "r.json"),
		"with a trailing dot segments": filepath.Join(scope, ".", "r.json"),
	} {
		t.Run(name, func(t *testing.T) {
			flag, kind := "--json", "JSON"
			if strings.HasSuffix(target, ".html") {
				flag, kind = "--html", "HTML"
			}
			code, _, stderr := h.run("scan", flag, target)
			refused(t, code, stderr, kind, reportfile.ReasonIsSource)
			sameTree(t, "state directory", before, snapshotTree(t, h.stateDir()))
		})
	}
}

// damaged is one way the newest snapshot of a scope can be unusable (spec SC-503, FR-506).
type damaged struct {
	name   string
	reason facts.ComparisonReason
	// says is the part of the sentence the reports give for the reason.
	says string
	// plant puts the damaged file at path, given a good snapshot to start from.
	plant func(t *testing.T, h *harness, path string, good []byte)
}

// withMember rewrites one member of a good snapshot and writes the result.
func withMember(t *testing.T, path string, good []byte, member string, value any) {
	t.Helper()
	var doc map[string]any
	if err := json.Unmarshal(good, &doc); err != nil {
		t.Fatal(err)
	}
	if value == nil {
		delete(doc, member)
	} else {
		doc[member] = value
	}
	data, err := json.Marshal(doc)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, data, 0o600); err != nil {
		t.Fatal(err)
	}
}

func damagedBaselines() []damaged {
	write := func(content func(good []byte) []byte) func(*testing.T, *harness, string, []byte) {
		return func(t *testing.T, _ *harness, path string, good []byte) {
			t.Helper()
			if err := os.WriteFile(path, content(good), 0o600); err != nil {
				t.Fatal(err)
			}
		}
	}
	return []damaged{
		{"a link", facts.ComparisonNotRegular, "it is a link or not an ordinary file", func(t *testing.T, h *harness, path string, _ []byte) {
			if err := os.Symlink(filepath.Join(h.scopeDir(t), "snapshot-20261101T090000.000000000Z-000.json"), path); err != nil {
				t.Fatal(err)
			}
		}},
		{"not a regular file", facts.ComparisonNotRegular, "it is a link or not an ordinary file", func(t *testing.T, _ *harness, path string, _ []byte) {
			if err := os.Mkdir(path, 0o700); err != nil {
				t.Fatal(err)
			}
		}},
		{"owned by another user", facts.ComparisonNotOwned, "it is not owned by you", write(func(good []byte) []byte { return good })},
		{"over the size limit", facts.ComparisonOversized, "it is larger than Abri reads", func(t *testing.T, _ *harness, path string, _ []byte) {
			if err := os.WriteFile(path, nil, 0o600); err != nil {
				t.Fatal(err)
			}
			if err := os.Truncate(path, 17<<20); err != nil {
				t.Fatal(err)
			}
		}},
		{"unreadable", facts.ComparisonUnreadable, "it cannot be read", func(t *testing.T, _ *harness, path string, good []byte) {
			if os.Geteuid() == 0 {
				t.Skip("the superuser can read a file whose mode is 000; the native run covers this case")
			}
			if err := os.WriteFile(path, good, 0o000); err != nil {
				t.Fatal(err)
			}
		}},
		{"not JSON", facts.ComparisonCorrupt, "it is damaged or not in a form Abri recognises", write(func([]byte) []byte { return []byte("{not json") })},
		{"truncated", facts.ComparisonCorrupt, "it is damaged or not in a form Abri recognises", write(func(good []byte) []byte { return good[:len(good)/2] })},
		{"without complete", facts.ComparisonPartial, "it was not finished", func(t *testing.T, _ *harness, path string, good []byte) {
			withMember(t, path, good, "complete", nil)
		}},
		{"complete false", facts.ComparisonPartial, "it was not finished", func(t *testing.T, _ *harness, path string, good []byte) {
			withMember(t, path, good, "complete", false)
		}},
		{"another major version", facts.ComparisonIncompatibleSchema, "it was saved by a version of Abri whose format this one does not read", func(t *testing.T, _ *harness, path string, good []byte) {
			withMember(t, path, good, "schema", "urn:abri:schema:snapshot:1")
		}},
		{"invalid against the schema", facts.ComparisonCorrupt, "it is damaged or not in a form Abri recognises", func(t *testing.T, _ *harness, path string, good []byte) {
			withMember(t, path, good, "identityScheme", 0)
		}},
		{"another scope key", facts.ComparisonDifferentScope, "it belongs to another set of homes and projects", func(t *testing.T, _ *harness, path string, good []byte) {
			withMember(t, path, good, "scopeKey", "0123456789abcdef")
		}},
	}
}

// fileState is what a planted file must keep: its bytes, mode and modification time.
func fileState(t *testing.T, path string) string {
	t.Helper()
	info, err := os.Lstat(path)
	if err != nil {
		t.Fatal(err)
	}
	data := ""
	if info.Mode().IsRegular() && info.Mode().Perm()&0o400 != 0 {
		b, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		sum := sha256.Sum256(b)
		data = hex.EncodeToString(sum[:])
	}
	return fmt.Sprintf("%s %o %d %d %s", info.Mode().Type(), info.Mode().Perm(), info.Size(), info.ModTime().UnixNano(), data)
}

// TestSC503DamagedBaselines: an absent state directory, an absent scope folder and an empty one
// give a first scan; every way the newest snapshot can be damaged gives `no` with its reason in
// the three formats, the file is left as it was, and the scan is saved as the next baseline.
func TestSC503DamagedBaselines(t *testing.T) {
	reports := func(h *harness, t *testing.T) (jsonPath, htmlPath string) {
		dir := h.tree(t)
		return filepath.Join(dir, "r.json"), filepath.Join(dir, "r.html")
	}
	later := func(h *harness) {
		h.d.now = func() time.Time { return time.Date(2026, 11, 2, 12, 0, 0, 0, time.UTC) }
	}
	firstScanStates := map[string]func(t *testing.T, h *harness){
		"an absent state directory": func(*testing.T, *harness) {},
		"an absent scope folder": func(t *testing.T, h *harness) {
			for _, dir := range []string{h.stateDir(), filepath.Join(h.stateDir(), "snapshots")} {
				if err := os.Mkdir(dir, 0o700); err != nil {
					t.Fatal(err)
				}
			}
		},
		"an empty scope folder": func(t *testing.T, h *harness) {
			h.firstScan(t)
			entries, _ := os.ReadDir(h.scopeDir(t))
			for _, e := range entries {
				if err := os.Remove(filepath.Join(h.scopeDir(t), e.Name())); err != nil {
					t.Fatal(err)
				}
			}
		},
	}
	for name, prepare := range firstScanStates {
		t.Run(name+" gives a first scan", func(t *testing.T) {
			h := tracked(t)
			prepare(t, h)
			jsonPath, htmlPath := reports(h, t)
			code, stdout, stderr := h.run("scan", "--json", jsonPath, "--html", htmlPath)
			if code != exitOK || stderr != "" {
				t.Fatalf("exit %d, stderr %q", code, stderr)
			}
			if c := changesOf(t, jsonPath); c.Comparable != facts.ComparableFirstScan {
				t.Errorf("comparable = %s", c.Comparable)
			}
			const sentence = "This is the first saved scan of these homes and projects, so there is nothing to compare it with yet."
			if !strings.Contains(stdout, sentence) || !strings.Contains(mustRead(t, htmlPath), sentence) {
				t.Error("the terminal or the HTML report does not say it is the first scan")
			}
			if found := schematest.StateDir(t, h.stateDir()); found != 1 {
				t.Errorf("%d snapshots, want 1", found)
			}
		})
	}

	for _, tc := range damagedBaselines() {
		t.Run(tc.name, func(t *testing.T) {
			h := tracked(t)
			h.d.now = func() time.Time { return time.Date(2026, 11, 1, 9, 0, 0, 0, time.UTC) }
			h.firstScan(t)
			scope := h.scopeDir(t)
			entries, _ := os.ReadDir(scope)
			good := mustRead(t, filepath.Join(scope, entries[0].Name()))
			planted := filepath.Join(scope, "snapshot-20261101T090000.000000001Z-000.json")
			tc.plant(t, h, planted, []byte(good))
			if tc.reason == facts.ComparisonNotOwned {
				h.d.stateHooks.Owner = func(info fs.FileInfo) bool { return info.Name() != filepath.Base(planted) }
			}
			before := fileState(t, planted)
			later(h)

			jsonPath, htmlPath := reports(h, t)
			code, stdout, stderr := h.run("scan", "--json", jsonPath, "--html", htmlPath)
			if code != exitOK {
				t.Fatalf("exit %d, stderr %q", code, stderr)
			}
			if lines := diagnostics(stderr); len(lines) != 1 || !strings.Contains(lines[0], "change tracking unavailable: "+string(tc.reason)+" (") {
				t.Errorf("diagnostics = %q", lines)
			}
			c := changesOf(t, jsonPath)
			if c.Comparable != facts.ComparableNo || c.Reason != tc.reason || c.Side != facts.SideFrom {
				t.Errorf("changes = %s/%s/%s, want no/%s/from", c.Comparable, c.Reason, c.Side, tc.reason)
			}
			sentence := "Nothing was compared. The earlier saved scan cannot be used: " + tc.says + "."
			if !strings.Contains(stdout, "\n  "+sentence+"\n") {
				t.Errorf("the terminal report lacks %q", sentence)
			}
			if !strings.Contains(mustRead(t, htmlPath), "<p>"+sentence+"</p>") {
				t.Errorf("the HTML report lacks %q", sentence)
			}
			if after := fileState(t, planted); after != before {
				t.Errorf("the damaged file changed from %q to %q", before, after)
			}
			var saved []string
			after, _ := os.ReadDir(scope)
			for _, e := range after {
				if e.Name() != filepath.Base(planted) && e.Name() != entries[0].Name() {
					saved = append(saved, e.Name())
				}
			}
			if len(saved) != 1 {
				t.Fatalf("new snapshots = %v, want exactly one", saved)
			}
			schematest.Snapshot(t, filepath.Join(scope, saved[0]))
		})
	}
}

// TestSC509CompatibilityChanges: when the identity scheme or the credential-name list differs
// between the baseline and this scan, the components' content is listed as not compared in every
// format and never as a change, while a version change of the same plugin in the same pair is
// still reported with its class (spec SC-509, FR-510).
func TestSC509CompatibilityChanges(t *testing.T) {
	for _, tc := range []struct {
		name, member string
		value        any
		reason       facts.NotComparedReason
		says         string
	}{
		{"the identity scheme", "identityScheme", 2, facts.NotComparedSchemeChanged, "the way Abri computes content identities changed"},
		{"the credential names", "credentialNames", strings.Repeat("ab", 32), facts.NotComparedNamesChanged, "Abri's list of credential names changed"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			h := tracked(t)
			install := filepath.Join(h.home, ".claude", "plugins", "cache", "tool")
			plugin := func(version string) {
				h.settings(t, `{"enabledPlugins": {"tool@market": true}}`)
				h.putFile(t, ".claude/CLAUDE.md", "# Notes\n")
				h.putFile(t, ".claude/plugins/cache/tool/.claude-plugin/plugin.json", `{"version": "`+version+`"}`)
				h.putFile(t, ".claude/plugins/cache/tool/skills/review/SKILL.md", "review body")
				h.putFile(t, ".claude/plugins/installed_plugins.json", `{"plugins": {"tool@market": [{"scope": "user", "installPath": "`+install+`", "version": "`+version+`"}]}}`)
				h.putFile(t, ".claude/plugins/known_marketplaces.json", `{"market": {"source": {"source": "github", "repo": "o/r"}}}`)
			}
			plugin("1.0.0")
			h.d.now = func() time.Time { return time.Date(2026, 11, 1, 9, 0, 0, 0, time.UTC) }
			h.firstScan(t)
			scope := h.scopeDir(t)
			entries, _ := os.ReadDir(scope)
			baseline := filepath.Join(scope, entries[0].Name())
			withMember(t, baseline, []byte(mustRead(t, baseline)), tc.member, tc.value)
			schematest.Snapshot(t, baseline)

			plugin("1.1.0")
			h.d.now = func() time.Time { return time.Date(2026, 11, 2, 12, 0, 0, 0, time.UTC) }
			dir := h.tree(t)
			jsonPath, htmlPath := filepath.Join(dir, "r.json"), filepath.Join(dir, "r.html")
			code, stdout, stderr := h.run("scan", "--json", jsonPath, "--html", htmlPath)
			if code != exitOK || stderr != "" {
				t.Fatalf("exit %d, stderr %q", code, stderr)
			}
			c := changesOf(t, jsonPath)
			if c.Comparable != facts.ComparableYes {
				t.Fatalf("comparable = %s (%s)", c.Comparable, c.Reason)
			}
			if len(c.NotCompared) == 0 {
				t.Fatal("no component is listed as not compared")
			}
			for _, n := range c.NotCompared {
				if n.Reason != tc.reason {
					t.Errorf("%s: reason %s, want %s", n.Subject, n.Reason, tc.reason)
				}
			}
			upgraded := 0
			for _, ch := range c.Changes {
				if ch.ContentChanged {
					t.Errorf("%s %s is a content change; a compatibility change is never one", ch.Kind, ch.Subject)
				}
				if ch.Version != nil && ch.Version.Class == facts.VersionClassUpgraded && ch.Version.From == "1.0.0" && ch.Version.To == "1.1.0" {
					upgraded++
				}
			}
			if upgraded == 0 {
				t.Errorf("the plugin's version change is missing: %+v", c.Changes)
			}
			page := mustRead(t, htmlPath)
			for format, out := range map[string]string{"terminal": stdout, "html": page} {
				says := tc.says
				if format == "html" {
					says = html.EscapeString(says)
				}
				for _, want := range []string{"Content not compared (this is not a change)", says, "version upgraded, from 1.0.0 to 1.1.0"} {
					if !strings.Contains(out, want) {
						t.Errorf("the %s report lacks %q", format, want)
					}
				}
			}
		})
	}
}

// TestFR516NoSnapshot: a scan with --no-snapshot neither reads nor writes the state directory, says
// that change tracking was off, and still refuses a report target inside it by comparing the paths
// as written (spec FR-516, FR-517).
func TestFR516NoSnapshot(t *testing.T) {
	t.Run("an absent state directory stays absent and is never looked at", func(t *testing.T) {
		h := tracked(t)
		var seen recorder
		h.d.wrapObserve = seen.wrap
		out := filepath.Join(h.tree(t), "r.json")
		code, stdout, stderr := h.run("scan", "--no-snapshot", "--json", out)
		if code != exitOK || stderr != "" {
			t.Fatalf("exit %d, stderr %q", code, stderr)
		}
		if got := seen.touched(h.stateDir()); len(got) != 0 {
			t.Errorf("the scan looked at the state directory: %q", got)
		}
		if _, err := os.Lstat(h.stateDir()); !errors.Is(err, fs.ErrNotExist) {
			t.Errorf("the state directory exists: %v", err)
		}
		if c := changesOf(t, out); c.Comparable != facts.ComparableNotCompared || c.Reason != facts.ComparisonNoSnapshot {
			t.Errorf("changes = %s/%s", c.Comparable, c.Reason)
		}
		const sentence = "This scan was not compared with an earlier one: change tracking was off for this scan."
		if !strings.Contains(stdout, sentence) {
			t.Errorf("the terminal report does not say change tracking was off:\n%s", stdout)
		}
	})

	t.Run("an existing state directory is left byte-identical and unread", func(t *testing.T) {
		h := tracked(t)
		h.firstScan(t)
		before := snapshotTree(t, h.stateDir())
		var seen recorder
		h.d.wrapObserve = seen.wrap
		h.d.stateHooks.Observe = func(string) { t.Error("the store was constructed") }
		code, _, stderr := h.run("scan", "--no-snapshot")
		if code != exitOK || stderr != "" {
			t.Fatalf("exit %d, stderr %q", code, stderr)
		}
		if got := seen.touched(h.stateDir()); len(got) != 0 {
			t.Errorf("the scan looked at the state directory: %q", got)
		}
		sameTree(t, "state directory", before, snapshotTree(t, h.stateDir()))
	})

	t.Run("a target inside the state directory as written is refused", func(t *testing.T) {
		h := tracked(t)
		h.firstScan(t)
		before := snapshotTree(t, h.stateDir())
		for _, target := range []string{
			filepath.Join(h.stateDir(), "r.json"),
			filepath.Join(h.scopeDir(t), "r.json"),
			filepath.Join(h.stateDir(), "snapshots", "..", "r.json"),
		} {
			code, _, stderr := h.run("scan", "--no-snapshot", "--json", target)
			refused(t, code, stderr, "JSON", reportfile.ReasonIsSource)
		}
		sameTree(t, "state directory", before, snapshotTree(t, h.stateDir()))
	})
}

// TestNoSnapshotTargetInsideStateIsNeverOpened: with --no-snapshot a report target in the state
// directory is refused by its path before it is opened, so the report writer does not look at the
// state directory either (spec FR-516, judge J2).
func TestNoSnapshotTargetInsideStateIsNeverOpened(t *testing.T) {
	h := tracked(t)
	h.firstScan(t)
	// A target whose folder is not even a folder: opening it would fail with another reason, so
	// the is-a-source refusal proves the path was judged before it was opened.
	target := filepath.Join(h.stateDir(), "no-such-level", "r.json")
	code, _, stderr := h.run("scan", "--no-snapshot", "--json", target)
	refused(t, code, stderr, "JSON", reportfile.ReasonIsSource)
}

// TestTargetFolderRepointedAfterPinning: a link in a report's path that is repointed from outside
// the state directory into it after the target was pinned must not make the containment check look
// at another folder than the one the write goes through (judge J3).
func TestTargetFolderRepointedAfterPinning(t *testing.T) {
	h := tracked(t)
	h.firstScan(t)
	scope := h.scopeDir(t)
	outside := h.tree(t)
	alias := filepath.Join(h.d.root, "alias")
	if err := os.Symlink(scope, alias); err != nil {
		t.Fatal(err)
	}
	// The link points into the state directory while the target is pinned, then is repointed.
	h.d.reportHooks.AfterPin = func() {
		_ = os.Remove(alias)
		if err := os.Symlink(outside, alias); err != nil {
			t.Error(err)
		}
	}
	before := snapshotTree(t, h.stateDir())
	code, _, stderr := h.run("scan", "--json", filepath.Join(alias, "r.json"))
	if code != exitFailed || !strings.Contains(stderr, "was not written: changed") {
		t.Errorf("exit %d, stderr %q; want the target refused as changed", code, stderr)
	}
	sameTree(t, "state directory", before, snapshotTree(t, h.stateDir()))
	if _, err := os.Lstat(filepath.Join(scope, "r.json")); err == nil {
		t.Error("a report was written into the state directory")
	}
}

// TestFR611PruneUnreadIsADebugLine: when a prune's read budget leaves snapshot-named entries
// unread, `--debug` reports how many in one line, and a scan without `--debug` says nothing
// (spec FR-611).
func TestFR611PruneUnreadIsADebugLine(t *testing.T) {
	const line = "snapshot prune left entries unread"
	for _, debug := range []bool{false, true} {
		t.Run(fmt.Sprintf("debug=%v", debug), func(t *testing.T) {
			h := tracked(t)
			h.firstScan(t)
			scope := h.scopeDir(t)
			// 40 damaged entries older than the saved snapshot: the baseline is still the newest,
			// and after the next save the prune reads 32 of the 42 entries.
			for i := range 40 {
				name := fmt.Sprintf("snapshot-20200101T000000.000000000Z-%03d.json", i)
				if err := os.WriteFile(filepath.Join(scope, name), []byte("garbage"), 0o600); err != nil {
					t.Fatal(err)
				}
			}
			args := []string{"scan"}
			if debug {
				args = append(args, "--debug")
			}
			code, _, stderr := h.run(args...)
			if code != exitOK {
				t.Fatalf("exit %d, stderr %q", code, stderr)
			}
			switch {
			case !debug && stderr != "":
				t.Errorf("a scan without --debug wrote %q", stderr)
			case debug && (strings.Count(stderr, line) != 1 || !strings.Contains(stderr, "count=10")):
				t.Errorf("--debug does not report the 10 unread entries once:\n%s", stderr)
			}
		})
	}
}

// TestFR612MissingParent: a state directory whose parent folder does not exist is not created; the
// scan keeps its outputs, says why on standard error and exits 3, and nothing new appears on disk
// (spec FR-612).
func TestFR612MissingParent(t *testing.T) {
	h := tracked(t)
	out := filepath.Join(h.tree(t), "r.json")
	h.env[stateDirVariable] = filepath.Join(h.d.root, "missing", "state")
	before := snapshotTree(t, h.d.root)
	code, _, stderr := h.run("scan", "--json", out)
	if code != exitPartial {
		t.Errorf("exit %d, want 3; stderr %q", code, stderr)
	}
	if lines := diagnostics(stderr); len(lines) != 1 || !strings.Contains(lines[0], "the snapshot was not saved: directory-missing (") {
		t.Errorf("diagnostics = %q", lines)
	}
	if c := changesOf(t, out); c.Comparable != facts.ComparableFirstScan {
		t.Errorf("changes = %s/%s, want a first scan", c.Comparable, c.Reason)
	}
	after := snapshotTree(t, h.d.root)
	if rel, err := filepath.Rel(h.d.root, out); err == nil {
		delete(after, rel)
	}
	for path := range after {
		if _, ok := before[path]; !ok {
			t.Errorf("the scan created %s", path)
		}
	}
}

package main

import (
	"encoding/json"
	"io/fs"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"testing/fstest"
	"time"

	"github.com/volodymyrdovhan/abri/internal/facts"
	"github.com/volodymyrdovhan/abri/internal/report"
	"github.com/volodymyrdovhan/abri/internal/schematest"
	rulefiles "github.com/volodymyrdovhan/abri/rules"
)

// olderPack is the version of the rule pack the tests scan under before the shipped one.
const olderPack = "0.1.0"

// shippedPack is the version of the embedded rule pack.
func shippedPack(t *testing.T) string {
	t.Helper()
	data, err := fs.ReadFile(rulefiles.Files, "VERSION")
	if err != nil {
		t.Fatal(err)
	}
	return strings.TrimSpace(string(data))
}

// rulesAt is the shipped rule pack with another version, to scan and compare under two packs.
func rulesAt(t *testing.T, version string) fs.FS {
	t.Helper()
	out := fstest.MapFS{}
	err := fs.WalkDir(rulefiles.Files, ".", func(path string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() {
			return err
		}
		data, err := fs.ReadFile(rulefiles.Files, path)
		if err != nil {
			return err
		}
		out[path] = &fstest.MapFile{Data: data}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	out["VERSION"] = &fstest.MapFile{Data: []byte(version + "\n")}
	return out
}

// twoScans scans a home twice, the second time after the setting changed, and leaves both
// snapshots in the harness's state directory.
func twoScans(t *testing.T, h *harness) (secondJSON, secondHTML, secondTerminal string) {
	t.Helper()
	h.settings(t, settingsText)
	h.firstScan(t)
	h.settings(t, `{"permissions": {"allow": ["Bash", "Read"], "defaultMode": "acceptEdits"}}`)
	h.d.now = func() time.Time { return time.Date(2026, 10, 27, 12, 0, 0, 0, time.UTC) }
	dir := h.tree(t)
	secondJSON, secondHTML = filepath.Join(dir, "scan.json"), filepath.Join(dir, "scan.html")
	code, stdout, stderr := h.run("scan", "--json", secondJSON, "--html", secondHTML)
	if code != exitOK || stderr != "" {
		t.Fatalf("second scan: exit %d, stderr %q", code, stderr)
	}
	return secondJSON, secondHTML, stdout
}

// section is the part of a document between two markers.
func section(t *testing.T, doc, from, to string) string {
	t.Helper()
	_, rest, ok := strings.Cut(doc, from)
	if !ok {
		t.Fatalf("no %q in:\n%s", from, doc)
	}
	if to != "" {
		rest, _, _ = strings.Cut(rest, to)
	}
	return from + rest
}

func diffDocument(t *testing.T, path string) (doc report.Diff) {
	t.Helper()
	if err := json.Unmarshal([]byte(mustRead(t, path)), &doc); err != nil {
		t.Fatal(err)
	}
	return doc
}

// TestSC508Diff (spec SC-508, FR-514): `abri diff` gives the change report of the second scan,
// recomputed with the installed pack, in the three formats; no snapshots and one snapshot are
// stated; a damaged side is named and left as it was; and it opens nothing outside the state
// directory.
func TestSC508Diff(t *testing.T) {
	t.Run("after two scans it gives the second scan's change report in three formats", func(t *testing.T) {
		h := tracked(t)
		scanJSON, scanHTML, scanTerminal := twoScans(t, h)
		dir := h.tree(t)
		diffJSON, diffHTML := filepath.Join(dir, "diff.json"), filepath.Join(dir, "diff.html")
		code, stdout, stderr := h.run("diff", "--json", diffJSON, "--html", diffHTML)
		if code != exitOK || stderr != "" {
			t.Fatalf("exit %d, stderr %q", code, stderr)
		}
		got, want := diffDocument(t, diffJSON), changesOf(t, scanJSON)
		if want.Comparable != facts.ComparableYes || len(want.Changes) == 0 {
			t.Fatalf("the second scan found no changes to compare: %+v", want)
		}
		if !reflect.DeepEqual(got.Changes, want) {
			t.Errorf("the diff's changes differ from the second scan's:\n%+v\n%+v", got.Changes, want)
		}
		if got.Schema != report.ChangesSchema || got.Tool.Version != version || len(got.Scope.ConfigHomes) != 1 {
			t.Errorf("document = %+v", got)
		}
		if err := schematest.Valid(t, schematest.ChangesSchema(t), []byte(mustRead(t, diffJSON))); err != nil {
			t.Errorf("the diff JSON does not match its schema: %v", err)
		}
		const heading = "Changes since the last scan\n"
		if a, b := section(t, scanTerminal, heading, "\nConfiguration homes"), section(t, stdout, heading, "\nReports written"); strings.TrimRight(a, "\n") != strings.TrimRight(b, "\n") {
			t.Errorf("the terminal sections differ:\n%s\n---\n%s", a, b)
		}
		const open, end = `<section aria-labelledby="changes">`, "</section>"
		if a, b := section(t, mustRead(t, scanHTML), open, end), section(t, mustRead(t, diffHTML), open, end); a != b {
			t.Errorf("the HTML sections differ:\n%s\n---\n%s", a, b)
		}
		if !strings.Contains(mustRead(t, diffHTML), "<title>Abri comparison</title>") {
			t.Error("the HTML page is not the comparison page")
		}
	})

	t.Run("it reads only the state directory and the metadata of the named paths", func(t *testing.T) {
		h := tracked(t)
		twoScans(t, h)
		var seen recorder
		h.d.wrapObserve = seen.wrap
		if code, _, stderr := h.run("diff"); code != exitOK || stderr != "" {
			t.Fatalf("exit %d, stderr %q", code, stderr)
		}
		claude := filepath.Join(h.home, ".claude")
		for _, p := range seen.paths {
			inState := p == h.stateDir() || strings.HasPrefix(p, h.stateDir()+string(filepath.Separator))
			// The home itself is resolved to name the scope; nothing inside it is opened.
			inHome := strings.HasPrefix(p, claude+string(filepath.Separator)) || strings.HasSuffix(p, ".claude.json")
			if !inState && inHome {
				t.Errorf("diff looked at a Claude Code file: %s", p)
			}
		}
		if len(seen.touched(h.stateDir())) == 0 {
			t.Error("diff did not read the state directory")
		}
	})

	t.Run("no snapshots and one snapshot are stated, exit 0", func(t *testing.T) {
		h := tracked(t)
		h.settings(t, settingsText)
		for _, tc := range []struct {
			state    facts.Comparable
			sentence string
			prepare  func()
		}{
			{facts.ComparableNoSnapshots, "No scan of these homes and projects has been saved yet, so there is nothing to compare.", func() {}},
			{facts.ComparableFirstScan, "This is the first saved scan of these homes and projects, so there is nothing to compare it with yet.", func() { h.firstScan(t) }},
		} {
			tc.prepare()
			dir := h.tree(t)
			jsonPath, htmlPath := filepath.Join(dir, string(tc.state)+".json"), filepath.Join(dir, string(tc.state)+".html")
			code, stdout, stderr := h.run("diff", "--json", jsonPath, "--html", htmlPath)
			if code != exitOK || stderr != "" {
				t.Fatalf("%s: exit %d, stderr %q", tc.state, code, stderr)
			}
			if got := diffDocument(t, jsonPath).Changes.Comparable; got != tc.state {
				t.Errorf("comparable = %s, want %s", got, tc.state)
			}
			if !strings.Contains(stdout, tc.sentence) || !strings.Contains(mustRead(t, htmlPath), tc.sentence) {
				t.Errorf("%s: a report lacks %q", tc.state, tc.sentence)
			}
		}
	})

	for _, side := range []struct {
		name  string
		which facts.ChangeSide
		index int
	}{{"older", facts.SideFrom, 0}, {"newer", facts.SideTo, 1}} {
		t.Run("a damaged "+side.name+" snapshot is named and left as it was", func(t *testing.T) {
			h := tracked(t)
			twoScans(t, h)
			entries, _ := os.ReadDir(h.scopeDir(t))
			damaged := filepath.Join(h.scopeDir(t), entries[side.index].Name())
			if err := os.WriteFile(damaged, []byte("{not json"), 0o600); err != nil {
				t.Fatal(err)
			}
			before := snapshotTree(t, h.stateDir())
			dir := h.tree(t)
			jsonPath, htmlPath := filepath.Join(dir, "d.json"), filepath.Join(dir, "d.html")
			code, stdout, stderr := h.run("diff", "--json", jsonPath, "--html", htmlPath)
			if code != exitOK || stderr != "" {
				t.Fatalf("exit %d, stderr %q", code, stderr)
			}
			c := diffDocument(t, jsonPath).Changes
			if c.Comparable != facts.ComparableNo || c.Reason != facts.ComparisonCorrupt || c.Side != side.which {
				t.Errorf("changes = %s/%s/%s, want no/corrupt/%s", c.Comparable, c.Reason, c.Side, side.which)
			}
			which := map[facts.ChangeSide]string{facts.SideFrom: "earlier", facts.SideTo: "later"}[side.which]
			sentence := "Nothing was compared. The " + which + " saved scan cannot be used: it is damaged or not in a form Abri recognises."
			if !strings.Contains(stdout, sentence) || !strings.Contains(mustRead(t, htmlPath), sentence) {
				t.Errorf("a report lacks %q", sentence)
			}
			sameTree(t, "state directory", before, snapshotTree(t, h.stateDir()))
		})
	}

	t.Run("a rule pack change between the scans is stated", func(t *testing.T) {
		h := tracked(t)
		h.d.rules = rulesAt(t, olderPack)
		scanJSON, _, _ := twoScans(t, h)
		_ = scanJSON
		h.d.rules = rulefiles.Files
		dir := h.tree(t)
		jsonPath, htmlPath := filepath.Join(dir, "d.json"), filepath.Join(dir, "d.html")
		code, stdout, stderr := h.run("diff", "--json", jsonPath, "--html", htmlPath)
		if code != exitOK || stderr != "" {
			t.Fatalf("exit %d, stderr %q", code, stderr)
		}
		note := diffDocument(t, jsonPath).Changes.VersionNote
		if note == nil || note.Installed == nil || note.Installed.RulePack == nil || note.Installed.RulePack.From != olderPack || note.Installed.RulePack.To != shippedPack(t) {
			t.Fatalf("the installed rule pack is not stated: %+v", note)
		}
		for format, out := range map[string]string{"terminal": stdout, "html": mustRead(t, htmlPath)} {
			if !strings.Contains(out, "This comparison used the rule pack installed now ("+shippedPack(t)+"), not the one that made the later scan ("+olderPack+")") {
				t.Errorf("the %s report does not state the rule pack difference", format)
			}
		}
	})

	t.Run("two scans under different packs state the difference between them", func(t *testing.T) {
		h := tracked(t)
		h.settings(t, settingsText)
		h.d.rules = rulesAt(t, olderPack)
		h.firstScan(t)
		h.d.rules = rulefiles.Files
		h.d.now = func() time.Time { return time.Date(2026, 10, 27, 12, 0, 0, 0, time.UTC) }
		h.firstScan(t)
		dir := h.tree(t)
		jsonPath := filepath.Join(dir, "d.json")
		if code, _, stderr := h.run("diff", "--json", jsonPath); code != exitOK || stderr != "" {
			t.Fatalf("exit %d, stderr %q", code, stderr)
		}
		note := diffDocument(t, jsonPath).Changes.VersionNote
		if note == nil || note.RulePack == nil || note.RulePack.From != olderPack || note.RulePack.To != shippedPack(t) || note.Installed != nil {
			t.Errorf("note = %+v", note)
		}
	})
}

// TestSC508DiffFailuresAndUsage: a refused state directory is exit 1 without a report, and the flags
// of `scan` that `diff` does not take are usage errors.
func TestSC508DiffFailuresAndUsage(t *testing.T) {
	t.Run("a refused state directory exits 1 and writes nothing", func(t *testing.T) {
		h := tracked(t)
		h.firstScan(t)
		h.d.stateHooks.Owner = func(fs.FileInfo) bool { return false }
		before := snapshotTree(t, h.stateDir())
		out := filepath.Join(h.tree(t), "d.json")
		code, stdout, stderr := h.run("diff", "--json", out)
		if code != exitFailed || stdout != "" {
			t.Errorf("exit %d, stdout %q", code, stdout)
		}
		if lines := diagnostics(stderr); len(lines) != 1 || !strings.Contains(lines[0], "change tracking unavailable: state-directory-refused (") {
			t.Errorf("diagnostics = %q", lines)
		}
		if _, err := os.Lstat(out); err == nil {
			t.Error("a document was written")
		}
		sameTree(t, "state directory", before, snapshotTree(t, h.stateDir()))
	})

	t.Run("flags of scan that diff does not take", func(t *testing.T) {
		h := tracked(t)
		for _, args := range [][]string{{"diff", "--no-snapshot"}, {"diff", "--versions"}, {"diff", "extra"}, {"diff", "--html", "-"}, {"diff", "--json", "a", "--json", "b"}} {
			code, stdout, stderr := h.run(args...)
			if code != exitUsage || stdout != "" || stderr != usage {
				t.Errorf("%v: exit %d, stdout %q, stderr %q", args, code, stdout, stderr)
			}
		}
	})

	t.Run("a report target inside the state directory is refused", func(t *testing.T) {
		h := tracked(t)
		h.firstScan(t)
		before := snapshotTree(t, h.stateDir())
		code, _, stderr := h.run("diff", "--json", filepath.Join(h.scopeDir(t), "d.json"))
		refused(t, code, stderr, "JSON", "is-a-source")
		sameTree(t, "state directory", before, snapshotTree(t, h.stateDir()))
	})
}

// TestScopeKeyScanEqualsDiff (spec FR-502, FR-514): however the homes and projects are spelt, `scan`
// saves into the scope folder that `diff` reads, so a second scan spelt another way is compared
// with the first and a diff finds it.
func TestScopeKeyScanEqualsDiff(t *testing.T) {
	type spelling struct {
		args []string
		env  map[string]string
	}
	for _, tc := range []struct {
		name          string
		first, second func(home, project, link, work string) spelling
	}{
		{
			"reversed flags",
			func(_, p, _, c string) spelling { return spelling{args: []string{"--project", p, "--config-dir", c}} },
			func(_, p, _, c string) spelling { return spelling{args: []string{"--config-dir", c, "--project", p}} },
		},
		{
			"a repeated flag",
			func(_, p, _, _ string) spelling { return spelling{args: []string{"--project", p}} },
			func(_, p, _, _ string) spelling { return spelling{args: []string{"--project", p, "--project", p}} },
		},
		{
			"two homes in another order",
			func(h, _, _, w string) spelling {
				return spelling{args: []string{"--config-dir", h, "--config-dir", w}}
			},
			func(h, _, _, w string) spelling {
				return spelling{args: []string{"--config-dir", w, "--config-dir", h}}
			},
		},
		{
			"a project named through a link",
			func(_, p, _, _ string) spelling { return spelling{args: []string{"--project", p}} },
			func(_, _, l, _ string) spelling { return spelling{args: []string{"--project", l}} },
		},
		{
			"a home named through a link",
			func(h, _, _, _ string) spelling { return spelling{args: []string{"--config-dir", h}} },
			func(_, _, l, _ string) spelling {
				return spelling{args: []string{"--config-dir", filepath.Join(l, "..", ".claude")}}
			},
		},
		{
			"CLAUDE_CONFIG_DIR and --config-dir",
			func(h, _, _, _ string) spelling { return spelling{env: map[string]string{"CLAUDE_CONFIG_DIR": h}} },
			func(h, _, _, _ string) spelling { return spelling{args: []string{"--config-dir", h}} },
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			h := tracked(t)
			project := h.project(t)
			work := filepath.Join(h.home, ".claude-work")
			if err := os.MkdirAll(work, 0o755); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(filepath.Join(work, "settings.json"), []byte(settingsText), 0o600); err != nil {
				t.Fatal(err)
			}
			link := filepath.Join(h.home, "app-link")
			if err := os.Symlink(project, link); err != nil {
				t.Fatal(err)
			}
			claude := filepath.Join(h.home, ".claude")
			first, second := tc.first(claude, project, link, work), tc.second(claude, project, link, work)

			run := func(command string, s spelling, extra ...string) (int, string, string) {
				h.env = s.env
				if h.env == nil {
					h.env = map[string]string{}
				}
				return h.run(append(append([]string{command}, s.args...), extra...)...)
			}
			if code, _, stderr := run("scan", first); code != exitOK || stderr != "" {
				t.Fatalf("first scan: exit %d, stderr %q", code, stderr)
			}
			dirs, _ := filepath.Glob(filepath.Join(h.stateDir(), "snapshots", "*"))
			if len(dirs) != 1 {
				t.Fatalf("scope folders = %v", dirs)
			}
			out := filepath.Join(h.tree(t), "d.json")
			if code, _, stderr := run("diff", second, "--json", out); code != exitOK || stderr != "" {
				t.Fatalf("diff: exit %d, stderr %q", code, stderr)
			}
			if got := diffDocument(t, out).Changes.Comparable; got != facts.ComparableFirstScan {
				t.Errorf("diff found %s; the first scan's snapshot was not in the scope it read", got)
			}
			scanned := filepath.Join(h.tree(t), "s.json")
			h.d.now = func() time.Time { return time.Date(2026, 10, 27, 12, 0, 0, 0, time.UTC) }
			if code, _, stderr := run("scan", second, "--json", scanned); code != exitOK || stderr != "" {
				t.Fatalf("second scan: exit %d, stderr %q", code, stderr)
			}
			if got := changesOf(t, scanned).Comparable; got != facts.ComparableYes {
				t.Errorf("the second scan was %s, not compared with the first", got)
			}
			if dirs, _ := filepath.Glob(filepath.Join(h.stateDir(), "snapshots", "*")); len(dirs) != 1 {
				t.Errorf("scope folders after the second scan = %v", dirs)
			}
		})
	}
}

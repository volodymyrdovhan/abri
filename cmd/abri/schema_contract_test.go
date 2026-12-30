package main

import (
	"encoding/json"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/santhosh-tekuri/jsonschema/v6"
	"go.yaml.in/yaml/v3"

	"github.com/volodymyrdovhan/abri/internal/schematest"
	rulefiles "github.com/volodymyrdovhan/abri/rules"
)

const referenceManifestFile = "../../testdata/reference-set.yaml"

// referenceRun is a reference-set fixture's tracked scan: its JSON report on standard output and
// the snapshot it saved.
type referenceRun struct {
	fixture   string
	root      string
	report    []byte
	stderr    []byte
	code      int
	snapshots [][]byte
}

func referenceIDs(t *testing.T) []string {
	t.Helper()
	data, err := os.ReadFile(referenceManifestFile)
	if err != nil {
		t.Fatal(err)
	}
	var entries []struct {
		ID string `yaml:"id"`
	}
	if err := yaml.Unmarshal(data, &entries); err != nil {
		t.Fatal(err)
	}
	ids := make([]string, len(entries))
	for i, e := range entries {
		ids[i] = e.ID
	}
	return ids
}

// stateSnapshots reads every saved snapshot under a harness's state directory, in name order.
func stateSnapshots(t *testing.T, h *harness, except string) [][]byte {
	t.Helper()
	matches, err := filepath.Glob(filepath.Join(h.home, "Library", "Application Support", "abri", "snapshots", "*", "snapshot-*.json"))
	if err != nil {
		t.Fatal(err)
	}
	slices.Sort(matches)
	var out [][]byte
	for _, m := range matches {
		if m == except {
			continue
		}
		data, err := os.ReadFile(m)
		if err != nil {
			t.Fatal(err)
		}
		out = append(out, data)
	}
	return out
}

// produceReference runs every reference-set fixture tracked, with `scan --json -`, uncached.
func produceReference(t *testing.T) []referenceRun {
	t.Helper()
	ids := referenceIDs(t)
	runs := make([]referenceRun, len(ids))
	forEachParallel(t, len(ids), func(t *testing.T, i int) {
		h := newHarness(t)
		h.tracking = true
		scope := layFixture(t, h, ids[i])
		code, stdout, stderr := h.run(append([]string{"scan", "--json", "-"}, scope...)...)
		runs[i] = referenceRun{fixture: ids[i], root: h.d.root, report: []byte(stdout), stderr: []byte(stderr), code: code, snapshots: stateSnapshots(t, h, "")}
	})
	return runs
}

var (
	referenceOnce sync.Once
	referenceRuns []referenceRun
)

func cachedReference(t *testing.T) []referenceRun {
	t.Helper()
	referenceOnce.Do(func() { referenceRuns = produceReference(t) })
	return referenceRuns
}

// changePairs runs every scripted change and version case of phase 5 as a pair of tracked scans and
// returns the `diff --json -` document of each, by case name.
func changePairs(t *testing.T) map[string][]byte {
	t.Helper()
	out := map[string][]byte{}
	pair := func(name string, first, second func(t *testing.T, h *harness)) {
		h := newHarness(t)
		h.tracking = true
		first(t, h)
		h.d.now = func() time.Time { return time.Date(2026, 11, 1, 9, 0, 0, 0, time.UTC) }
		if code, _, stderr := h.run("scan"); code != exitOK {
			t.Fatalf("%s: first scan exit %d, %q", name, code, stderr)
		}
		second(t, h)
		h.d.now = func() time.Time { return time.Date(2026, 11, 2, 9, 0, 0, 0, time.UTC) }
		if code, _, stderr := h.run("scan"); code != exitOK {
			t.Fatalf("%s: second scan exit %d, %q", name, code, stderr)
		}
		_, stdout, _ := h.run("diff", "--json", "-")
		out[name] = []byte(stdout)
	}
	for _, sc := range scriptedChanges() {
		hm := newHome()
		if sc.base != nil {
			sc.base(hm)
		}
		pair("scripted:"+sc.name, func(t *testing.T, h *harness) { hm.write(t, h) }, func(t *testing.T, h *harness) { sc.edit(hm); hm.write(t, h) })
	}
	for _, vc := range versionCases() {
		pair("version:"+vc.name, vc.first, vc.second)
	}
	return out
}

func compileSchema(t *testing.T, name string) *jsonschema.Schema {
	t.Helper()
	s, err := jsonschema.NewCompiler().Compile(filepath.Join("..", "..", "schema", name))
	if err != nil {
		t.Fatal(err)
	}
	return s
}

// TestSC011Schemas (spec FR-604, SC-604): every report, snapshot, change document and rule file the
// suites produce matches its published schema, and the documents validated are exactly the ones
// the manifests and folders say exist.
func TestSC011Schemas(t *testing.T) {
	scan, snapshot, changes, rule := compileSchema(t, "scan-2.schema.json"), schematest.SnapshotSchema(t), schematest.ChangesSchema(t), compileSchema(t, "rule-2.schema.json")
	canaries, hostile := loadCanaries(t), loadHostile(t)

	// The expected ledger, from the manifests and folders before anything runs.
	expected := map[string]bool{}
	for _, id := range referenceIDs(t) {
		expected["report:"+id], expected["snapshot:"+id+":1"] = true, true
	}
	for _, c := range canaries.Canaries {
		expected["report:"+c.Fixture], expected["snapshot:"+c.Fixture+":1"], expected["snapshot:"+c.Fixture+":2"] = true, true, true
		expected["diff:canary:"+c.Fixture] = true
	}
	for _, sc := range scriptedChanges() {
		expected["diff:scripted:"+sc.name] = true
	}
	for _, vc := range versionCases() {
		expected["diff:version:"+vc.name] = true
	}
	for _, c := range hostile.Cells {
		if c.Applies {
			expected["report:hostile:"+c.id()] = true
			if c.Input == "snapshot-store" {
				expected["snapshot:hostile:"+c.id()] = true
			}
		}
	}
	ruleFiles, err := fs.Glob(rulefiles.Files, "claude-code/*.yaml")
	if err != nil {
		t.Fatal(err)
	}
	for _, f := range ruleFiles {
		expected["rule:"+strings.TrimSuffix(filepath.Base(f), ".yaml")] = true
	}

	validated := map[string]bool{}
	check := func(id string, schema *jsonschema.Schema, data []byte) {
		if err := schematest.Valid(t, schema, data); err != nil {
			t.Errorf("%s does not match its schema: %v", id, err)
			return
		}
		validated[id] = true
	}
	for _, r := range cachedReference(t) {
		check("report:"+r.fixture, scan, r.report)
		for i, s := range r.snapshots {
			check("snapshot:"+r.fixture+":"+strconv.Itoa(i+1), snapshot, s)
		}
	}
	for _, r := range cachedCanaries(t) {
		check("report:"+r.fixture, scan, r.surfaces["scan1.json"])
		check("diff:canary:"+r.fixture, changes, r.surfaces["diff2.stdout"])
		n := 0
		for _, name := range namesOf(r) {
			if strings.HasPrefix(name, "state:snapshots/") {
				n++
				check("snapshot:"+r.fixture+":"+strconv.Itoa(n), snapshot, r.surfaces[name])
			}
		}
	}
	for name, doc := range changePairs(t) {
		check("diff:"+name, changes, doc)
	}
	_, cells := cachedHostile(t)
	for id, run := range cells {
		check("report:hostile:"+id, scan, run.surfaces["json"])
		for _, s := range run.snapshots {
			check("snapshot:hostile:"+id, snapshot, s)
		}
	}
	for _, f := range ruleFiles {
		raw, err := fs.ReadFile(rulefiles.Files, f)
		if err != nil {
			t.Fatal(err)
		}
		var doc any
		if err := yaml.Unmarshal(raw, &doc); err != nil {
			t.Fatal(err)
		}
		data, err := json.Marshal(doc)
		if err != nil {
			t.Fatal(err)
		}
		check("rule:"+strings.TrimSuffix(filepath.Base(f), ".yaml"), rule, data)
	}

	var missing, extra []string
	for id := range expected {
		if !validated[id] {
			missing = append(missing, id)
		}
	}
	for id := range validated {
		if !expected[id] {
			extra = append(extra, id)
		}
	}
	slices.Sort(missing)
	slices.Sort(extra)
	if len(missing) > 0 || len(extra) > 0 {
		t.Errorf("the ledgers differ:\nexpected, not validated: %q\nvalidated, not expected: %q", missing, extra)
	}
	if len(validated) < 100 {
		t.Errorf("only %d documents validated", len(validated))
	}
}

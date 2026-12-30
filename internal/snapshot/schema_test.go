package snapshot

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/volodymyrdovhan/abri/internal/facts"
	"github.com/volodymyrdovhan/abri/internal/reportfile"
	"github.com/volodymyrdovhan/abri/internal/schematest"
)

// TestSnapshotMatchesSchema validates what the store writes against the published schema, and
// checks that the schema refuses what the reader refuses (spec FR-503, SC-507).
func TestSnapshotMatchesSchema(t *testing.T) {
	state := filepath.Join(tempDir(t), "state")
	for range 2 {
		if _, err := saveOnce(t, state, epoch, reportfile.DirHooks{}); err != nil {
			t.Fatal(err)
		}
	}
	if found := schematest.StateDir(t, state); found != 2 {
		t.Fatalf("validated %d snapshots, want 2", found)
	}
}

// TestSnapshotCarriesChangeNames: the change entries a snapshot saves keep their names and still
// match the schema (spec FR-610).
func TestSnapshotCarriesChangeNames(t *testing.T) {
	snap := testSnapshot()
	c := facts.NewChangeReport(facts.ComparableYes, "", "")
	c.From, c.To = snap.Scan.ScannedAt.Add(-time.Hour), snap.Scan.ScannedAt
	c.Limitations, c.Integrity = []string{facts.LimitationReducedValues}, facts.ChangeIntegrityNote
	c.Changes = []facts.Change{{
		FactID: "f", Kind: facts.KindMCPServer, Context: "ctx", ContextLabel: "your account", Subject: "s", Name: "beta",
		Sources: []facts.FindingSource{}, Change: facts.ChangeKindAdded, Direction: facts.DirectionWidened,
		DirectionReason: "why", Attributes: []facts.AttributeChange{},
	}}
	snap.Scan.Changes = c
	data, err := Marshal(snap, testKey, nil)
	if err != nil {
		t.Fatal(err)
	}
	if err := schematest.Valid(t, schematest.SnapshotSchema(t), data); err != nil {
		t.Fatalf("a snapshot with named changes does not validate: %v", err)
	}
	if !strings.Contains(string(data), `"name": "beta"`) {
		t.Errorf("the saved change entry lost its name:\n%s", data)
	}
}

func TestSchemaRefusesWhatTheReaderRefuses(t *testing.T) {
	good, err := Marshal(testSnapshot(), testKey, nil)
	if err != nil {
		t.Fatal(err)
	}
	schema := schematest.SnapshotSchema(t)
	if err := schematest.Valid(t, schema, good); err != nil {
		t.Fatalf("a good snapshot does not validate: %v", err)
	}
	edit := func(f func(m map[string]any)) []byte {
		var m map[string]any
		if err := json.Unmarshal(good, &m); err != nil {
			t.Fatal(err)
		}
		f(m)
		out, _ := json.Marshal(m)
		return out
	}
	identity := func(m map[string]any, name string) map[string]any {
		return m["identities"].(map[string]any)[name].(map[string]any)
	}
	bad := map[string][]byte{
		"complete missing":                 edit(func(m map[string]any) { delete(m, "complete") }),
		"complete false":                   edit(func(m map[string]any) { m["complete"] = false }),
		"another schema":                   edit(func(m map[string]any) { m["schema"] = "urn:abri:schema:snapshot:1" }),
		"an unknown member":                edit(func(m map[string]any) { m["extra"] = 1 }),
		"a bad scope key":                  edit(func(m map[string]any) { m["scopeKey"] = "NOT-HEX" }),
		"a bad name list":                  edit(func(m map[string]any) { m["credentialNames"] = "short" }),
		"scheme zero":                      edit(func(m map[string]any) { m["identityScheme"] = 0 }),
		"the scan is not a scan":           edit(func(m map[string]any) { m["scan"] = map[string]any{"schema": "urn:abri:schema:scan:9"} }),
		"a bad state":                      edit(func(m map[string]any) { identity(m, "observed")["state"] = "maybe" }),
		"an observed identity, no hash":    edit(func(m map[string]any) { delete(identity(m, "observed"), "contentHash") }),
		"a hash that is not hex":           edit(func(m map[string]any) { identity(m, "observed")["contentHash"] = strings.Repeat("z", 64) }),
		"an observed identity with reason": edit(func(m map[string]any) { identity(m, "observed")["reason"] = "member-unknown" }),
		"a digest on an unknown identity":  edit(func(m map[string]any) { identity(m, "unknown")["contentHash"] = hash64 }),
		"unknown without a reason":         edit(func(m map[string]any) { delete(identity(m, "unknown"), "reason") }),
		"an unknown reason":                edit(func(m map[string]any) { identity(m, "unknown")["reason"] = "whatever" }),
		"a digest on a none identity":      edit(func(m map[string]any) { identity(m, "none")["installCommit"] = commit }),
		"an extra identity field":          edit(func(m map[string]any) { identity(m, "none")["body"] = "x" }),
		"an empty fact identifier":         edit(func(m map[string]any) { m["identities"].(map[string]any)[""] = map[string]any{"state": "none"} }),
	}
	for name, data := range bad {
		if err := schematest.Valid(t, schema, data); err == nil {
			t.Errorf("%s: the schema accepted it", name)
		}
		// What the schema refuses the reader must refuse too, so the two cannot drift apart.
		dir := tempDir(t)
		if err := os.WriteFile(filepath.Join(dir, snapName), data, 0o600); err != nil {
			t.Fatal(err)
		}
		if _, reason := readOne(t, dir, reportfile.DirHooks{}); reason == "" {
			t.Errorf("%s: the reader accepted what the schema refuses", name)
		}
	}
}

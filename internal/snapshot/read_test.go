package snapshot

import (
	"bytes"
	"encoding/json"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/volodymyrdovhan/abri/internal/facts"
	"github.com/volodymyrdovhan/abri/internal/reportfile"
)

const (
	hash64  = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
	names64 = "fedcba9876543210fedcba9876543210fedcba9876543210fedcba9876543210"
	commit  = "89abcdef0123456789abcdef0123456789abcdef"
)

// testSnapshot is a small scan with identities of every state.
func testSnapshot() Snapshot {
	scan := facts.Scan{
		Schema: facts.ScanSchema, Tool: facts.Tool{Name: "abri", Version: "test"}, RulePack: facts.RulePack{Version: "0.8.0", RuleCount: 21},
		ScannedAt: time.Date(2026, 11, 4, 10, 15, 0, 0, time.UTC), Platform: facts.Platform{OS: "macos", Version: "26"},
		Agents: []facts.Agent{}, Scope: facts.Scope{ConfigHomes: []facts.Home{}, Projects: []string{}}, Limitations: []string{},
		Sources: []facts.Source{}, Contexts: []facts.Context{},
		Facts: []facts.Fact{
			facts.NewFact(facts.KindInstruction, "ctx", "CLAUDE.md", map[string]any{"path": "~/CLAUDE.md", "n": 3, "contentIdentity": "observed"}, facts.Evidence{
				State: facts.EvidenceConfigured, Sources: []facts.SourceRef{}, Method: facts.MethodFileParse,
				CollectedAt: time.Date(2026, 11, 4, 10, 15, 0, 0, time.UTC), Limitations: []string{},
			}),
		},
		Findings: []facts.Finding{}, Notices: facts.Notices{Assessment: "a", Sensitive: "s"}, Rules: []facts.RuleInfo{},
		Changes: facts.NewChangeReport(facts.ComparableFirstScan, "", ""),
	}
	return Snapshot{
		Scan: scan, Scheme: 1, NameList: names64,
		Identities: facts.Identities{
			"observed": facts.NewIdentity(facts.ContentIdentityObserved, "", hash64, commit),
			"hashOnly": facts.NewIdentity(facts.ContentIdentityObserved, "", hash64, ""),
			"unknown":  facts.NewIdentity(facts.ContentIdentityUnknown, facts.IdentityReasonMember, "", ""),
			"none":     facts.NewIdentity(facts.ContentIdentityNone, "", "", ""),
		},
	}
}

func writeSnapshot(t *testing.T, dir, name string, data []byte) {
	t.Helper()
	if err := os.WriteFile(filepath.Join(dir, name), data, 0o600); err != nil {
		t.Fatal(err)
	}
}

const snapName = "snapshot-20261104T101500.000000000Z-000.json"

func readOne(t *testing.T, dir string, hooks reportfile.DirHooks) (Snapshot, facts.ComparisonReason) {
	t.Helper()
	d, err := reportfile.PinDir(dir, hooks)
	if err != nil {
		t.Fatal(err)
	}
	defer d.Close()
	snap, _, reason := Read(d, snapName, testKey)
	return snap, reason
}

func TestMarshalReadRoundTrip(t *testing.T) {
	want := testSnapshot()
	data, err := Marshal(want, testKey, nil)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.HasSuffix(data, []byte("}\n")) || bytes.Count(data, []byte("\n")) < 5 {
		t.Error("the document must be indented and end in one newline")
	}
	dir := tempDir(t)
	writeSnapshot(t, dir, snapName, data)
	got, reason := readOne(t, dir, reportfile.DirHooks{})
	if reason != "" {
		t.Fatalf("reason = %q", reason)
	}
	a, _ := json.Marshal(want.Scan)
	b, _ := json.Marshal(got.Scan)
	if !bytes.Equal(a, b) {
		t.Errorf("the scan changed in the round trip:\n%s\n%s", a, b)
	}
	if got.Scheme != 1 || got.NameList != names64 || len(got.Identities) != 4 {
		t.Fatalf("stamps = %d %q %d", got.Scheme, got.NameList, len(got.Identities))
	}
	if id := got.Identities["observed"]; id.State() != facts.ContentIdentityObserved || id.ContentHash() != hash64 || id.InstallCommit() != commit {
		t.Errorf("observed identity = %v %q %q", id.State(), id.ContentHash(), id.InstallCommit())
	}
	if id := got.Identities["unknown"]; id.State() != facts.ContentIdentityUnknown || id.Reason() != facts.IdentityReasonMember || id.ContentHash() != "" {
		t.Errorf("unknown identity = %v %v", id.State(), id.Reason())
	}
	// Complete is the last member, so a file cut short cannot look finished.
	if !bytes.HasSuffix(bytes.TrimSpace(data), []byte("\"complete\": true\n}")) && !strings.HasSuffix(strings.TrimSpace(string(data)), "\"complete\": true\n}") {
		t.Errorf("complete is not the last member: %q", data[len(data)-60:])
	}
}

func TestMarshalEscapesHiddenCharacters(t *testing.T) {
	s := testSnapshot()
	const subject = "evil\u202e\x1b[2J\u200b"
	s.Scan.Facts[0].Subject = subject
	// A stand-in for the report pass (internal/report may not be imported here): it writes the two
	// characters of this test as numeric escapes.
	escape := func(b []byte) []byte {
		return []byte(strings.NewReplacer("\u202e", `\u202e`, "\u200b", `\u200b`).Replace(string(b)))
	}
	data, err := Marshal(s, testKey, escape)
	if err != nil {
		t.Fatal(err)
	}
	if strings.ContainsAny(string(data), "\u202e\u200b") {
		t.Errorf("a hidden character is raw in %q", data)
	}
	dir := tempDir(t)
	writeSnapshot(t, dir, snapName, data)
	got, reason := readOne(t, dir, reportfile.DirHooks{})
	if reason != "" || got.Scan.Facts[0].Subject != subject {
		t.Errorf("the value did not survive: %q (%q)", got.Scan.Facts[0].Subject, reason)
	}
}

func TestReadReasons(t *testing.T) {
	good, err := Marshal(testSnapshot(), testKey, nil)
	if err != nil {
		t.Fatal(err)
	}
	// edit decodes the good document, changes it and encodes it again.
	edit := func(f func(m map[string]any)) []byte {
		var m map[string]any
		if err := json.Unmarshal(good, &m); err != nil {
			t.Fatal(err)
		}
		f(m)
		out, err := json.Marshal(m)
		if err != nil {
			t.Fatal(err)
		}
		return out
	}
	identities := func(m map[string]any) map[string]any { return m["identities"].(map[string]any) }
	tests := []struct {
		name string
		data []byte
		want facts.ComparisonReason
	}{
		{"a good snapshot", good, ""},
		{"not JSON", []byte("this is not JSON"), facts.ComparisonCorrupt},
		{"an empty file", nil, facts.ComparisonCorrupt},
		{"a JSON list", []byte("[1,2]"), facts.ComparisonCorrupt},
		{"JSON null", []byte("null"), facts.ComparisonCorrupt},
		{"cut short", good[:len(good)/2], facts.ComparisonCorrupt},
		{"cut before the last member", good[:bytes.LastIndex(good, []byte(`"complete"`))], facts.ComparisonCorrupt},
		{"complete missing", edit(func(m map[string]any) { delete(m, "complete") }), facts.ComparisonPartial},
		{"complete false", edit(func(m map[string]any) { m["complete"] = false }), facts.ComparisonPartial},
		{"a snapshot of major version 1, before grouped findings", edit(func(m map[string]any) { m["schema"] = "urn:abri:schema:snapshot:1"; delete(m, "complete") }), facts.ComparisonIncompatibleSchema},
		{"no schema member", edit(func(m map[string]any) { delete(m, "schema") }), facts.ComparisonCorrupt},
		{"another schema family", edit(func(m map[string]any) { m["schema"] = "urn:other:thing:1" }), facts.ComparisonCorrupt},
		{"schema not a string", edit(func(m map[string]any) { m["schema"] = 1 }), facts.ComparisonCorrupt},
		{"a member missing", edit(func(m map[string]any) { delete(m, "identities") }), facts.ComparisonCorrupt},
		{"an unknown member", edit(func(m map[string]any) { m["extra"] = 1 }), facts.ComparisonCorrupt},
		{"a member of the wrong type", edit(func(m map[string]any) { m["scan"] = "text" }), facts.ComparisonCorrupt},
		{"the scan is not a scan", edit(func(m map[string]any) { m["scan"].(map[string]any)["schema"] = "urn:abri:schema:scan:9" }), facts.ComparisonCorrupt},
		{"a bad scope key shape", edit(func(m map[string]any) { m["scopeKey"] = "not-hex" }), facts.ComparisonCorrupt},
		{"a bad name list", edit(func(m map[string]any) { m["credentialNames"] = "short" }), facts.ComparisonCorrupt},
		{"a bad scheme", edit(func(m map[string]any) { m["identityScheme"] = 0 }), facts.ComparisonCorrupt},
		{"an identity with a bad state", edit(func(m map[string]any) { identities(m)["observed"].(map[string]any)["state"] = "maybe" }), facts.ComparisonCorrupt},
		{"an observed identity without a hash", edit(func(m map[string]any) { delete(identities(m)["observed"].(map[string]any), "contentHash") }), facts.ComparisonCorrupt},
		{"a hash that is not hex", edit(func(m map[string]any) {
			identities(m)["observed"].(map[string]any)["contentHash"] = strings.Repeat("z", 64)
		}), facts.ComparisonCorrupt},
		{"a digest on an unknown identity", edit(func(m map[string]any) { identities(m)["unknown"].(map[string]any)["contentHash"] = hash64 }), facts.ComparisonCorrupt},
		{"an unknown reason", edit(func(m map[string]any) { identities(m)["unknown"].(map[string]any)["reason"] = "whatever" }), facts.ComparisonCorrupt},
		{"an identity field that does not exist", edit(func(m map[string]any) { identities(m)["none"].(map[string]any)["body"] = "x" }), facts.ComparisonCorrupt},
		{"another scope", edit(func(m map[string]any) { m["scopeKey"] = "ffffffffffffffff" }), facts.ComparisonDifferentScope},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			dir := tempDir(t)
			writeSnapshot(t, dir, snapName, tt.data)
			_, reason := readOne(t, dir, reportfile.DirHooks{})
			if reason != tt.want {
				t.Errorf("reason = %q, want %q", reason, tt.want)
			}
		})
	}
}

func TestReadRefusesWhatIsNotAnOwnedRegularFile(t *testing.T) {
	good, _ := Marshal(testSnapshot(), testKey, nil)

	t.Run("a link", func(t *testing.T) {
		dir := tempDir(t)
		other := filepath.Join(tempDir(t), "real.json")
		if err := os.WriteFile(other, good, 0o600); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink(other, filepath.Join(dir, snapName)); err != nil {
			t.Fatal(err)
		}
		if _, reason := readOne(t, dir, reportfile.DirHooks{}); reason != facts.ComparisonNotRegular {
			t.Errorf("reason = %q", reason)
		}
	})
	t.Run("a folder", func(t *testing.T) {
		dir := tempDir(t)
		if err := os.Mkdir(filepath.Join(dir, snapName), 0o700); err != nil {
			t.Fatal(err)
		}
		if _, reason := readOne(t, dir, reportfile.DirHooks{}); reason != facts.ComparisonNotRegular {
			t.Errorf("reason = %q", reason)
		}
	})
	t.Run("not owned by the user", func(t *testing.T) {
		dir := tempDir(t)
		writeSnapshot(t, dir, snapName, good)
		if _, reason := readOne(t, dir, reportfile.DirHooks{Owner: func(fs.FileInfo) bool { return false }}); reason != facts.ComparisonNotOwned {
			t.Errorf("reason = %q", reason)
		}
	})
	t.Run("over the size limit", func(t *testing.T) {
		old := maxBytes
		maxBytes = int64(len(good)) - 1
		defer func() { maxBytes = old }()
		dir := tempDir(t)
		writeSnapshot(t, dir, snapName, good)
		if _, reason := readOne(t, dir, reportfile.DirHooks{}); reason != facts.ComparisonOversized {
			t.Errorf("reason = %q", reason)
		}
		maxBytes = int64(len(good))
		if _, reason := readOne(t, dir, reportfile.DirHooks{}); reason != "" {
			t.Errorf("a file exactly at the limit: reason = %q", reason)
		}
	})
	t.Run("missing", func(t *testing.T) {
		if _, reason := readOne(t, tempDir(t), reportfile.DirHooks{}); reason != facts.ComparisonUnreadable {
			t.Errorf("reason = %q", reason)
		}
	})
	t.Run("unreadable", func(t *testing.T) {
		if os.Getuid() == 0 {
			t.Skip("the superuser reads any file")
		}
		dir := tempDir(t)
		writeSnapshot(t, dir, snapName, good)
		if err := os.Chmod(filepath.Join(dir, snapName), 0); err != nil {
			t.Fatal(err)
		}
		if _, reason := readOne(t, dir, reportfile.DirHooks{}); reason != facts.ComparisonUnreadable {
			t.Errorf("reason = %q", reason)
		}
	})
}

func TestReadLeavesTheFileAlone(t *testing.T) {
	dir := tempDir(t)
	for _, data := range [][]byte{[]byte("garbage"), nil} {
		writeSnapshot(t, dir, snapName, data)
		path := filepath.Join(dir, snapName)
		before, _ := os.Stat(path)
		beforeBytes, _ := os.ReadFile(path)
		time.Sleep(10 * time.Millisecond)
		readOne(t, dir, reportfile.DirHooks{})
		after, _ := os.Stat(path)
		afterBytes, _ := os.ReadFile(path)
		if !bytes.Equal(beforeBytes, afterBytes) || !before.ModTime().Equal(after.ModTime()) || before.Mode() != after.Mode() {
			t.Error("reading changed the file")
		}
	}
}

// TestNewestReadsTheNewestFirstAndNeverFallsBack: the newest files come first, each is checked on
// its own, and a damaged newest file is returned with its reason rather than replaced by an older
// good one (spec FR-506, FR-514).
func TestNewestReadsTheNewestFirstAndNeverFallsBack(t *testing.T) {
	state := levels(t, tempDir(t))
	scope := scopeOf(state)
	for _, at := range []time.Time{
		time.Date(2026, 11, 1, 9, 0, 0, 0, time.UTC), time.Date(2026, 11, 2, 9, 0, 0, 0, time.UTC),
	} {
		if _, err := saveOnce(t, state, at, reportfile.DirHooks{}); err != nil {
			t.Fatal(err)
		}
	}
	writeSnapshot(t, scope, "snapshot-20261103T090000.000000000Z-000.json", []byte("{not json"))
	writeSnapshot(t, scope, "notes.txt", []byte("foreign"))

	s := open(t, state, reportfile.DirHooks{})
	got, err := s.Newest(2)
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 2 || got[0].Name != "snapshot-20261103T090000.000000000Z-000.json" || got[0].Reason != facts.ComparisonCorrupt {
		t.Fatalf("newest = %+v", got)
	}
	if got[1].Reason != "" || got[1].Snapshot.Scan.Schema != facts.ScanSchema || got[1].Path != filepath.Join(scope, got[1].Name) {
		t.Errorf("second = %+v", got[1])
	}
	if all, _ := s.Newest(10); len(all) != 3 {
		t.Errorf("%d entries, want the 3 final names and not the foreign file", len(all))
	}

	empty := open(t, filepath.Join(tempDir(t), "absent"), reportfile.DirHooks{})
	if none, err := empty.Newest(2); err != nil || len(none) != 0 {
		t.Errorf("an absent scope has %v, %v", none, err)
	}
}

// TestReadRefusesAScanThatDoesNotFitTheScanSchema: a snapshot whose nested scan lacks a required
// member or holds a value the schema does not name is corrupt, never a baseline that would show
// every fact as added or removed (spec FR-506).
func TestReadRefusesAScanThatDoesNotFitTheScanSchema(t *testing.T) {
	good, err := Marshal(testSnapshot(), testKey, nil)
	if err != nil {
		t.Fatal(err)
	}
	if _, reason := decode(good, testKey); reason != "" {
		t.Fatalf("the good snapshot reads as %s", reason)
	}
	for name, mutate := range map[string]func(scan map[string]any){
		"no facts":                func(scan map[string]any) { delete(scan, "facts") },
		"null findings":           func(scan map[string]any) { scan["findings"] = nil },
		"no rules":                func(scan map[string]any) { delete(scan, "rules") },
		"no changes":              func(scan map[string]any) { delete(scan, "changes") },
		"another tool":            func(scan map[string]any) { scan["tool"] = map[string]any{"name": "other", "version": "1"} },
		"an unknown platform":     func(scan map[string]any) { scan["platform"] = map[string]any{"os": "beos", "version": "1"} },
		"no scan time":            func(scan map[string]any) { delete(scan, "scannedAt") },
		"a fact kind not defined": func(scan map[string]any) { scan["facts"].([]any)[0].(map[string]any)["kind"] = "made.up" },
		"a fact without an id":    func(scan map[string]any) { scan["facts"].([]any)[0].(map[string]any)["id"] = "" },
		"an unknown evidence state": func(scan map[string]any) {
			scan["facts"].([]any)[0].(map[string]any)["evidence"].(map[string]any)["state"] = "certain"
		},
		"an unknown comparable state": func(scan map[string]any) { scan["changes"].(map[string]any)["comparable"] = "maybe" },
		"no change list":              func(scan map[string]any) { scan["changes"].(map[string]any)["changes"] = nil },
	} {
		var doc map[string]any
		if err := json.Unmarshal(good, &doc); err != nil {
			t.Fatal(err)
		}
		mutate(doc["scan"].(map[string]any))
		data, err := json.Marshal(doc)
		if err != nil {
			t.Fatal(err)
		}
		if _, reason := decode(data, testKey); reason != facts.ComparisonCorrupt {
			t.Errorf("%s: reason %q, want corrupt", name, reason)
		}
	}
}

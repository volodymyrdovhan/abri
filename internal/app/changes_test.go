package app_test

import (
	"crypto/sha1"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/volodymyrdovhan/abri/internal/app"
	"github.com/volodymyrdovhan/abri/internal/drift"
	"github.com/volodymyrdovhan/abri/internal/facts"
	"github.com/volodymyrdovhan/abri/internal/report"
	"github.com/volodymyrdovhan/abri/internal/reportfile"
	"github.com/volodymyrdovhan/abri/internal/snapshot"
)

// stateAdapter is the snapshot store behind the application's port, as cmd/abri wires it, for the
// tests that track a fixture through the real store.
type stateAdapter struct{ store *snapshot.Store }

func (s stateAdapter) Newest(n int) app.Newest {
	if r := s.store.Refusal(); r != nil {
		return app.Newest{Refused: true, Path: r.Path}
	}
	entries, err := s.store.Newest(n)
	if err != nil {
		return app.Newest{Unreadable: true, Path: s.store.StateDir()}
	}
	out := app.Newest{Path: s.store.StateDir()}
	for _, e := range entries {
		out.Entries = append(out.Entries, app.StoredSnapshot{
			Path: e.Path, Reason: e.Reason,
			Side: drift.Side{Scan: e.Snapshot.Scan, Identities: e.Snapshot.Identities, Scheme: e.Snapshot.Scheme, NameList: e.Snapshot.NameList},
		})
	}
	return out
}

func (s stateAdapter) Save(at time.Time, side drift.Side) app.SaveResult {
	saved, err := s.store.Save(at, snapshot.Snapshot{Scan: side.Scan, Identities: side.Identities, Scheme: side.Scheme, NameList: side.NameList}, report.EscapeHiddenJSON)
	if err != nil {
		return app.SaveResult{Reason: "write-failed", Path: s.store.StateDir()}
	}
	return app.SaveResult{CleanupFailed: saved.CleanupFailed, Path: s.store.StateDir()}
}

func (s stateAdapter) Prune(keep int) app.PruneResult {
	return app.PruneResult{Failed: s.store.Prune(keep).Failed, Path: s.store.StateDir()}
}

func (s stateAdapter) Close() { s.store.Close() }

// pairRun is a fixture scanned twice through the real snapshot store, with the second scan's
// outputs and everything either scan wrote.
type pairRun struct {
	first, second fixtureRun
	state         string
	// terminal, jsonDoc and page are the second scan's three reports; diffs are the three formats
	// of `abri diff` over the two snapshots.
	terminal, jsonDoc, page string
	diffs                   []string
	// logs is everything either scan or the tracker wrote to standard error.
	logs []string
	// snapshots are the bytes of every file saved.
	snapshots map[string][]byte
	report    facts.ChangeReport
}

// pairClock and pairLater are the times of the two scans.
var (
	pairClock = time.Date(2026, 11, 1, 9, 0, 0, 0, time.UTC)
	pairLater = time.Date(2026, 11, 2, 12, 0, 0, 0, time.UTC)
)

// trackedPair copies a fixture, scans and saves it, applies the edit to the same tree, scans and
// saves it again, and renders every output for the second scan.
func trackedPair(t *testing.T, name string, edit func(root string)) pairRun {
	t.Helper()
	root, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	if err := os.CopyFS(root, os.DirFS(filepath.Join(fixturesDir, name))); err != nil {
		t.Fatal(err)
	}
	prepared := prepareFixture(t, root)
	state := filepath.Join(t.TempDir(), "state")
	pr := pairRun{state: state, snapshots: map[string][]byte{}}

	track := func(run fixtureRun, at time.Time) *app.Tracking {
		key := snapshot.ScopeKey(run.outcome.Homes, run.outcome.Projects)
		tracker := app.Tracker{Now: func() time.Time { return at }, Open: func() app.SnapshotStore {
			return stateAdapter{snapshot.Open(state, key, reportfile.DirHooks{})}
		}}
		tr := tracker.Track(run.outcome)
		for _, n := range tr.Notes {
			pr.logs = append(pr.logs, n.Reason+" "+n.Path)
		}
		return tr
	}
	pr.first = scanFixture(t, prepared, pairClock)
	pr.logs = append(pr.logs, pr.first.stderr)
	first := track(pr.first, pairClock)
	for _, n := range first.Commit() {
		pr.logs = append(pr.logs, n.Reason+" "+n.Path)
	}
	first.Close()

	edit(root)
	pr.second = scanFixture(t, prepared, pairLater)
	pr.logs = append(pr.logs, pr.second.stderr)
	second := track(pr.second, pairLater)
	defer second.Close()
	pr.report = second.Scan.Changes
	var term strings.Builder
	if err := (report.Terminal{}).Render(&term, second.Scan); err != nil {
		t.Fatal(err)
	}
	data, err := report.JSON(second.Scan)
	if err != nil {
		t.Fatal(err)
	}
	page, err := report.HTML(second.Scan)
	if err != nil {
		t.Fatal(err)
	}
	pr.terminal, pr.jsonDoc, pr.page = term.String(), string(data), string(page)
	for _, n := range second.Commit() {
		pr.logs = append(pr.logs, n.Reason+" "+n.Path)
	}

	key := snapshot.ScopeKey(pr.second.outcome.Homes, pr.second.outcome.Projects)
	result := app.Differ{
		Open: func() app.SnapshotStore { return stateAdapter{snapshot.Open(state, key, reportfile.DirHooks{})} }, Version: "test",
		Selection: pr.second.outcome.Selection,
	}.Diff()
	if result.Failure != nil {
		t.Fatalf("diff failed: %+v", result.Failure)
	}
	doc := report.NewDiff(facts.Tool{Name: "abri", Version: "test"}, pr.second.outcome.Scan.RulePack, report.DiffScope{}, result.Report)
	var dterm strings.Builder
	if err := (report.DiffTerminal{}).Render(&dterm, doc); err != nil {
		t.Fatal(err)
	}
	djson, err := report.DiffJSON(doc)
	if err != nil {
		t.Fatal(err)
	}
	dpage, err := report.DiffHTML(doc)
	if err != nil {
		t.Fatal(err)
	}
	pr.diffs = []string{dterm.String(), string(djson), string(dpage)}

	err = filepath.WalkDir(state, func(p string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() || !snapshot.IsFinal(d.Name()) {
			return err
		}
		b, readErr := os.ReadFile(p)
		pr.snapshots[d.Name()] = b
		return readErr
	})
	if err != nil {
		t.Fatal(err)
	}
	if len(pr.snapshots) != 2 {
		t.Fatalf("%d snapshots saved, want 2", len(pr.snapshots))
	}
	return pr
}

// addNote adds an instruction file to the fixture's home, so the second scan differs from the first.
func addNote(root string) {
	dir := filepath.Join(root, "user", ".claude")
	_ = os.MkdirAll(dir, 0o755)
	_ = os.WriteFile(filepath.Join(dir, "CLAUDE.md"), []byte("# A new note\n"), 0o600)
}

// storedIdentities lists every digest and commit the saved snapshots hold.
func storedIdentities(t *testing.T, snaps map[string][]byte) []string {
	t.Helper()
	var out []string
	for name, data := range snaps {
		var doc struct {
			Identities map[string]struct {
				ContentHash   string `json:"contentHash"`
				InstallCommit string `json:"installCommit"`
			} `json:"identities"`
		}
		if err := json.Unmarshal(data, &doc); err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		for _, id := range doc.Identities {
			out = append(out, id.ContentHash, id.InstallCommit)
		}
	}
	return slicesDeleteEmpty(out)
}

func slicesDeleteEmpty(in []string) []string {
	var out []string
	for _, s := range in {
		if s != "" {
			out = append(out, s)
		}
	}
	return out
}

// forms are the ways a planted value could reach an output: itself, its SHA-1 and SHA-256 digests
// in hex, its base64 forms, and its JSON-escaped form.
func forms(value string) []string {
	s1, s256 := sha1.Sum([]byte(value)), sha256.Sum256([]byte(value))
	quoted, _ := json.Marshal(value)
	return []string{
		value, hex.EncodeToString(s1[:]), hex.EncodeToString(s256[:]),
		base64.StdEncoding.EncodeToString([]byte(value)), base64.RawStdEncoding.EncodeToString([]byte(value)),
		base64.URLEncoding.EncodeToString([]byte(value)), strings.Trim(string(quoted), `"`),
	}
}

// TestSC506SnapshotPrivacy (spec SC-506, NFR-502): none of the planted values, their digests or
// encodings is in a snapshot, a change report in any format, a diff or a diagnostic; and no stored
// content hash, aggregate or install commit is in any report, diff, diagnostic or log.
func TestSC506SnapshotPrivacy(t *testing.T) {
	fixtures := map[string][]string{
		"canary-settings-env":    canaries,
		"canary-state-file":      stateCanaries,
		"canary-managed-env":     managedCanaries,
		"canary-sandbox":         sandboxCanaries,
		"plugin-canary-identity": pluginCanaries,
		"identity-files":         nil,
		"identity-plugin":        nil,
	}
	for name, planted := range extensionCanaries {
		fixtures[name] = planted
	}
	seen := 0
	for name, planted := range fixtures {
		t.Run(name, func(t *testing.T) {
			pr := trackedPair(t, name, addNote)
			if pr.report.Comparable != facts.ComparableYes || len(pr.report.Changes) == 0 {
				t.Fatalf("the second scan holds no change report: %+v", pr.report)
			}
			everywhere := map[string]string{"terminal": pr.terminal, "json": pr.jsonDoc, "html": pr.page, "logs": strings.Join(pr.logs, "\n")}
			for i, d := range pr.diffs {
				everywhere["diff "+[]string{"terminal", "json", "html"}[i]] = d
			}
			stored := storedIdentities(t, pr.snapshots)
			for _, value := range planted {
				// An install commit planted in a plugin record is a protected value that the
				// snapshot is meant to hold (spec FR-510); it must still be absent everywhere else.
				inSnapshot := !slices.Contains(stored, value)
				for _, form := range forms(value) {
					for where, text := range everywhere {
						if strings.Contains(text, form) {
							t.Errorf("%q (a form of %q) is in the %s", form, value, where)
						}
					}
					for file, data := range pr.snapshots {
						if inSnapshot && strings.Contains(string(data), form) {
							t.Errorf("%q (a form of %q) is in the snapshot %s", form, value, file)
						}
					}
				}
				for i := 0; i+8 <= len(value); i++ {
					piece := value[i : i+8]
					for where, text := range everywhere {
						if strings.Contains(text, piece) {
							t.Errorf("the piece %q of %q is in the %s", piece, value, where)
						}
					}
					for file, data := range pr.snapshots {
						if inSnapshot && strings.Contains(string(data), piece) {
							t.Errorf("the piece %q of %q is in the snapshot %s", piece, value, file)
						}
					}
				}
			}
			for _, id := range stored {
				seen++
				for where, text := range everywhere {
					if strings.Contains(text, id) {
						t.Errorf("the stored identity %s is in the %s", id, where)
					}
				}
			}
			for _, f := range pr.second.scan.Facts {
				for _, id := range stored {
					if strings.Contains(f.ID+f.Subject, id) {
						t.Errorf("the stored identity %s is in fact %s", id, f.ID)
					}
				}
			}
		})
	}
	if seen == 0 {
		t.Error("no fixture saved a content identity, so the extracted-identity search proved nothing")
	}
}

// TestSC511ChangeDeterminism (spec SC-511, NFR-504): comparing one pair of snapshots twice gives
// byte-identical change reports in all three formats.
func TestSC511ChangeDeterminism(t *testing.T) {
	a := trackedPair(t, "identity-files", addNote)
	render := func(r facts.ChangeReport) [3]string {
		s := a.second.outcome.Scan
		s.Changes = r
		var term strings.Builder
		if err := (report.Terminal{}).Render(&term, s); err != nil {
			t.Fatal(err)
		}
		data, err := report.JSON(s)
		if err != nil {
			t.Fatal(err)
		}
		page, err := report.HTML(s)
		if err != nil {
			t.Fatal(err)
		}
		return [3]string{term.String(), string(data), string(page)}
	}
	var sides [2]drift.Side
	for i, which := range []*fixtureRun{&a.first, &a.second} {
		sides[i] = drift.Side{Scan: which.outcome.Scan, Identities: which.outcome.Identities, Scheme: which.outcome.Scheme, NameList: which.outcome.NameList}
	}
	table := a.second.outcome.Directions
	one, two := render(drift.Compare(sides[0], sides[1], table)), render(drift.Compare(sides[0], sides[1], table))
	for i, format := range []string{"terminal", "json", "html"} {
		if one[i] != two[i] {
			t.Errorf("two comparisons of one pair differ in the %s report", format)
		}
	}
	if len(drift.Compare(sides[0], sides[1], table).Changes) == 0 {
		t.Error("the pair has no changes, so determinism was not tested")
	}
}

// TestSC506CredentialOnlyPairs: changing only a credential value, in a header or in plugin
// configuration, changes no stored identity and gives no change entry (spec SC-506, phase 3 SC-307).
func TestSC506CredentialOnlyPairs(t *testing.T) {
	for _, tc := range []struct {
		name, fixture, old, now string
		file                    func(root string) string
	}{
		{"a header credential", "identity-files", "first-literal", "second-literal", func(root string) string { return filepath.Join(root, skillRel) }},
		{"plugin configuration", "plugin-canary-identity", "secretpass", "anotherpass9", func(root string) string {
			return filepath.Join(root, "user", ".claude", "plugins", "known_marketplaces.json")
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			pr := trackedPair(t, tc.fixture, func(root string) {
				path := tc.file(root)
				data, err := os.ReadFile(path)
				if err != nil {
					t.Fatal(err)
				}
				if !strings.Contains(string(data), tc.old) {
					t.Fatalf("%s does not hold %q", path, tc.old)
				}
				if err := os.WriteFile(path, []byte(strings.ReplaceAll(string(data), tc.old, tc.now)), 0o600); err != nil {
					t.Fatal(err)
				}
			})
			if pr.report.Comparable != facts.ComparableYes || len(pr.report.Changes) != 0 {
				t.Errorf("a credential-only change gave %s with %d changes", pr.report.Comparable, len(pr.report.Changes))
			}
			// A file whose header cannot be reduced has no identity on either side; it is listed as
			// not compared, for the same reason in both scans, and is never a change.
			for _, n := range pr.report.NotCompared {
				if n.Reason != facts.NotComparedIdentityUnavailable {
					t.Errorf("%s is not compared for %s, want only identity-unavailable", n.Subject, n.Reason)
				}
			}
			if !strings.Contains(pr.terminal, "Nothing changed since") {
				t.Errorf("the terminal report does not say nothing changed:\n%s", pr.terminal)
			}
			var ids [][]string
			for _, data := range pr.snapshots {
				ids = append(ids, storedIdentities(t, map[string][]byte{"s": data}))
				if strings.Contains(string(data), tc.now) || strings.Contains(string(data), tc.old) {
					t.Error("a credential value is in a snapshot")
				}
			}
			if len(ids) != 2 || len(ids[0]) == 0 {
				t.Fatalf("identity lists = %v", ids)
			}
			for _, list := range ids {
				slices.Sort(list)
			}
			if !slices.Equal(ids[0], ids[1]) {
				t.Errorf("a credential changed a stored identity:\n%v\n%v", ids[0], ids[1])
			}
		})
	}
}

// performanceScan builds a scan of the epic's reference performance fixture shape: one home with 20
// MCP servers, 50 skills and 10 plugins, and five projects, each in two sessions, with the
// credential locations and capabilities of every context and a protected identity for each file
// and plugin.
func performanceScan(version int) (facts.Scan, facts.Identities) {
	scan := facts.Scan{
		Schema: facts.ScanSchema, Tool: facts.Tool{Name: "abri", Version: "test"}, RulePack: facts.RulePack{Version: "0.8.0", RuleCount: 21},
		ScannedAt: pairClock, Platform: facts.Platform{OS: "macos", Version: "26"},
		Agents: []facts.Agent{}, Scope: facts.Scope{ConfigHomes: []facts.Home{}, Projects: []string{}}, Limitations: []string{},
		Sources: []facts.Source{}, Contexts: []facts.Context{}, Facts: []facts.Fact{}, Findings: []facts.Finding{}, Rules: []facts.RuleInfo{},
		Notices: facts.Notices{Assessment: facts.NoticeAssessment, Sensitive: facts.NoticeSensitive},
		Changes: facts.NewChangeReport(facts.ComparableNotCompared, facts.ComparisonNoSnapshot, ""),
	}
	identities := facts.Identities{}
	ev := facts.Evidence{State: facts.EvidenceConfigured, Method: facts.MethodFileParse, CollectedAt: pairClock, Limitations: []string{}, Sources: []facts.SourceRef{{Source: "src", Key: "mcpServers", Decides: true}}}
	digest := func(i int) string { h := sha256.Sum256([]byte(strconv.Itoa(i))); return hex.EncodeToString(h[:]) }
	for c := range 6 {
		for _, session := range []facts.Session{facts.SessionInteractive, facts.SessionHeadless} {
			ctx := facts.Context{ID: "c" + strconv.Itoa(c) + string(session), Agent: "claude-code", ConfigHome: "~/.claude", Session: session}
			if c > 0 {
				ctx.Project = "~/projects/p" + strconv.Itoa(c)
			}
			scan.Contexts = append(scan.Contexts, ctx)
			add := func(kind, subject string, attrs map[string]any) facts.Fact {
				f := facts.NewFact(kind, ctx.ID, subject, attrs, ev)
				scan.Facts = append(scan.Facts, f)
				return f
			}
			for i := range 20 {
				add(facts.KindMCPServer, "src:server"+strconv.Itoa(i), map[string]any{"name": "server" + strconv.Itoa(i), "applies": "yes", "transport": "stdio", "source": "~/.claude.json", "scope": "user", "session": string(session), "plainHTTP": "no", "autoApproval": "no"})
				add(facts.KindComponentVersion, "version:server:src:server"+strconv.Itoa(i), map[string]any{"component": "mcp-server", "name": "server" + strconv.Itoa(i), "version": "", "state": "unknown", "source": "launch command", "contentIdentity": "none"})
			}
			for i := range 50 {
				f := add(facts.KindInstruction, "user:src:skills/s"+strconv.Itoa(i)+"/SKILL.md", map[string]any{"kind": "skill", "origin": "user", "path": "~/.claude/skills/s" + strconv.Itoa(i) + "/SKILL.md", "applies": "yes", "contentIdentity": "observed", "session": string(session)})
				identities[f.ID] = facts.NewIdentity(facts.ContentIdentityObserved, "", digest(c*1000+i+version), "")
			}
			for i := range 10 {
				f := add(facts.KindComponentVersion, "version:plugin:p"+strconv.Itoa(i), map[string]any{"component": "plugin", "name": "plugin" + strconv.Itoa(i), "version": "1.0." + strconv.Itoa(i), "state": "configured", "source": "manifest", "contentIdentity": "observed", "session": string(session)})
				identities[f.ID] = facts.NewIdentity(facts.ContentIdentityObserved, "", digest(c*100+i+version), digest(i)[:40])
			}
			for _, k := range []string{"aws", "azure", "docker", "gcloud", "git-credentials", "github-cli", "kubernetes", "netrc", "npm", "pypi", "ssh"} {
				add(facts.KindResourceSensitive, k, map[string]any{"category": k, "reachable": "no", "exists": "no", "readReach": "no", "shellReach": "no", "sandbox": "the sandbox is off"})
			}
			for i := range 15 {
				scan.Findings = append(scan.Findings, facts.Finding{
					ID: fmt.Sprintf("f%d-%s-%d", c, session, i), Rule: facts.RuleRef{ID: "CC-EXEC-001", Version: 3}, Title: "A finding", Context: ctx.ID,
					Outcome: facts.OutcomeFinding, Severity: facts.SeverityInfo, Evidence: facts.EvidenceConfigured, Consequence: "extensions",
					Subjects: []string{"s"}, Explain: facts.Explain{Simple: strings.Repeat("simple ", 20), Technical: strings.Repeat("technical ", 20), Expert: strings.Repeat("expert ", 20)},
					Sources: []facts.FindingSource{{Path: "~/.claude.json", Key: "mcpServers", Scope: "user"}}, Limitations: []string{},
				})
			}
		}
	}
	return scan, identities
}

// TestNFR503Cost (spec NFR-503, SC-511): a snapshot of the performance fixture's shape is at most
// 8 MiB, and reading the baseline and comparing it with a scan adds at most 0.5 seconds.
func TestNFR503Cost(t *testing.T) {
	scan, identities := performanceScan(0)
	state := filepath.Join(t.TempDir(), "state")
	key := "0123456789abcdef"
	store := snapshot.Open(state, key, reportfile.DirHooks{})
	saved, err := store.Save(pairClock, snapshot.Snapshot{Scan: scan, Identities: identities, Scheme: 1, NameList: strings.Repeat("ab", 32)}, report.EscapeHiddenJSON)
	store.Close()
	if err != nil {
		t.Fatal(err)
	}
	info, err := os.Stat(filepath.Join(state, "snapshots", key, saved.Name))
	if err != nil {
		t.Fatal(err)
	}
	t.Logf("%d facts, %d findings, snapshot %d bytes", len(scan.Facts), len(scan.Findings), info.Size())
	if info.Size() > 8<<20 {
		t.Errorf("the snapshot is %d bytes, want at most 8 MiB", info.Size())
	}

	next, nextIdentities := performanceScan(1)
	next.ScannedAt = pairLater
	took := time.Hour
	for range 5 {
		start := time.Now()
		reader := stateAdapter{snapshot.Open(state, key, reportfile.DirHooks{})}
		baseline := reader.Newest(1)
		reader.Close()
		if len(baseline.Entries) != 1 || baseline.Entries[0].Reason != "" {
			t.Fatalf("baseline = %+v", baseline)
		}
		changes := drift.Compare(baseline.Entries[0].Side, drift.Side{Scan: next, Identities: nextIdentities, Scheme: 1, NameList: strings.Repeat("ab", 32)}, facts.ChangeDirections{})
		took = min(took, time.Since(start))
		if changes.Comparable != facts.ComparableYes || len(changes.Changes) == 0 {
			t.Fatalf("the comparison found no change: %+v", changes.Comparable)
		}
	}
	t.Logf("baseline read and comparison: %v", took)
	if limit := raceSlowdown * 500 * time.Millisecond; took > limit {
		t.Errorf("reading the baseline and comparing takes %v, want at most %v", took, limit)
	}
}

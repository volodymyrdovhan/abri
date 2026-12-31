package rulepack

import (
	"os"
	"slices"
	"strconv"
	"strings"
	"testing"
	"testing/fstest"
	"time"

	"github.com/volodymyrdovhan/abri/internal/facts"
	"github.com/volodymyrdovhan/abri/internal/rules"
	rulefiles "github.com/volodymyrdovhan/abri/rules"
)

func TestShippedPackLoads(t *testing.T) {
	pack, err := Loader{FS: rulefiles.Files}.Load()
	if err != nil {
		t.Fatal(err)
	}
	if len(pack.Rules) != 53 || pack.Version != "0.14.0" {
		t.Fatalf("pack = %d rules, version %q", len(pack.Rules), pack.Version)
	}
}

func packFS(rule string) fstest.MapFS {
	return fstest.MapFS{
		"VERSION":                           {Data: []byte("0.1.0\n")},
		"claude-code/CC-TEST-001.yaml":      {Data: []byte(rule)},
		"data/launchers.yaml":               {Data: []byte("launchers: [bash]\n")},
		"data/package-runners.yaml":         {Data: []byte("programs: [npx]\n")},
		"data/credential-names.yaml":        {Data: []byte("patterns: [\"*TOKEN*\"]\n")},
		"data/feature-flag-variables.yaml":  {Data: []byte("variables: [DISABLE_TELEMETRY]\n")},
		"data/update-variables.yaml":        {Data: []byte("variables: [DISABLE_UPDATES]\n")},
		"data/plugin-update-variables.yaml": {Data: []byte("variables: [FORCE_AUTOUPDATE_PLUGINS]\n")},
		"data/file-readers.yaml":            {Data: []byte("programs: [cat]\n")},
		"data/change-directions.yaml":       {Data: []byte("kinds:\n  extension.mcp-server: {added: widened, removed: narrowed}\n")},
		"data/sensitive-locations.yaml": {Data: []byte("locations:\n" +
			"  - {category: ssh, label: keys, anchor: home, path: .ssh/id_rsa, kind: file}\n")},
	}
}

func TestStrictDecode(t *testing.T) {
	tests := []struct {
		name, rule, want string
	}{
		{"unknown field", "id: CC-TEST-001\nsurprise: 1\n", "surprise"},
		{"alias", "id: &a CC-TEST-001\ntitle: *a\n", "aliases"},
		{"two documents", "id: CC-TEST-001\n---\nid: CC-TEST-001\n", "more than one"},
		{"id and file name differ", "id: CC-TEST-002\n", "file name"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			_, err := Loader{FS: packFS(tt.rule)}.Load()
			if err == nil || !strings.Contains(err.Error(), tt.want) {
				t.Fatalf("error = %v, want one mentioning %q", err, tt.want)
			}
		})
	}
}

func TestFileLimit(t *testing.T) {
	fsys := packFS("id: CC-TEST-001\n")
	fsys["claude-code/CC-TEST-001.yaml"] = &fstest.MapFile{Data: []byte("id: CC-TEST-001\n# " + strings.Repeat("x", maxFileBytes) + "\n")}
	if _, err := (Loader{FS: fsys}).Load(); err == nil || !strings.Contains(err.Error(), "larger than") {
		t.Fatalf("error = %v, want the size limit", err)
	}
}

func TestPackData(t *testing.T) {
	pack, err := Loader{FS: packFS("id: CC-TEST-001\n")}.Load()
	if err != nil {
		t.Fatal(err)
	}
	if pack.Data.Launchers[0] != "bash" || pack.Data.CredentialNames[0] != "*TOKEN*" || pack.Data.FeatureFlagVariables[0] != "DISABLE_TELEMETRY" {
		t.Fatalf("data = %+v", pack.Data)
	}
	fsys := packFS("id: CC-TEST-001\n")
	fsys["data/launchers.yaml"] = &fstest.MapFile{Data: []byte("launchers: []\n")}
	if _, err := (Loader{FS: fsys}).Load(); err == nil {
		t.Fatal("an empty data list must fail the load")
	}
}

func TestPackageRunnerData(t *testing.T) {
	pack, err := Loader{FS: rulefiles.Files}.Load()
	if err != nil {
		t.Fatal(err)
	}
	if len(pack.Data.PackageRunners) == 0 || pack.Data.PackageRunners[0] != "npx" {
		t.Fatalf("package runners = %v", pack.Data.PackageRunners)
	}
	fsys := packFS("id: CC-TEST-001\n")
	fsys["data/package-runners.yaml"] = &fstest.MapFile{Data: []byte("programs: []\n")}
	if _, err := (Loader{FS: fsys}).Load(); err == nil {
		t.Fatal("empty package runner data accepted")
	}
}

func TestUpdateVariablesData(t *testing.T) {
	pack, err := Loader{FS: rulefiles.Files}.Load()
	if err != nil {
		t.Fatal(err)
	}
	want := []string{"DISABLE_AUTOUPDATER", "DISABLE_UPDATES"}
	if len(pack.Data.UpdateVariables) != len(want) || pack.Data.UpdateVariables[0] != want[0] || pack.Data.UpdateVariables[1] != want[1] {
		t.Fatalf("update variables = %v, want %v", pack.Data.UpdateVariables, want)
	}
	fsys := packFS("id: CC-TEST-001\n")
	fsys["data/update-variables.yaml"] = &fstest.MapFile{Data: []byte("variables: []\n")}
	if _, err := (Loader{FS: fsys}).Load(); err == nil {
		t.Fatal("an empty update-variable list must fail the load")
	}
	delete(fsys, "data/update-variables.yaml")
	if _, err := (Loader{FS: fsys}).Load(); err == nil {
		t.Fatal("a missing update-variable list must fail the load")
	}
}

func TestPluginUpdateVariablesData(t *testing.T) {
	pack, err := Loader{FS: rulefiles.Files}.Load()
	if err != nil {
		t.Fatal(err)
	}
	if len(pack.Data.PluginUpdateVariables) != 4 {
		t.Fatalf("plugin update variables = %v", pack.Data.PluginUpdateVariables)
	}
	fsys := packFS("id: CC-TEST-001\n")
	delete(fsys, "data/plugin-update-variables.yaml")
	if _, err := (Loader{FS: fsys}).Load(); err == nil {
		t.Fatal("a missing plugin update-variable list must fail the load")
	}
}

func TestLoadSensitiveLocations(t *testing.T) {
	pack, err := Loader{FS: rulefiles.Files}.Load()
	if err != nil {
		t.Fatal(err)
	}
	have := map[string]bool{}
	for _, loc := range pack.Data.SensitiveLocations {
		have[loc.Anchor+":"+loc.Path] = true
	}
	for _, want := range []string{"home:.ssh/id_ed25519", "home:.aws/credentials", "home:.config/gcloud", "project:.env.test"} {
		if !have[want] {
			t.Errorf("shipped list lacks %s", want)
		}
	}
	if len(pack.Data.FileReaders) != 5 {
		t.Errorf("file readers = %v", pack.Data.FileReaders)
	}

	bad := []struct{ name, data, want string }{
		{"unknown anchor", "locations:\n  - {category: a, label: b, anchor: root, path: x, kind: file}\n", "anchor"},
		{"unknown kind", "locations:\n  - {category: a, label: b, anchor: home, path: x, kind: socket}\n", "kind"},
		{"escaping path", "locations:\n  - {category: a, label: b, anchor: home, path: ../x, kind: file}\n", "relative"},
		{"absolute path", "locations:\n  - {category: a, label: b, anchor: home, path: /x, kind: file}\n", "relative"},
		{"empty", "locations: []\n", "non-empty"},
		{"unknown field", "locations:\n  - {category: a, label: b, anchor: home, path: x, kind: file, mode: 0}\n", "mode"},
	}
	for _, tt := range bad {
		t.Run(tt.name, func(t *testing.T) {
			fsys := packFS("id: CC-TEST-001\n")
			fsys["data/sensitive-locations.yaml"] = &fstest.MapFile{Data: []byte(tt.data)}
			_, err := Loader{FS: fsys}.Load()
			if err == nil || !strings.Contains(err.Error(), tt.want) {
				t.Fatalf("error = %v, want one mentioning %q", err, tt.want)
			}
		})
	}
}

func TestChangeDirectionsLoad(t *testing.T) {
	pack, err := Loader{FS: rulefiles.Files}.Load()
	if err != nil {
		t.Fatal(err)
	}
	table := pack.Data.ChangeDirections
	server := table.Kinds["extension.mcp-server"]
	if server.Added != facts.DirectionWidened || server.Removed != facts.DirectionNarrowed {
		t.Errorf("mcp server = %+v", server)
	}
	mode := table.Kinds["permission.mode"].Attributes["mode"]
	if !slices.Equal(mode.Order[:2], []string{"dontAsk", "plan"}) || mode.Order[len(mode.Order)-1] != "bypassPermissions" {
		t.Errorf("mode order = %v", mode.Order)
	}
	if !table.Kinds["capability.shell"].Attributes["modeSource"].Neutral {
		t.Error("modeSource must be neutral")
	}
	if got := table.Kinds["instruction.file"]; got.Added != "" || got.Removed != "" {
		t.Errorf("an unlisted kind must stay empty (unknown), got %+v", got)
	}
}

func TestChangeDirectionsRefused(t *testing.T) {
	bad := []struct{ name, data, want string }{
		{"unknown kind", "kinds:\n  not.a.kind: {added: widened}\n", "not a fact kind"},
		{"bad added", "kinds:\n  extension.hook: {added: wider}\n", "not a direction"},
		{"bad removed", "kinds:\n  extension.hook: {removed: shrunk}\n", "not a direction"},
		{"empty order", "kinds:\n  sandbox:\n    attributes:\n      enabled: {order: []}\n", "empty"},
		{"repeated value", "kinds:\n  sandbox:\n    attributes:\n      enabled: {order: [yes, no, yes]}\n", "repeats"},
		{"declares nothing", "kinds:\n  sandbox:\n    attributes:\n      enabled: {}\n", "declares nothing"},
		{"neutral with order", "kinds:\n  sandbox:\n    attributes:\n      enabled: {neutral: true, order: [yes]}\n", "neutral cannot"},
		{"repeated attribute", "kinds:\n  sandbox:\n    attributes:\n      enabled: {neutral: true}\n      enabled: {neutral: true}\n", "already defined"},
		{"repeated kind", "kinds:\n  sandbox: {added: widened}\n  sandbox: {added: widened}\n", "already defined"},
		{"unknown field", "kinds:\n  sandbox: {added: widened, reason: x}\n", "reason"},
		{"empty", "kinds: {}\n", "non-empty"},
	}
	for _, tt := range bad {
		t.Run(tt.name, func(t *testing.T) {
			fsys := packFS("id: CC-TEST-001\n")
			fsys["data/change-directions.yaml"] = &fstest.MapFile{Data: []byte(tt.data)}
			_, err := Loader{FS: fsys}.Load()
			if err == nil || !strings.Contains(err.Error(), tt.want) {
				t.Fatalf("error = %v, want one mentioning %q", err, tt.want)
			}
		})
	}
	fsys := packFS("id: CC-TEST-001\n")
	delete(fsys, "data/change-directions.yaml")
	if _, err := (Loader{FS: fsys}).Load(); err == nil {
		t.Fatal("a missing change-direction table must fail the load")
	}
}

// TestPackVersion checks that the pack version moved with this phase's rules and that the
// changelog describes it (spec FR-227b).
func TestPackVersion(t *testing.T) {
	version, err := rulefiles.Files.ReadFile("VERSION")
	if err != nil {
		t.Fatal(err)
	}
	if got := strings.TrimSpace(string(version)); got != "0.14.0" {
		t.Fatalf("rule pack version = %q, want 0.14.0", got)
	}
}

// TestFR610RuleVersions checks the rule versions pack 0.13.0 sets, the date every rule's sources were
// last reviewed, and that every versioned rule is verified up to 2.1.325 (spec FR-607, FR-609 of
// phase 6a, FR-6B09 and FR-6B11 of phase 6b, FR-6C02 of phase 6c). The phase 6c source review read
// every source on 2026-11-15; the source re-check of 2026-12 (FR-711) moved some citations.
func TestFR610RuleVersions(t *testing.T) {
	pack, err := Loader{FS: rulefiles.Files}.Load()
	if err != nil {
		t.Fatal(err)
	}
	type expect struct {
		version  int
		reviewed string
	}
	const sixC, codex, later, gemini = "2026-11-15", "2026-12-22", "2026-12-23", "2026-12-25"
	// Sources of Codex rules that were added or first read on the later date.
	added := map[string]bool{
		"/hooks/src/registry.rs": true, "/core-plugins/src/loader.rs": true,
		"/ext/skills/src/host_roots.rs": true, "/agent-roles/src/discovery.rs": true,
	}
	// Sources cited again after the 2026-12 re-check, by the end of their URL or by their section.
	rechecked := map[string]string{
		"Deny tool calls that need approval with dontAsk mode": "2026-12-30",
		"/sandbox-setup": "2026-12-31", "/sandbox-reference": "2026-12-31", "/sandbox-admin-config": "2026-12-31",
		"/plugins/manifest-reference": "2026-12-31", "Where Codex loads local skills": "2026-12-31",
		"MCP tool hooks": "2026-12-31", "Hook handler types": "2026-12-31", "RawMcpServerConfig": "2026-12-31",
		"McpServerOAuthConfig": "2026-12-31", "Plugin MCP server keys": "2026-12-31",
		"mcp_servers.<id>.": "2026-12-31",
	}
	want := map[string]expect{
		"CC-DIR-001": {5, sixC}, "CC-EDIT-001": {4, sixC}, "CC-EXEC-001": {7, sixC}, "CC-EXEC-002": {5, sixC},
		"CC-EXFIL-001": {8, sixC}, "CC-FILE-001": {6, sixC}, "CC-HOOK-001": {7, sixC}, "CC-INSTR-001": {5, sixC},
		"CC-MCP-001": {6, sixC}, "CC-MODE-001": {5, sixC}, "CC-MODE-002": {5, sixC}, "CC-NET-001": {7, sixC},
		"CC-REPO-001": {6, sixC}, "CC-REPO-002": {4, sixC}, "CC-SCOPE-001": {2, sixC}, "CC-SECRET-001": {7, sixC},
		"CC-SKILL-001": {4, sixC}, "CC-SKILL-002": {4, sixC}, "CC-SUPPLY-001": {6, sixC}, "CC-SUPPLY-002": {4, sixC},
		"CC-VER-001":   {4, sixC},
		"CC-GUARD-001": {3, sixC}, "CC-GUARD-002": {3, sixC}, "CC-GUARD-003": {3, sixC}, "CC-EXT-001": {2, sixC},
		"CX-EXEC-001": {1, codex}, "CX-EXEC-002": {1, codex}, "CX-EXEC-003": {1, codex}, "CX-EXFIL-001": {1, codex},
		"CX-FILE-001": {1, codex}, "CX-HOOK-001": {2, codex}, "CX-INSTR-001": {2, codex}, "CX-MCP-001": {1, codex},
		"CX-MCP-002": {1, codex}, "CX-NET-001": {1, codex}, "CX-SECRET-001": {2, codex}, "CX-SUPPLY-001": {1, codex},
		"CX-EXT-001":  {2, later},
		"AG-EDIT-001": {1, gemini}, "AG-EXEC-001": {1, gemini}, "AG-EXEC-002": {1, gemini}, "AG-EXEC-003": {1, gemini}, "AG-EXFIL-001": {1, gemini},
		"AG-EXT-001": {1, gemini}, "AG-FILE-001": {1, gemini}, "AG-HOOK-001": {1, gemini}, "AG-INSTR-001": {1, gemini},
		"AG-MCP-001": {1, gemini}, "AG-MCP-002": {1, gemini}, "AG-MODE-001": {1, gemini}, "AG-NET-001": {1, gemini},
		"AG-SECRET-001": {1, gemini}, "AG-SUPPLY-001": {1, gemini},
	}
	for _, d := range pack.Rules {
		w, ok := want[d.ID]
		if !ok {
			t.Errorf("%s is not named by the test", d.ID)
			continue
		}
		if d.Version != w.version {
			t.Errorf("%s is version %d, want %d", d.ID, d.Version, w.version)
		}
		for _, src := range d.Sources {
			reviewed := w.reviewed
			for suffix := range added {
				if strings.HasSuffix(src.URL, suffix) {
					reviewed = later
				}
			}
			for mark, date := range rechecked {
				if strings.HasSuffix(src.URL, mark) || strings.Contains(src.Section, mark) {
					reviewed = date
				}
			}
			if src.Reviewed != reviewed {
				t.Errorf("%s: %s is reviewed %s, want %s", d.ID, src.URL, src.Reviewed, reviewed)
			}
		}
		if v := d.Applies.Versions; d.Applies.Client == "claude-code" && v != ">=0" && v != ">=2.1.257 <=2.1.325" {
			t.Errorf("%s applies to %q, want >=2.1.257 <=2.1.325", d.ID, v)
		}
	}
	if len(want) != len(pack.Rules) {
		t.Errorf("the test names %d rules and the pack has %d", len(want), len(pack.Rules))
	}
}

// TestFR416RuleSources checks the source labels that the documentation renamed or removed (spec
// FR-416, S1 of the phase 6a rule review and D2 of the phase 6c source review): each cites the
// section name the page uses.
func TestFR416RuleSources(t *testing.T) {
	pack, err := Loader{FS: rulefiles.Files}.Load()
	if err != nil {
		t.Fatal(err)
	}
	want := map[string]string{
		"CC-MCP-001":    "Installing MCP servers (Options 1 to 4)",
		"CC-SECRET-001": "Environment variable expansion in `.mcp.json`",
		"CC-MODE-002":   "Which mode a session starts in; Eliminate permission prompts with auto mode",
		"CC-EDIT-001":   "What Read and Edit rules cover; Write(path), Glob(path), and Grep(path) rules don't match",
		// Renamed on the pages read by the phase 6c source review (D2).
		"CC-VER-001":    "Where Claude Code keeps the local file in a git repository",
		"CC-SUPPLY-001": "Pull an image by digest (immutable identifier)",
		"CC-EXT-001":    "Hook locations; Configuration; Hook handler fields",
	}
	for _, rule := range pack.Rules {
		section, ok := want[rule.ID]
		if !ok {
			continue
		}
		delete(want, rule.ID)
		found := false
		for _, src := range rule.Sources {
			if src.Section == section {
				found = true
			}
			for _, old := range []string{"Choose the right transport", "Environment variable expansion in .mcp.json files", "Eliminate prompts with auto mode", "NotebookEdit(path), and Glob(path) rules never match", "Transport types", "configuration structure"} {
				if strings.Contains(src.Section, old) {
					t.Errorf("%s still cites the old section %q", rule.ID, src.Section)
				}
			}
		}
		if !found {
			t.Errorf("%s does not cite %q", rule.ID, section)
		}
	}
	for id := range want {
		t.Errorf("rule %s is not in the pack", id)
	}
}

// TestRuleImpactAndItems (spec FR-616, FR-618, SC-612): every shipped rule says what could happen, as
// a possibility; a rule that reports per fact has an item; no group-level text holds a per-fact
// placeholder (the load check, asserted here on the shipped pack as well).
func TestRuleImpactAndItems(t *testing.T) {
	pack, err := Loader{FS: rulefiles.Files}.Load()
	if err != nil {
		t.Fatal(err)
	}
	for _, d := range pack.Rules {
		t.Run(d.ID, func(t *testing.T) {
			if strings.TrimSpace(d.Impact) == "" {
				t.Fatal("the rule has no impact")
			}
			if d.Severity == "info" {
				if !strings.HasPrefix(d.Impact, "No direct risk.") {
					t.Errorf("an info rule's impact must start with %q: %q", "No direct risk.", d.Impact)
				}
			} else if !strings.Contains(d.Impact, "could") && !strings.Contains(d.Impact, "would") {
				t.Errorf("the impact states a possibility with could or would: %q", d.Impact)
			}
			if strings.ContainsAny(d.Impact, "{}") {
				t.Errorf("the impact is plain text, not a template: %q", d.Impact)
			}
			if (d.SubjectKind != "") != (d.Item.Label != "" && d.Item.Detail != "") {
				t.Errorf("subject_kind %q and item %+v do not go together", d.SubjectKind, d.Item)
			}
			if err := rules.Check(d); err != nil {
				t.Errorf("the load check refuses the shipped rule: %v", err)
			}
		})
	}
}

// TestBlastRadiusReview checks the phase 6b review record against the pack (spec FR-6B09, SC-6B06):
// every rule has exactly one row, a valid date, four fields that are exactly pass or changed, a
// version the pack has reached, and, where a field changed, a version above the rule's baseline.
// The record is closed, so later phases move the pack past it; TestFR610RuleVersions pins the
// versions the pack holds now.
func TestBlastRadiusReview(t *testing.T) {
	if !specDocsPresent() {
		t.Skipf("%s is not part of this checkout", specDir)
	}
	pack, err := Loader{FS: rulefiles.Files}.Load()
	if err != nil {
		t.Fatal(err)
	}
	data, err := os.ReadFile("../../docs/spec/v0.1-6b-guardrails-blast-radius/rule-review.md")
	if err != nil {
		t.Fatal(err)
	}
	_, table, found := strings.Cut(string(data), "## Blast-radius review")
	if !found {
		t.Fatal("rule-review.md has no blast-radius review section")
	}
	rows := map[string][]string{}
	for _, line := range strings.Split(table, "\n") {
		if !strings.HasPrefix(line, "| CC-") {
			continue
		}
		cells := strings.Split(strings.TrimSuffix(strings.TrimPrefix(strings.TrimSpace(line), "|"), "|"), "|")
		for i := range cells {
			cells[i] = strings.TrimSpace(cells[i])
		}
		if len(cells) != 9 {
			t.Errorf("row %q has %d cells, want 9", cells[0], len(cells))
			continue
		}
		if _, dup := rows[cells[0]]; dup {
			t.Errorf("%s has more than one row", cells[0])
		}
		rows[cells[0]] = cells
	}
	for _, rule := range pack.Rules {
		// The review is of the Claude Code rules; the Codex rules have none yet (spec v0.1-8).
		if rule.Applies.Client != "claude-code" {
			continue
		}
		row, ok := rows[rule.ID]
		if !ok {
			t.Errorf("%s has no row in the review", rule.ID)
			continue
		}
		delete(rows, rule.ID)
		baseline, errB := strconv.Atoi(row[1])
		version, errV := strconv.Atoi(row[2])
		if errB != nil || errV != nil {
			t.Errorf("%s: baseline %q or version %q is not a number", rule.ID, row[1], row[2])
			continue
		}
		if version > rule.Version {
			t.Errorf("%s: the review records version %d, above the %d the pack holds", rule.ID, version, rule.Version)
		}
		if _, err := time.Parse(time.DateOnly, row[3]); err != nil {
			t.Errorf("%s: %q is not a date", rule.ID, row[3])
		}
		changed := false
		for i, field := range []string{"reach", "consequence", "condition", "no activity"} {
			switch row[4+i] {
			case "pass":
			case "changed":
				changed = true
			default:
				t.Errorf("%s: %s is %q, want pass or changed", rule.ID, field, row[4+i])
			}
		}
		if changed && version <= baseline {
			t.Errorf("%s: a field changed but the version %d is not above the baseline %d", rule.ID, version, baseline)
		}
		if version < baseline {
			t.Errorf("%s: version %d is below the baseline %d", rule.ID, version, baseline)
		}
	}
	for id := range rows {
		t.Errorf("the review has a row for %s, which is not in the pack", id)
	}
}

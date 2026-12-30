package app_test

import (
	"encoding/json"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/volodymyrdovhan/abri/internal/facts"
	"github.com/volodymyrdovhan/abri/internal/safefs"
)

// pluginFactsOf returns a fixture's plugin facts by subject name (the plugin id after the last
// colon), over every context, as one list per name.
func pluginFactsOf(run fixtureRun, kind string) map[string][]facts.Fact {
	out := map[string][]facts.Fact{}
	for _, f := range run.scan.Facts {
		if f.Kind != kind {
			continue
		}
		name := f.Subject[strings.LastIndex(f.Subject, ":")+1:]
		out[name] = append(out[name], f)
	}
	return out
}

// TestFR3B01Inventory checks each plugin fixture's outcome for the plugin it names: whether it
// applies, how it is enabled, whether its installation was found and why a result is unknown.
func TestFR3B01FixtureInventory(t *testing.T) {
	tests := []struct {
		fixture, plugin, applies, enabled, installed, reason string
		project                                              string
	}{
		{"plugin-inventory-user", "tool@market", "yes", "yes", "recorded", "", ""},
		{"plugin-disabled", "tool@market", "no", "no", "recorded", "", ""},
		{"plugin-not-enabled", "tool@market", "no", "not-set", "recorded", "", ""},
		{"plugin-missing-install", "tool@market", "unknown", "yes", "missing", "plugin-not-installed", ""},
		{"plugin-outside-root", "tool@market", "unknown", "yes", "unknown", "outside-scope", ""},
		{"plugin-malformed-records", "tool@market", "unknown", "yes", "unknown", "malformed", ""},
		{"plugin-managed-disable", "tool@market", "no", "no", "recorded", "", ""},
		{"plugin-managed-enable", "tool@market", "yes", "yes", "recorded", "", ""},
		{"plugin-declared-only", "ghost@market", "unknown", "yes", "not-recorded", "plugin-not-installed", ""},
		{"plugin-project-trusted", "tool@market", "yes", "yes", "recorded", "", "~/projects/app"},
		{"plugin-project-untrusted", "tool@market", "no", "not-set", "recorded", "", "~/projects/app"},
		{"plugin-project-trust-unknown", "tool@market", "unknown", "unknown", "recorded", "state-file-not-found", "~/projects/app"},
	}
	for _, tt := range tests {
		t.Run(tt.fixture, func(t *testing.T) {
			run := runFixture(t, tt.fixture)
			found := false
			for _, f := range pluginFactsOf(run, facts.KindPlugin)[tt.plugin] {
				ctx := contextOf(run, f.Context)
				if ctx.Project != tt.project || (tt.project != "" && ctx.Session != facts.SessionInteractive) {
					continue
				}
				found = true
				got := [4]any{f.Attrs["applies"], f.Attrs["enabled"], f.Attrs["installed"], f.Attrs["reason"]}
				want := [4]any{tt.applies, tt.enabled, tt.installed, nilIfEmpty(tt.reason)}
				if got != want {
					t.Errorf("%s: applies/enabled/installed/reason = %v, want %v", ctx.Describe(), got, want)
				}
				if (tt.applies == "unknown") != (f.Evidence.State == facts.EvidenceUnknown) {
					t.Errorf("%s: evidence %s for applies %s", ctx.Describe(), f.Evidence.State, tt.applies)
				}
				if len(f.Evidence.Sources) == 0 {
					t.Errorf("%s: no source", ctx.Describe())
				}
			}
			if !found {
				t.Errorf("no fact for %s in %q", tt.plugin, tt.project)
			}
		})
	}
}

func nilIfEmpty(s string) any {
	if s == "" {
		return nil
	}
	return s
}

func contextOf(run fixtureRun, id string) facts.Context {
	for _, c := range run.scan.Contexts {
		if c.ID == id {
			return c
		}
	}
	return facts.Context{}
}

// TestFR3B02OverrideFixtures checks that a plugin cache override, wherever it is observed, makes
// Abri open nothing under the plugin root and report the recorded inventory unknown (spec FR-3B02).
func TestFR3B02OverrideFixtures(t *testing.T) {
	for _, name := range []string{
		"plugin-override-env", "plugin-override-env-empty", "plugin-override-user-settings",
		"plugin-override-project-trusted", "plugin-override-project-untrusted", "plugin-override-project-trust-unknown",
	} {
		t.Run(name, func(t *testing.T) {
			run := runFixture(t, name)
			plugins := filepath.Join(run.root, "user", ".claude", "plugins")
			for _, a := range run.accesses {
				if within(plugins, a.path) || strings.Contains(a.path, "cache") && strings.Contains(a.path, "decoy") {
					t.Errorf("%s %s: an override must leave the default root unopened", a.op, a.path)
				}
			}
			got := pluginFactsOf(run, facts.KindPlugin)["tool@market"]
			if len(got) == 0 {
				t.Fatal("no declared plugin fact")
			}
			for _, f := range got {
				if f.Attrs["applies"] != "unknown" || f.Attrs["reason"] != "plugin-cache-override" || f.Evidence.State != facts.EvidenceUnknown {
					t.Errorf("%s: %+v", f.Context, f.Attrs)
				}
			}
			for _, f := range pluginFactsOf(run, facts.KindMarketplace)[""] {
				if f.Attrs["reason"] != "plugin-cache-override" {
					t.Errorf("marketplace records: %+v", f.Attrs)
				}
			}
			if strings.Contains(run.output, "decoy") {
				t.Error("the override value reached the report")
			}
		})
	}
}

// TestFR3B01UnselectedProjectContributesOnlyItsPath checks the record of a project that was not
// named: its protected path is listed, its installation was never touched (any access to a path
// named decoy fails TestOpenedFiles) and none of its details are reported.
func TestFR3B01UnselectedProjectContributesOnlyItsPath(t *testing.T) {
	run := runFixture(t, "plugin-unselected-project")
	if n := len(pluginFactsOf(run, facts.KindPlugin)); n != 0 {
		t.Errorf("%d plugin facts, want none: the record names an unselected project", n)
	}
	listed := false
	for _, f := range run.scan.Facts {
		if f.Kind == facts.KindProjectUnassessed && f.Attrs["path"] == "~/projects/decoy-unselected" {
			listed = true
		}
	}
	if !listed {
		t.Error("the unselected project's path is not listed")
	}
	for _, a := range run.accesses {
		if strings.Contains(a.path, "decoy-unselected") {
			t.Errorf("%s %s", a.op, a.path)
		}
	}
}

// pluginCanaries are the values planted in the identity fixture.
var pluginCanaries = []string{
	"0123456789abcdef0123456789abcdef01234567", "fedcba9876543210fedcba9876543210fedcba98", "secretpass",
}

func windows(s string, n int) []string {
	var out []string
	for i := 0; i+n <= len(s); i++ {
		out = append(out, s[i:i+n])
	}
	return out
}

// scanText is everything an ordinary consumer sees of a scan: its JSON, the terminal report and
// the diagnostics. The access log belongs to the test and is not part of it.
func scanText(t *testing.T, run fixtureRun) string {
	t.Helper()
	data, err := json.Marshal(run.scan)
	if err != nil {
		t.Fatal(err)
	}
	// The fixture's temporary directory differs between runs, as in the goldens.
	return strings.ReplaceAll(string(data)+"\n"+run.output+"\n"+run.stderr, run.root, "{fixture}")
}

// TestSC3B05Canaries plants hash-shaped values and a credential in every descriptor of a plugin
// record and checks that no whole value, and no substring of eight or more characters of a hash,
// reaches the scan data, the terminal or the diagnostics (spec SC-3B05).
func TestSC3B05Canaries(t *testing.T) {
	run := runFixture(t, "plugin-canary-identity")
	text := scanText(t, run)
	for _, canary := range pluginCanaries {
		if strings.Contains(text, canary) {
			t.Errorf("%s reached the output", canary)
		}
	}
	for _, canary := range pluginCanaries[:2] {
		for _, w := range windows(canary, 8) {
			if strings.Contains(text, w) {
				t.Errorf("the substring %s of a protected value reached the output", w)
			}
		}
	}
	if !strings.Contains(text, "<identity>") {
		t.Error("the constant placeholder is not used")
	}
	ids := map[string]string{}
	for _, f := range run.scan.Facts {
		if other, ok := ids[f.ID]; ok {
			t.Errorf("fact id %s shared by %s and %s", f.ID, other, f.Subject)
		}
		ids[f.ID] = f.Subject
	}
	sources := map[string]bool{}
	for _, s := range run.scan.Sources {
		if sources[s.ID] {
			t.Errorf("source id %s is not unique", s.ID)
		}
		sources[s.ID] = true
	}
	findings := map[string]bool{}
	for _, f := range run.scan.Findings {
		if findings[f.ID] {
			t.Errorf("finding id %s is not unique", f.ID)
		}
		findings[f.ID] = true
	}
	if n := len(pluginFactsOf(run, facts.KindPlugin)); n == 0 {
		t.Error("the fixture produced no plugin facts")
	}
}

// TestSC3B05CredentialOnlyChange changes only a credential literal and expects identical facts,
// findings and report.
func TestSC3B05CredentialOnlyChange(t *testing.T) {
	change := func(root string) {
		path := filepath.Join(root, "user", ".claude", "plugins", "known_marketplaces.json")
		data, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, []byte(strings.ReplaceAll(string(data), "secretpass", "anotherpass9")), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	a, b := runFixture(t, "plugin-canary-identity"), runFixtureWith(t, "plugin-canary-identity", change)
	if scanText(t, a) != scanText(t, b) {
		t.Error("a credential literal changed the reduced facts or the report")
	}
	if strings.Contains(scanText(t, b), "anotherpass9") {
		t.Error("the changed credential reached the output")
	}
}

// TestSC3B06RepeatedScansAreIdentical scans each plugin fixture twice and compares everything.
func TestSC3B06RepeatedScansAreIdentical(t *testing.T) {
	for _, name := range fixtureNames(t) {
		if !strings.HasPrefix(name, "plugin-") {
			continue
		}
		first, second := scanText(t, runFixture(t, name)), scanText(t, runFixture(t, name))
		if first != second {
			t.Errorf("%s: two scans of unchanged files differ", name)
		}
	}
}

// outcomeOf summarises a rule's findings in a scan: a finding in any context, else an unknown in any
// context, else none.
func outcomeOf(run fixtureRun, rule string) string {
	out := "none"
	for _, f := range run.scan.Findings {
		if f.Rule.ID != rule {
			continue
		}
		if f.Outcome == facts.OutcomeFinding {
			return "finding"
		}
		out = "unknown"
	}
	return out
}

// TestFR3B09RuleMatrix checks the positive, negative and unknown fixture of every rule a plugin
// input reaches, and that a plugin input never reaches CC-REPO-002.
func TestFR3B09RuleMatrix(t *testing.T) {
	tests := []struct{ fixture, rule, want string }{
		{"plugin-repo-untrusted", "CC-REPO-001", "none"},
		{"plugin-repo-trust-unknown", "CC-REPO-001", "unknown"},
		{"plugin-mcp-not-project-auto", "CC-REPO-002", "none"},
		{"plugin-mcp-approval-unknown", "CC-REPO-002", "none"},
		{"plugin-runner-mutable", "CC-SUPPLY-001", "finding"},
		{"plugin-runner-pinned", "CC-SUPPLY-001", "none"},
		{"plugin-runner-unknown", "CC-SUPPLY-001", "unknown"},
		{"plugin-secret-literal", "CC-SECRET-001", "finding"},
		{"plugin-secret-reference", "CC-SECRET-001", "none"},
		{"plugin-secret-malformed", "CC-SECRET-001", "unknown"},
		{"plugin-secret-sensitive-stored", "CC-SECRET-001", "finding"},
		{"plugin-secret-sensitive-absent", "CC-SECRET-001", "none"},
		{"plugin-mcp-http", "CC-MCP-001", "finding"},
		{"plugin-mcp-https", "CC-MCP-001", "none"},
		{"plugin-mcp-endpoint-unknown", "CC-MCP-001", "unknown"},
		{"plugin-hook-http", "CC-HOOK-001", "finding"},
		{"plugin-hook-disabled", "CC-HOOK-001", "none"},
		{"plugin-hook-route-unknown", "CC-HOOK-001", "unknown"},
		{"plugin-net-shell-open", "CC-NET-001", "finding"},
		{"plugin-net-fixed-only", "CC-NET-001", "none"},
		{"plugin-net-shell-unknown", "CC-NET-001", "unknown"},
		{"plugin-exfil-pre-input", "CC-EXFIL-001", "finding"},
		{"plugin-exfil-no-reach", "CC-EXFIL-001", "none"},
		{"plugin-exfil-matcher-unknown", "CC-EXFIL-001", "unknown"},
	}
	for _, tt := range tests {
		t.Run(tt.fixture, func(t *testing.T) {
			run := runFixture(t, tt.fixture)
			if got := outcomeOf(run, tt.rule); got != tt.want {
				t.Errorf("%s: %s, want %s", tt.rule, got, tt.want)
			}
			for _, f := range run.scan.Findings {
				if f.Rule.ID == "CC-REPO-002" {
					t.Errorf("a plugin input reached CC-REPO-002: %+v", f.Sources)
				}
			}
		})
	}
}

// TestFR3B09ProjectPluginApprovalLimitation checks the limitation a project plugin's servers carry.
func TestFR3B09ProjectPluginApprovalLimitation(t *testing.T) {
	run := runFixture(t, "plugin-mcp-approval-unknown")
	if !strings.Contains(run.output, "need approval one by one") {
		t.Errorf("the per-server approval limitation is not stated:\n%s", run.output)
	}
	if strings.Contains(runFixture(t, "plugin-mcp-https").output, "need approval one by one") {
		t.Error("the limitation applies only to project plugins")
	}
}

func hookApplies(run fixtureRun) map[string]bool {
	out := map[string]bool{}
	for _, f := range run.scan.Facts {
		if f.Kind == facts.KindHook {
			out[f.Attrs["applies"].(string)] = true
		}
	}
	return out
}

// TestFR3B03PolicyMatrix checks the managed policy fixtures by what they do to a plugin's hook.
func TestFR3B03PolicyMatrix(t *testing.T) {
	tests := []struct{ fixture, want string }{
		{"plugin-managed-hook-exempt", "yes"},
		{"plugin-user-hook-blocked", "no"},
		{"plugin-managed-hook-unknown", "unknown"},
		{"plugin-marketplace-allowlist-blocked", "unknown"},
		{"plugin-marketplace-blocklist-blocked", "unknown"},
	}
	for _, tt := range tests {
		t.Run(tt.fixture, func(t *testing.T) {
			got := hookApplies(runFixture(t, tt.fixture))
			if len(got) != 1 || !got[tt.want] {
				t.Errorf("hook applies %v, want only %s", got, tt.want)
			}
		})
	}
}

// TestFR3B04LockedCustomisation checks plugin-locked-customisation-3a: the user's hook becomes
// unknown under an observed strictPluginOnlyCustomization and the managed one keeps its result.
func TestFR3B04LockedCustomisation(t *testing.T) {
	run := runFixture(t, "plugin-locked-customisation-3a")
	bySource := map[string]map[string]bool{}
	for _, f := range run.scan.Facts {
		if f.Kind != facts.KindHook {
			continue
		}
		scope := f.Attrs["scope"].(string)
		if bySource[scope] == nil {
			bySource[scope] = map[string]bool{}
		}
		bySource[scope][f.Attrs["applies"].(string)] = true
	}
	if got := bySource["user"]; len(got) != 1 || !got["unknown"] {
		t.Errorf("user hooks %v, want unknown", got)
	}
	if got := bySource["managed"]; len(got) != 1 || !got["yes"] {
		t.Errorf("managed hooks %v, want yes", got)
	}
	if got := bySource["plugin"]; len(got) != 1 || !got["yes"] {
		t.Errorf("plugin hooks %v, want yes", got)
	}
}

// TestFR3B04EndpointDeduplication checks plugin-mcp-endpoint-deduplicate: a plugin stdio server
// with the manual server's command is not an additional one; a remote server with the same
// authority as another is unknown because the stored endpoint has no path.
func TestFR3B04EndpointDeduplication(t *testing.T) {
	run := runFixture(t, "plugin-mcp-endpoint-deduplicate")
	got := map[string]map[string]bool{}
	for _, f := range run.scan.Facts {
		if f.Kind == facts.KindMCPServer && f.Attrs["scope"] == "plugin" {
			name := f.Attrs["name"].(string)
			if got[name] == nil {
				got[name] = map[string]bool{}
			}
			got[name][f.Attrs["applies"].(string)] = true
		}
	}
	if g := got["plugin:tool:local"]; len(g) != 1 || !g["no"] {
		t.Errorf("the duplicate stdio server: %v, want no", g)
	}
	if g := got["plugin:tool:remote"]; len(g) != 1 || !g["unknown"] {
		t.Errorf("the same-authority remote server: %v, want unknown", g)
	}
}

// factsOfKind lists the facts of a kind in a scan, in order.
func factsOfKind(run fixtureRun, kind string) []facts.Fact {
	var out []facts.Fact
	for _, f := range run.scan.Facts {
		if f.Kind == kind {
			out = append(out, f)
		}
	}
	return out
}

// TestFR3B07UpdateMatrix checks every update fixture of the spec at client 2.1.292: the plugin's
// update result and reason, the deciding source, and CC-SUPPLY-002 (spec FR-3B07).
func TestFR3B07UpdateMatrix(t *testing.T) {
	tests := []struct{ fixture, result, reason, rule string }{
		{"supply-plugin-auto", "yes", "", "finding"},
		{"supply-plugin-off", "no", "", "none"},
		{"supply-plugin-third-party-default", "no", "", "none"},
		{"supply-plugin-global-disable", "unknown", "plugin-update-unproven", "unknown"},
		{"supply-plugin-force-override", "unknown", "plugin-update-unproven", "unknown"},
		{"supply-plugin-settings-over-record", "unknown", "plugin-update-unproven", "unknown"},
		{"supply-plugin-spoofed-official", "unknown", "marketplace-origin-unknown", "unknown"},
		{"supply-plugin-spoofed-third-party", "no", "", "none"},
		{"supply-plugin-exception-unknown", "unknown", "plugin-update-unproven", "unknown"},
		{"supply-plugin-project-env-limitation", "yes", "", "finding"},
		{"supply-plugin-client-unknown", "unknown", "version-unknown", "unknown"},
		{"plugin-disabled", "no", "", "none"},
	}
	for _, tt := range tests {
		t.Run(tt.fixture, func(t *testing.T) {
			run := runFixture(t, tt.fixture)
			updates := factsOfKind(run, facts.KindPluginUpdate)
			if len(updates) == 0 {
				t.Fatal("no update fact")
			}
			for _, f := range updates {
				if f.Attrs["result"] != tt.result || f.Attrs["reason"] != nilIfEmpty(tt.reason) {
					t.Errorf("%s: result %v (%v), want %s (%s)", f.Context, f.Attrs["result"], f.Attrs["reason"], tt.result, tt.reason)
				}
				if (tt.result == "unknown") != (f.Evidence.State == facts.EvidenceUnknown) {
					t.Errorf("evidence %s for result %s", f.Evidence.State, tt.result)
				}
				if tt.result != "no" || tt.fixture != "plugin-disabled" {
					if f.Attrs["basis"] == "" {
						t.Errorf("no deciding basis: %+v", f.Attrs)
					}
				}
			}
			if got := outcomeOf(run, "CC-SUPPLY-002"); got != tt.rule {
				t.Errorf("CC-SUPPLY-002: %s, want %s", got, tt.rule)
			}
		})
	}
	t.Run("deciding sources are cited", func(t *testing.T) {
		auto := factsOfKind(runFixture(t, "supply-plugin-auto"), facts.KindPluginUpdate)[0]
		if !hasKeyPrefix(auto, "claude-plugins-official") {
			t.Errorf("the marketplace record must decide: %+v", auto.Evidence.Sources)
		}
		over := factsOfKind(runFixture(t, "supply-plugin-settings-over-record"), facts.KindPluginUpdate)[0]
		if !hasKeyPrefix(over, "extraKnownMarketplaces") {
			t.Errorf("the settings declaration must be cited: %+v", over.Evidence.Sources)
		}
		force := factsOfKind(runFixture(t, "supply-plugin-force-override"), facts.KindPluginUpdate)[0]
		if !hasKeyPrefix(force, "env.FORCE_AUTOUPDATE_PLUGINS") {
			t.Errorf("the variable must be cited: %+v", force.Evidence.Sources)
		}
		limit := factsOfKind(runFixture(t, "supply-plugin-project-env-limitation"), facts.KindPluginUpdate)[0]
		if !strings.Contains(strings.Join(limit.Evidence.Limitations, " "), "project's settings or the shell are not read") {
			t.Errorf("the project environment limitation is not stated: %v", limit.Evidence.Limitations)
		}
	})
}

func hasKeyPrefix(f facts.Fact, prefix string) bool {
	for _, ref := range f.Evidence.Sources {
		if strings.HasPrefix(ref.Key, prefix) {
			return true
		}
	}
	return false
}

// TestFR3B06Versions checks the version fixtures: each source cited, conflicts kept, hash-shaped
// values withheld and never shown, and the states of the fallbacks.
func TestFR3B06Versions(t *testing.T) {
	tests := []struct {
		fixture, state, version, source string
		conflict                        bool
		sources                         []string
	}{
		{"plugin-version-manifest-marketplace-conflict", "configured", "1.0.0", "manifest", true, []string{"manifest", "marketplace entry", "installation record"}},
		{"plugin-version-record-manifest-conflict", "configured", "1.0.0", "manifest", true, []string{"manifest", "installation record"}},
		{"plugin-version-sha-withheld", "withheld", "", "installation record", false, []string{"installation record"}},
		{"plugin-version-ambiguous-numeric", "withheld", "", "installation record", false, []string{"installation record"}},
		{"plugin-version-sha-only", "withheld", "", "installation record", false, nil},
		{"plugin-version-not-computed", "not-computed", "", "marketplace source", false, nil},
		{"plugin-version-unknown-local", "unknown", "", "", false, nil},
		{"plugin-version-marketplace-entry", "configured", "1.5.0", "marketplace entry", true, []string{"marketplace entry", "installation record"}},
		{"plugin-version-consistent", "configured", "1.0.0", "manifest", false, []string{"manifest", "marketplace entry", "installation record"}},
		{"plugin-inventory-user", "configured", "1.0.0", "manifest", false, []string{"manifest", "installation record"}},
	}
	for _, tt := range tests {
		t.Run(tt.fixture, func(t *testing.T) {
			run := runFixture(t, tt.fixture)
			found := false
			for _, f := range factsOfKind(run, facts.KindComponentVersion) {
				if f.Attrs["component"] != "plugin" {
					continue
				}
				found = true
				var sources []string
				for _, item := range f.Attrs["sources"].([]any) {
					sources = append(sources, item.(map[string]any)["source"].(string))
				}
				if f.Attrs["state"] != tt.state || f.Attrs["version"] != tt.version || f.Attrs["source"] != tt.source || f.Attrs["conflict"] != tt.conflict || !slices.Equal(sources, tt.sources) {
					t.Errorf("state %v version %v source %v conflict %v sources %v; want %s %s %s %v %v", f.Attrs["state"], f.Attrs["version"], f.Attrs["source"], f.Attrs["conflict"], sources, tt.state, tt.version, tt.source, tt.conflict, tt.sources)
				}
				wantEvidence := map[string]facts.EvidenceState{"configured": facts.EvidenceConfigured, "inferred": facts.EvidenceInferred}[tt.state]
				if wantEvidence == "" {
					wantEvidence = facts.EvidenceUnknown
				}
				if f.Evidence.State != wantEvidence || len(f.Evidence.Sources) == 0 {
					t.Errorf("evidence %s with %d sources, want %s", f.Evidence.State, len(f.Evidence.Sources), wantEvidence)
				}
			}
			if !found {
				t.Fatal("no plugin version fact")
			}
			text := scanText(t, run)
			for _, canary := range []string{"0123456789abcdef", "123456789"} {
				if strings.Contains(text, canary) {
					t.Errorf("%s reached the output", canary)
				}
			}
		})
	}
}

// TestFR3B06ComponentKinds checks that every declared component kind has a version record, none
// invented: a skill, agent or command is unknown (no identity is computed from its file), a language server and a
// monitor are unknown, and a server's configured exact package reference is kept.
func TestFR3B06ComponentKinds(t *testing.T) {
	run := runFixture(t, "plugin-inventory-kinds")
	got := map[string]map[string]bool{}
	for _, f := range factsOfKind(run, facts.KindComponentVersion) {
		kind := f.Attrs["component"].(string)
		if got[kind] == nil {
			got[kind] = map[string]bool{}
		}
		got[kind][f.Attrs["name"].(string)+"="+f.Attrs["state"].(string)] = true
	}
	for kind, want := range map[string]string{
		"skill": "review=unknown", "agent": "helper=unknown", "command": "deploy=unknown", "lsp-server": "gopls=unknown", "monitor": "watch=unknown",
		"mcp-server": "plugin:tool:srv=configured",
	} {
		if !got[kind][want] {
			t.Errorf("%s: %v, want %s", kind, got[kind], want)
		}
	}
	// Since phase 3C an instruction file is opened once, to scan it in memory; its version stays
	// unknown because no identity is computed from it.
	opens := map[string]int{}
	for _, a := range run.accesses {
		if a.op == safefs.OpOpen && (strings.HasSuffix(a.path, "SKILL.md") || strings.HasSuffix(a.path, "helper.md") || strings.HasSuffix(a.path, "deploy.md")) {
			opens[a.path]++
		}
	}
	for path, n := range opens {
		if n != 1 {
			t.Errorf("%s was opened %d times, want once", path, n)
		}
	}
	if len(opens) != 2 {
		t.Errorf("opened %d instruction files, want the skill and the agent: %v", len(opens), opens)
	}
}

// TestFR3B08RunnerStores checks that a package runner's store is never opened (any access to a path
// named decoy fails TestOpenedFiles as well), an exact configured version stays configured and the
// installed version is unknown with its reason.
func TestFR3B08RunnerStores(t *testing.T) {
	run := runFixture(t, "plugin-runner-stores")
	for _, a := range run.accesses {
		for _, store := range []string{"/.npm/", "/.cache/", "/pipx/", "/_npx"} {
			if strings.Contains(a.path, store) {
				t.Errorf("a runner store was touched: %s %s", a.op, a.path)
			}
		}
	}
	got := map[string]string{}
	for _, f := range factsOfKind(run, facts.KindComponentVersion) {
		if f.Attrs["component"] != "mcp-server" || f.Attrs["state"] == nil {
			continue
		}
		if f.Attrs["installed"] != "unknown" || f.Attrs["installedReason"] != "store-layout-unverified" {
			t.Errorf("%v: the installed version must be unknown: %+v", f.Attrs["name"], f.Attrs)
		}
		got[f.Attrs["name"].(string)] = f.Attrs["state"].(string) + "/" + f.Attrs["version"].(string)
	}
	want := map[string]string{"n": "configured/node-pkg@1.2.3", "m": "unknown/", "u": "configured/py-pkg==1.2.3", "p": "configured/pipx-pkg==1.2.3"}
	for name, state := range want {
		if got[name] != state {
			t.Errorf("%s: %q, want %q (all: %v)", name, got[name], state, got)
		}
	}
}

// TestSC3B06StableSchema checks that the new fact kinds validate against the unchanged scan-1
// schema (TestScanMatchesSchema covers every fixture) and appear in the plugin fixtures, with
// withheld and not-computed states carried as unknown evidence.
func TestSC3B06StableSchema(t *testing.T) {
	kinds := map[string]bool{}
	for _, name := range []string{"plugin-inventory-kinds", "supply-plugin-auto", "plugin-version-sha-withheld", "plugin-version-not-computed", "plugin-unselected-project"} {
		run := runFixture(t, name)
		for _, f := range run.scan.Facts {
			kinds[f.Kind] = true
			if f.Kind == facts.KindComponentVersion && (f.Attrs["state"] == "withheld" || f.Attrs["state"] == "not-computed") && f.Evidence.State != facts.EvidenceUnknown {
				t.Errorf("%s: %v must be unknown evidence", name, f.Attrs["state"])
			}
		}
		if run.scan.Schema == "" {
			t.Errorf("%s: no schema id", name)
		}
	}
	for _, kind := range []string{facts.KindPlugin, facts.KindMarketplace, facts.KindComponentVersion, facts.KindPluginUpdate} {
		if !kinds[kind] {
			t.Errorf("no %s fact in the plugin fixtures", kind)
		}
	}
}

// extensionsOf lists a fixture's plugin hook and server facts as "kind name/event: applies".
func extensionsOf(run fixtureRun) []facts.Fact {
	var out []facts.Fact
	for _, f := range run.scan.Facts {
		if (f.Kind == facts.KindHook || f.Kind == facts.KindMCPServer) && f.Attrs["origin"] == "plugin" {
			out = append(out, f)
		}
	}
	return out
}

// TestFR3B04PluginExtensions checks that inline and file definitions reach the 3A assessment as
// distinct subjects with their own evidence, plugin scope and the installation scope as a separate
// attribute, and that an unreadable or out-of-root definition is unknown, never empty.
func TestFR3B04PluginExtensions(t *testing.T) {
	for _, name := range []string{"plugin-extensions-inline", "plugin-extensions-file"} {
		t.Run(name, func(t *testing.T) {
			run := runFixture(t, name)
			subjects := map[string]bool{}
			kinds := map[string]bool{}
			for _, f := range extensionsOf(run) {
				if f.Attrs["scope"] != facts.ScopePlugin || f.Attrs["pluginScope"] != "user" || f.Attrs["plugin"] != "tool@market" {
					t.Errorf("%s: scope %v, installation scope %v, plugin %v", f.Kind, f.Attrs["scope"], f.Attrs["pluginScope"], f.Attrs["plugin"])
				}
				if f.Attrs["applies"] != "yes" || len(f.Evidence.Sources) < 2 {
					t.Errorf("%s: applies %v with %d sources", f.Kind, f.Attrs["applies"], len(f.Evidence.Sources))
				}
				subjects[f.Context+f.Subject] = true
				kinds[f.Kind] = true
			}
			if !kinds[facts.KindHook] || !kinds[facts.KindMCPServer] || len(subjects) != len(extensionsOf(run)) {
				t.Errorf("kinds %v, %d distinct subjects of %d facts", kinds, len(subjects), len(extensionsOf(run)))
			}
		})
	}
	t.Run("plugin-extensions-unreadable", func(t *testing.T) {
		run := runFixture(t, "plugin-extensions-unreadable")
		reasons := map[string]bool{}
		for _, f := range extensionsOf(run) {
			if f.Attrs["applies"] != "unknown" || f.Evidence.State != facts.EvidenceUnknown {
				t.Errorf("%s: applies %v, evidence %s, want unknown", f.Kind, f.Attrs["applies"], f.Evidence.State)
			}
			reasons[f.Attrs["reason"].(string)] = true
		}
		if !reasons["unreadable"] || !reasons["outside-scope"] {
			t.Errorf("reasons %v, want the missing and the out-of-root definition named", reasons)
		}
		for _, a := range run.accesses {
			if strings.HasSuffix(a.path, "escape.json") && a.op != "lstat" {
				t.Errorf("the out-of-root file was reached: %s %s", a.op, a.path)
			}
		}
	})
	t.Run("a project plugin keeps plugin scope", func(t *testing.T) {
		found := false
		for _, f := range extensionsOf(runFixture(t, "plugin-mcp-not-project-auto")) {
			found = true
			if f.Attrs["scope"] != facts.ScopePlugin || f.Attrs["pluginScope"] != "project" {
				t.Errorf("scope %v, installation scope %v", f.Attrs["scope"], f.Attrs["pluginScope"])
			}
		}
		if !found {
			t.Error("no plugin server fact")
		}
	})
}

// TestFR3B03UnreadableManagedPolicy checks plugin-policy-unknown-managed: a managed tier that cannot
// be read is not absence, so the plugin's server is unknown and no finding clears it.
func TestFR3B03UnreadableManagedPolicy(t *testing.T) {
	run := runFixture(t, "plugin-policy-unknown-managed")
	seen := false
	for _, f := range extensionsOf(run) {
		seen = true
		if f.Attrs["applies"] != "unknown" || f.Evidence.State != facts.EvidenceUnknown {
			t.Errorf("%s: applies %v, evidence %s, want unknown", f.Kind, f.Attrs["applies"], f.Evidence.State)
		}
	}
	if !seen {
		t.Error("no plugin extension fact")
	}
}

// TestIdentityInComponents plants hash-shaped values in plugin component descriptors that the
// install records do not cover: a container digest in a launch command, a definition file name, an
// MCP server name, a hook event and an env name. None may reach the scan data, IDs or terminal.
func TestIdentityInComponents(t *testing.T) {
	digest := "ab12cd34ab12cd34ab12cd34ab12cd34ab12cd34ab12cd34ab12cd34ab12cd34"
	runs := map[string]fixtureRun{}
	for _, name := range []string{"plugin-canary-runner-digest", "plugin-canary-components"} {
		runs[name] = runFixture(t, name)
		text := scanText(t, runs[name])
		for _, v := range append([]string{digest}, pluginCanaries[:2]...) {
			for _, w := range windows(v, 8) {
				if strings.Contains(text, w) {
					t.Errorf("%s: the substring %s of a protected value reached the output", name, w)
				}
			}
		}
		if len(extensionsOf(runs[name])) == 0 {
			t.Errorf("%s: no plugin extension fact", name)
		}
	}
	for _, f := range factsOfKind(runs["plugin-canary-runner-digest"], facts.KindComponentVersion) {
		if f.Attrs["component"] == "mcp-server" && (f.Attrs["state"] != "withheld" || f.Attrs["version"] != "") {
			t.Errorf("a digest used as a version is withheld: %+v", f.Attrs)
		}
	}
	for _, f := range extensionsOf(runs["plugin-canary-components"]) {
		if f.Kind == facts.KindMCPServer && f.Attrs["applies"] != "unknown" {
			t.Errorf("a server whose name was withheld cannot be matched against policy: %+v", f.Attrs)
		}
	}
}

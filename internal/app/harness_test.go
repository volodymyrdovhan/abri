package app_test

import (
	"bytes"
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"log/slog"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	antigravity "github.com/volodymyrdovhan/abri/internal/agents/antigravity/collect"
	"github.com/volodymyrdovhan/abri/internal/agents/claudecode"
	"github.com/volodymyrdovhan/abri/internal/agents/claudecode/collect"
	codex "github.com/volodymyrdovhan/abri/internal/agents/codex/collect"
	"github.com/volodymyrdovhan/abri/internal/app"
	"github.com/volodymyrdovhan/abri/internal/facts"
	"github.com/volodymyrdovhan/abri/internal/platform"
	"github.com/volodymyrdovhan/abri/internal/platform/fake"
	"github.com/volodymyrdovhan/abri/internal/report"
	"github.com/volodymyrdovhan/abri/internal/rulepack"
	"github.com/volodymyrdovhan/abri/internal/safefs"
	rulefiles "github.com/volodymyrdovhan/abri/rules"
)

var update = flag.Bool("update", false, "rewrite the golden files of the fixtures")

const fixturesDir = "../../testdata/fixtures"

// fixtureSpec is a fixture's scan.json (research R24, plan "Fixture layout").
type fixtureSpec struct {
	OS                string            `json:"os"`
	Env               map[string]string `json:"env"`
	Args              []string          `json:"args"`
	ClaudeCodeVersion string            `json:"claudeCodeVersion"`
	// Counterexample names the rule that must not fire in any context.
	Counterexample string `json:"counterexample"`
}

// fixtureModes is a fixture's optional modes.json: what testdata cannot hold portably.
type fixtureModes struct {
	Chmod   map[string]string `json:"chmod"`
	Symlink map[string]string `json:"symlink"`
	Pad     map[string]int64  `json:"pad"`
	Mkdir   []string          `json:"mkdir"`
	// Write creates files Git cannot hold, such as a file named .git.
	Write map[string]string `json:"write"`
	// StateProjects writes a state file with that many project keys, for the size limit.
	StateProjects map[string]int `json:"stateProjects"`
	// NotOwned lists the base names the simulated user does not own.
	NotOwned []string `json:"notOwned"`
}

type access struct {
	op   safefs.Op
	path string
}

type fixtureRun struct {
	spec fixtureSpec
	scan facts.Scan
	// outcome is what the scanner returned: the scan, the protected identities and the selection.
	outcome app.Outcome
	// identities, scheme and names are the protected identities the scan computed beside it.
	identities facts.Identities
	scheme     int
	names      string
	output     string
	stderr     string
	exit       int
	accesses   []access
	root       string
}

func fixtureNames(t *testing.T) []string {
	t.Helper()
	entries, err := os.ReadDir(fixturesDir)
	if err != nil {
		t.Fatal(err)
	}
	var names []string
	for _, e := range entries {
		if e.IsDir() {
			names = append(names, e.Name())
		}
	}
	return names
}

// runFixture is the scan of a fixture copied, with its modes applied, on the fake platform with a
// fixed clock. The scan is shared by every test that names the fixture, so a test must not change it.
func runFixture(t *testing.T, name string) fixtureRun {
	t.Helper()
	return runFixtureWith(t, name, nil)
}

// fixtureClock is the fixed scan time of every fixture run.
var fixtureClock = time.Date(2026, 10, 26, 12, 0, 0, 0, time.UTC)

// fixtureCache holds the scan of each unmodified fixture, so the many tests that name the same
// fixture share one copy and one scan. fixtureCacheRoot is the folder the copies live in, made by
// TestMain so that it outlives the test that happened to scan first.
var (
	fixtureCache     sync.Map
	fixtureCacheRoot string
)

// cachedRun is one fixture's shared scan. A test only reads it.
type cachedRun struct {
	once   sync.Once
	run    fixtureRun
	failed bool
}

func TestMain(m *testing.M) {
	os.Exit(runTests(m))
}

func runTests(m *testing.M) int {
	dir, err := os.MkdirTemp("", "abri-fixtures-")
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		return 1
	}
	fixtureCacheRoot = dir
	defer func() { _ = os.RemoveAll(dir) }()
	code := m.Run()
	if err := sharedPackUnchanged(); err != nil {
		fmt.Fprintln(os.Stderr, err)
		return 1
	}
	return code
}

// runFixtureWith is runFixture with a change applied to the copied tree before the scan. Without a
// change the scan is shared with every other test that names the fixture.
func runFixtureWith(t *testing.T, name string, mutate func(root string)) fixtureRun {
	t.Helper()
	if mutate != nil {
		return runFixtureAt(t, name, mutate, fixtureClock)
	}
	v, _ := fixtureCache.LoadOrStore(name, &cachedRun{})
	c := v.(*cachedRun)
	c.once.Do(func() {
		scanned := false
		defer func() { c.failed = !scanned }()
		root, err := os.MkdirTemp(fixtureCacheRoot, name+"-")
		if err != nil {
			t.Fatal(err)
		}
		c.run = runFixtureIn(t, name, root, nil, fixtureClock)
		scanned = true
	})
	if c.failed {
		t.Fatalf("fixture %s did not scan in the test that ran it first", name)
	}
	return c.run
}

// runFixtureAt is runFixtureWith with the scan time chosen, for tests that compare two runs. It
// always scans a fresh copy.
func runFixtureAt(t *testing.T, name string, mutate func(root string), now time.Time) fixtureRun {
	t.Helper()
	return runFixtureIn(t, name, t.TempDir(), mutate, now)
}

// runFixtureIn copies a fixture into dir, applies its modes and scans it.
func runFixtureIn(t *testing.T, name, dir string, mutate func(root string), now time.Time) fixtureRun {
	t.Helper()
	src := filepath.Join(fixturesDir, name)
	root, err := filepath.EvalSymlinks(dir)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.CopyFS(root, os.DirFS(src)); err != nil {
		t.Fatal(err)
	}
	if mutate != nil {
		mutate(root)
	}
	prepared := prepareFixture(t, root)
	return scanFixture(t, prepared, now)
}

// preparedFixture is a fixture copied into a folder and made ready to scan: its placeholders
// expanded, its modes applied, its launcher laid. It can be scanned more than once, with the tree
// edited between the scans.
type preparedFixture struct {
	root, home string
	spec       fixtureSpec
	modes      fixtureModes
	expand     func(string) string
	// codex and antigravity say that the fixture lays out that agent's configuration.
	codex, antigravity bool
}

// prepareFixture makes the copy of a fixture in root ready to scan.
func prepareFixture(t *testing.T, root string) preparedFixture {
	t.Helper()
	home := filepath.Join(root, "user")
	if err := os.MkdirAll(home, 0o755); err != nil {
		t.Fatal(err)
	}
	expand := func(s string) string {
		return strings.NewReplacer("{home}", home, "{fixture}", root).Replace(s)
	}
	expandSettings(t, root, expand)

	var spec fixtureSpec
	readJSON(t, filepath.Join(root, "scan.json"), &spec)
	var modes fixtureModes
	if _, err := os.Stat(filepath.Join(root, "modes.json")); err == nil {
		readJSON(t, filepath.Join(root, "modes.json"), &modes)
	}
	applyModes(t, root, modes)
	layLauncher(t, home, spec.ClaudeCodeVersion)
	has := func(dir string) bool {
		_, err := os.Stat(filepath.Join(home, dir))
		return err == nil
	}
	return preparedFixture{root: root, home: home, spec: spec, modes: modes, expand: expand, codex: has(".codex"), antigravity: has(".gemini")}
}

// scanFixture scans a prepared fixture on the fake platform at the given time.
func scanFixture(t *testing.T, p preparedFixture, now time.Time) fixtureRun {
	t.Helper()
	root, home, spec, modes, expand := p.root, p.home, p.spec, p.modes, p.expand
	run := fixtureRun{spec: spec, root: root}
	plat := fake.New(root, platform.MacOS)
	plat.NotOwned = modes.NotOwned
	record := func(op safefs.Op, p string) { run.accesses = append(run.accesses, access{op, p}) }
	plat.Safefs = safefs.Options{Observe: record}
	agents := []app.Agent{collect.Agent{Anchors: plat, Observe: record}}
	// Another agent joins the fixtures that lay out its configuration.
	if p.codex {
		agents = append(agents, codex.Agent{Anchors: plat, Observe: record})
	}
	if p.antigravity {
		agents = append(agents, antigravity.Agent{Anchors: plat, Observe: record})
	}
	var stderr bytes.Buffer
	scanner := app.Scanner{
		Rules:    loadedPack{},
		Compile:  compiledPack,
		Platform: plat,
		Agents:   agents,
		Version:  "test",
		Now:      func() time.Time { return now },
		Log: slog.New(slog.NewTextHandler(&stderr, &slog.HandlerOptions{ReplaceAttr: func(g []string, a slog.Attr) slog.Attr {
			if len(g) == 0 && a.Key == slog.TimeKey {
				return slog.Attr{}
			}
			return a
		}})),
	}
	// The search path is always set, so no scan reaches the host's directories.
	req := app.Request{Env: map[string]string{"PATH": filepath.Join(home, ".local", "bin")}}
	for k, v := range spec.Env {
		if k == claudecode.PluginCacheDirVariable {
			// The composition root passes presence only, never the value.
			req.PluginCacheOverride = true
			continue
		}
		req.Env[k] = expand(v)
	}
	for i := 0; i+1 < len(spec.Args); i += 2 {
		switch spec.Args[i] {
		case "--project":
			req.Projects = append(req.Projects, expand(spec.Args[i+1]))
		case "--config-dir":
			req.ConfigDirs = append(req.ConfigDirs, expand(spec.Args[i+1]))
		default:
			t.Fatalf("scan.json: unknown argument %q", spec.Args[i])
		}
	}
	outcome, err := scanner.Run(context.Background(), req)
	if err != nil {
		t.Fatal(err)
	}
	scan := outcome.Scan
	run.outcome = outcome
	run.identities, run.scheme, run.names = outcome.Identities, outcome.Scheme, outcome.NameList
	var out bytes.Buffer
	if err := (report.Terminal{}).Render(&out, scan); err != nil {
		t.Fatal(err)
	}
	run.scan, run.output, run.stderr = scan, out.String(), stderr.String()
	if scan.Partial {
		run.exit = 3
	}
	return run
}

// expandSettings replaces {home} in the fixture's settings files, so a settings value can name
// an absolute path inside the copied tree.
func expandSettings(t *testing.T, root string, expand func(string) string) {
	t.Helper()
	err := filepath.WalkDir(root, func(p string, d os.DirEntry, err error) error {
		if err != nil || d.IsDir() || !strings.HasSuffix(p, ".json") && !strings.HasSuffix(p, ".toml") || filepath.Base(p) == "scan.json" {
			return err
		}
		data, err := os.ReadFile(p)
		if err != nil {
			return err
		}
		return os.WriteFile(p, []byte(expand(string(data))), 0o600)
	})
	if err != nil {
		t.Fatal(err)
	}
}

// layLauncher lays the native install a fixture's claudeCodeVersion stands for: the version file
// and the launcher link into it, so the scan detects the version as it would on a Mac.
func layLauncher(t *testing.T, home, version string) {
	t.Helper()
	if version == "" {
		return
	}
	versions := filepath.Join(home, ".local", "share", "claude", "versions")
	for _, dir := range []string{versions, filepath.Join(home, ".local", "bin")} {
		if err := os.MkdirAll(dir, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.WriteFile(filepath.Join(versions, version), []byte("binary"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(filepath.Join("..", "share", "claude", "versions", version), filepath.Join(home, ".local", "bin", "claude")); err != nil {
		t.Fatal(err)
	}
}

func applyModes(t *testing.T, root string, m fixtureModes) {
	t.Helper()
	for _, dir := range m.Mkdir {
		if err := os.MkdirAll(filepath.Join(root, dir), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	for p, content := range m.Write {
		full := filepath.Join(root, p)
		if err := os.MkdirAll(filepath.Dir(full), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(full, []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	for p, n := range m.StateProjects {
		var b strings.Builder
		b.WriteString(`{"projects": {`)
		for i := range n {
			if i > 0 {
				b.WriteByte(',')
			}
			b.WriteString(`"/state/p` + strconv.Itoa(i) + `":{}`)
		}
		b.WriteString(`}}`)
		full := filepath.Join(root, p)
		if err := os.MkdirAll(filepath.Dir(full), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(full, []byte(b.String()), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	for p, target := range m.Symlink {
		if err := os.MkdirAll(filepath.Dir(filepath.Join(root, p)), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink(target, filepath.Join(root, p)); err != nil {
			t.Fatal(err)
		}
	}
	for p, size := range m.Pad {
		if err := os.Truncate(filepath.Join(root, p), size); err != nil {
			t.Fatal(err)
		}
	}
	for p, mode := range m.Chmod {
		n, err := strconv.ParseUint(mode, 8, 32)
		if err != nil {
			t.Fatal(err)
		}
		if n == 0 && os.Geteuid() == 0 {
			t.Skip("root reads every file; this fixture needs an unreadable one")
		}
		full := filepath.Join(root, p)
		if err := os.Chmod(full, os.FileMode(n)); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = os.Chmod(full, 0o600) })
	}
}

func readJSON(t *testing.T, path string, v any) {
	t.Helper()
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(data, v); err != nil {
		t.Fatalf("%s: %v", path, err)
	}
}

func hasFinding(scan facts.Scan, rule string) bool {
	return slices.ContainsFunc(scan.Findings, func(f facts.Finding) bool {
		return f.Rule.ID == rule && f.Outcome == facts.OutcomeFinding
	})
}

// TestRuleFixtures proves every rule against its own fixtures (US6 scenario 1): the positive
// fixture fires, the counterexample does not, and a missing fixture is named.
func TestRuleFixtures(t *testing.T) {
	pack, err := rulepack.Loader{FS: rulefiles.Files}.Load()
	if err != nil {
		t.Fatal(err)
	}
	for _, rule := range pack.Rules {
		t.Run(rule.ID, func(t *testing.T) {
			t.Parallel()
			for _, name := range rule.Fixtures.Positive {
				if _, err := os.Stat(filepath.Join(fixturesDir, name)); err != nil {
					t.Errorf("rule %s: positive fixture %q is missing", rule.ID, name)
					continue
				}
				if !hasFinding(runFixture(t, name).scan, rule.ID) {
					t.Errorf("rule %s: does not fire on its positive fixture %q", rule.ID, name)
				}
			}
			for _, name := range rule.Fixtures.Negative {
				if _, err := os.Stat(filepath.Join(fixturesDir, name)); err != nil {
					t.Errorf("rule %s: counterexample fixture %q is missing", rule.ID, name)
					continue
				}
				scan := runFixture(t, name).scan
				if name == "repo-interactive-untrusted" && rule.ID == "CC-REPO-001" {
					if hasFindingInSession(scan, rule.ID, facts.SessionInteractive) {
						t.Errorf("rule %s: fires in the interactive context on %q", rule.ID, name)
					}
					continue
				}
				if hasFinding(scan, rule.ID) {
					t.Errorf("rule %s: fires on its counterexample %q", rule.ID, name)
				}
			}
		})
	}
}

func hasFindingInSession(scan facts.Scan, rule string, session facts.Session) bool {
	for _, f := range scan.Findings {
		if f.Rule.ID != rule || f.Outcome != facts.OutcomeFinding {
			continue
		}
		for _, c := range scan.Contexts {
			if c.ID == f.Context && c.Session == session {
				return true
			}
		}
	}
	return false
}

// TestRuleOutcomes3A distinguishes a genuine negative from an unknown result.
func TestRuleOutcomes3A(t *testing.T) {
	cases := []struct {
		rule, name string
		want       facts.Outcome
	}{
		{"CC-REPO-001", "repo-headless-hook", facts.OutcomeFinding},
		{"CC-REPO-001", "repo-headless-sessionstart-matcher", facts.OutcomeFinding},
		{"CC-REPO-001", "repo-headless-trusted-parent", facts.OutcomeFinding},
		{"CC-REPO-001", "repo-interactive-untrusted", ""},
		{"CC-REPO-001", "repo-headless-disabled", ""},
		{"CC-REPO-001", "repo-headless-trusted", ""},
		{"CC-REPO-002", "repo-mcp-approve-all", facts.OutcomeFinding},
		{"CC-REPO-002", "repo-mcp-rejected", ""},
		{"CC-REPO-002", "repo-mcp-untrusted-shared", ""},
		{"CC-MCP-001", "mcp-http-plain", facts.OutcomeFinding},
		{"CC-MCP-001", "mcp-https", ""},
		{"CC-MCP-001", "mcp-http-loopback", ""},
		{"CC-MCP-001", "mcp-disabled-http", ""},
		{"CC-HOOK-001", "hook-http-external", facts.OutcomeFinding},
		{"CC-HOOK-001", "hook-http-loopback", ""},
		{"CC-HOOK-001", "hook-http-denied", ""},
		{"CC-SECRET-001", "secret-header-literal", facts.OutcomeFinding},
		{"CC-SECRET-001", "secret-header-x-api-key", facts.OutcomeFinding},
		{"CC-SECRET-001", "secret-query-literal", facts.OutcomeFinding},
		{"CC-SECRET-001", "secret-reference-literal-default", facts.OutcomeFinding},
		{"CC-SECRET-001", "secret-bearer-default", facts.OutcomeFinding},
		{"CC-SECRET-001", "settings-env-default", facts.OutcomeFinding},
		{"CC-SECRET-001", "secret-reference", ""},
		{"CC-SECRET-001", "secret-empty", ""},
		{"CC-SECRET-001", "secret-header-bearer-reference", ""},
		{"CC-SECRET-001", "secret-reference-empty-default", ""},
		{"CC-SECRET-001", "secret-nested-default", facts.OutcomeUnknown},
		{"CC-SUPPLY-001", "supply-npx-latest", facts.OutcomeFinding},
		{"CC-SUPPLY-001", "supply-image-version-tag", facts.OutcomeFinding},
		{"CC-SUPPLY-001", "supply-image-variant-tag", facts.OutcomeFinding},
		{"CC-SUPPLY-001", "supply-npx-exact", ""},
		{"CC-SUPPLY-001", "supply-image-digest", ""},
		{"CC-SUPPLY-001", "supply-docker-flag-unknown", facts.OutcomeUnknown},
		{"CC-SUPPLY-001", "supply-pep440-unsupported", facts.OutcomeUnknown},
		{"CC-SUPPLY-001", "supply-compound-hook-unknown", facts.OutcomeUnknown},
		{"CC-NET-001", "net-shell-open-malformed-hook", facts.OutcomeFinding},
		{"CC-NET-001", "net-fixed-hook-only", ""},
		{"CC-NET-001", "net-shell-unknown", facts.OutcomeUnknown},
		{"CC-EXFIL-001", "exfil-hook-pre-input-denied-tool", facts.OutcomeFinding},
		{"CC-EXFIL-001", "exfil-hook-post-read-output", facts.OutcomeFinding},
		{"CC-EXFIL-001", "exfil-hook-post-bash-file-only", ""},
		{"CC-EXFIL-001", "exfil-ssh-domain-list", facts.OutcomeFinding},
		{"CC-EXFIL-001", "exfil-hook-disabled", ""},
		{"CC-EXFIL-001", "exfil-hook-post-no-reach", ""},
		{"CC-EXFIL-001", "exfil-remote-mcp-alone", ""},
		{"CC-EXFIL-001", "exfil-hook-matcher-unknown", facts.OutcomeUnknown},
		{"CC-EXFIL-001", "exfil-mcp-tool-unknown", facts.OutcomeUnknown},
	}
	for _, tc := range cases {
		t.Run(tc.rule+"/"+tc.name, func(t *testing.T) {
			scan := runFixture(t, tc.name).scan
			var outcomes []facts.Outcome
			for _, finding := range scan.Findings {
				if finding.Rule.ID == tc.rule {
					if tc.name == "repo-interactive-untrusted" && tc.rule == "CC-REPO-001" {
						interactive := false
						for _, c := range scan.Contexts {
							if c.ID == finding.Context && c.Session == facts.SessionInteractive {
								interactive = true
							}
						}
						if !interactive {
							continue
						}
					}
					outcomes = append(outcomes, finding.Outcome)
				}
			}
			var want []facts.Outcome
			if tc.want != "" {
				count := 2 // Each fixture has interactive and headless contexts.
				if strings.HasPrefix(tc.name, "repo-") || tc.name == "net-shell-open-malformed-hook" {
					count = 1
				}
				for range count {
					want = append(want, tc.want)
				}
			}
			if tc.name == "net-shell-open-malformed-hook" {
				want = append(want, facts.OutcomeUnknown)
			}
			slices.Sort(outcomes)
			slices.Sort(want)
			if !slices.Equal(outcomes, want) {
				t.Errorf("outcomes %v, want exactly %v", outcomes, want)
			}
		})
	}
}

func TestManagedMCPFixtureOutcomes(t *testing.T) {
	tests := []struct{ fixture, name, want string }{
		{"mcp-managed-lower-lock", "remote", "yes"},
		{"mcp-managed-lower-lock", "user", "no"},
		{"mcp-managed-first-wins", "remote", "yes"},
		{"mcp-managed-merge", "local-admin", "yes"},
		{"mcp-managed-exclusive", "user", "no"},
		{"mcp-managed-exclusive", "fixed", "yes"},
		{"mcp-managed-mdm-unknown", "user", "unknown"},
	}
	for _, tc := range tests {
		t.Run(tc.fixture+"/"+tc.name, func(t *testing.T) {
			scan := runFixture(t, tc.fixture).scan
			for _, f := range scan.Facts {
				if f.Kind == facts.KindMCPServer && f.Attrs["name"] == tc.name && f.Attrs["applies"] == tc.want {
					return
				}
			}
			t.Errorf("no %s MCP server with applicability %s", tc.name, tc.want)
		})
	}
}

func TestMCPFixturePrecedenceAndBoundary(t *testing.T) {
	tests := []struct{ fixture, name, scope, want string }{
		{"mcp-scope-clash", "server", facts.ScopeProjectLocal, "yes"},
		{"mcp-scope-clash", "server", facts.ScopeUser, "no"},
		{"mcp-managed-version-boundary", "managed", facts.ScopeManaged, "yes"},
		{"mcp-symlink-outside", "", facts.ScopeProject, "unknown"},
	}
	for _, tc := range tests {
		t.Run(tc.fixture+"/"+tc.scope, func(t *testing.T) {
			for _, f := range runFixture(t, tc.fixture).scan.Facts {
				name, _ := f.Attrs["name"].(string)
				if f.Kind == facts.KindMCPServer && name == tc.name && f.Attrs["scope"] == tc.scope && f.Attrs["applies"] == tc.want {
					return
				}
			}
			t.Errorf("no %s server in %s scope with applicability %s", tc.name, tc.scope, tc.want)
		})
	}
}

// orderSensitive are the fixtures whose result depends on the order of drop-ins, homes, launchers
// or unassessed paths; they are scanned 20 times (SC-005).
var orderSensitive = map[string]bool{
	"homes-two-disagree": true, "managed-dropins-merge": true, "version-two-launchers-path": true, "scope-many-projects": true,
	"net-denied-overrides-allowed": true, "sandbox-managed-lower-lock": true, "reach-ssh-shell-any": true,
	"mcp-managed-lower-lock": true, "mcp-managed-merge": true, "mcp-scope-clash": true,
}

// TestScanIsDeterministic runs every fixture twice, and the order-sensitive ones 20 times; output
// and scan must be identical (SC-005).
func TestScanIsDeterministic(t *testing.T) {
	for _, name := range fixtureNames(t) {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			runs := 2
			if orderSensitive[name] {
				runs = 20
			}
			first := runFixture(t, name)
			jfirst, _ := json.Marshal(normalise(first))
			for range runs - 1 {
				next := runFixture(t, name)
				jnext, _ := json.Marshal(normalise(next))
				firstOutput := strings.ReplaceAll(first.output, first.root, "{fixture}")
				nextOutput := strings.ReplaceAll(next.output, next.root, "{fixture}")
				if firstOutput != nextOutput || !bytes.Equal(jfirst, jnext) {
					t.Errorf("%s: two scans of the same input differ", name)
					break
				}
			}
		})
	}
}

// normalise removes the temporary root from a scan, the only thing that differs between runs.
func normalise(r fixtureRun) facts.Scan {
	data, _ := json.Marshal(r.scan)
	var s facts.Scan
	_ = json.Unmarshal(bytes.ReplaceAll(data, []byte(r.root), []byte("{fixture}")), &s)
	return s
}

// TestFindingsCarryEvidence checks every finding of every fixture (SC-008, epic FR-013).
func TestFindingsCarryEvidence(t *testing.T) {
	// The scans come from the cache that the report tests share.
	for _, r := range renderedFixtures(t) {
		name := r.name
		for _, f := range r.scan.Findings {
			if f.Rule.ID == "" || f.Rule.Version < 1 || f.Evidence == "" || f.Severity == "" || f.Consequence == "" {
				t.Errorf("%s: %s lacks rule, evidence, severity or group: %+v", name, f.Rule.ID, f)
			}
			if f.Explain.Simple == "" || f.Explain.Technical == "" || f.Explain.Expert == "" || len(f.Limitations) == 0 {
				t.Errorf("%s: %s lacks explanations or limitations", name, f.Rule.ID)
			}
			if len(f.Sources) == 0 || f.Sources[0].Path == "" || f.Sources[0].Key == "" {
				t.Errorf("%s: %s in %s has no source file and key", name, f.Rule.ID, f.Context)
			}
		}
	}
}

package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"testing/fstest"
	"time"

	"github.com/volodymyrdovhan/abri/internal/app"
	"github.com/volodymyrdovhan/abri/internal/facts"
	rulefiles "github.com/volodymyrdovhan/abri/rules"
)

// The failure and logging contract (spec FR-113, epic FR-041, FR-042): one test per row phase 1
// reaches, each checking exit status, standard output and standard error.

type harness struct {
	d    deps
	home string
	env  map[string]string
	// tracking turns change tracking on. Most tests compare one run with another and must not see
	// the first run as a baseline, so the harness adds --no-snapshot to a scan unless it is set.
	tracking bool
}

func newHarness(t *testing.T) *harness {
	t.Helper()
	root, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	home := filepath.Join(root, "Users", "test")
	// The state directory's parent exists on a real Mac; the snapshot store creates the folders
	// below it and no further.
	for _, dir := range []string{".claude", filepath.Join("Library", "Application Support")} {
		if err := os.MkdirAll(filepath.Join(home, dir), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	return &harness{
		home: home,
		env:  map[string]string{},
		d: deps{
			goos:     "darwin",
			root:     root,
			home:     func() (string, error) { return home, nil },
			getwd:    func() (string, error) { return root, nil },
			now:      func() time.Time { return time.Date(2026, 10, 26, 12, 0, 0, 0, time.UTC) },
			rules:    rulefiles.Files,
			prepared: preparedShippedPack,
		},
	}
}

func (h *harness) settings(t *testing.T, content string) {
	t.Helper()
	if err := os.WriteFile(filepath.Join(h.home, ".claude", "settings.json"), []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
}

func (h *harness) run(args ...string) (int, string, string) {
	if !h.tracking && len(args) > 0 && args[0] == "scan" {
		args = append([]string{"scan", "--no-snapshot"}, args[1:]...)
	}
	var stdout, stderr bytes.Buffer
	code := run(args, func(k string) (string, bool) { v, ok := h.env[k]; return v, ok }, &stdout, &stderr, h.d)
	return code, stdout.String(), stderr.String()
}

func TestSuccess(t *testing.T) {
	h := newHarness(t)
	h.settings(t, `{"permissions": {"allow": ["Bash"], "defaultMode": "default"}}`)
	code, stdout, stderr := h.run("scan")
	if code != exitOK || stderr != "" {
		t.Fatalf("exit %d, stderr %q", code, stderr)
	}
	if !strings.Contains(stdout, "CC-EXEC-001 v6") || !strings.HasPrefix(stdout, "Abri dev, rule pack 0.13.0") {
		t.Fatalf("stdout:\n%s", stdout)
	}
}

func TestUsageError(t *testing.T) {
	h := newHarness(t)
	for _, args := range [][]string{
		{"scan", "--bogus"},
		{"scan", "extra"},
		{"scan", "--project"},
		{"scan", "--json"},
		{"scan", "--json", "-", "--json", "-"},
	} {
		code, stdout, stderr := h.run(args...)
		if code != exitUsage || stdout != "" || stderr != usage {
			t.Errorf("%v: exit %d, stdout %q, stderr %q", args, code, stdout, stderr)
		}
	}
}

// TestFR402JSONStdoutIsOneDocument checks that --json - prints exactly one JSON document, with no
// terminal report and nothing on standard error (spec FR-402, SC-401).
func TestFR402JSONStdoutIsOneDocument(t *testing.T) {
	h := newHarness(t)
	h.settings(t, `{"permissions": {"allow": ["Bash"], "defaultMode": "default"}}`)
	code, stdout, stderr := h.run("scan", "--json", "-")
	if code != exitOK || stderr != "" {
		t.Fatalf("exit %d, stderr %q", code, stderr)
	}
	dec := json.NewDecoder(strings.NewReader(stdout))
	var doc map[string]any
	if err := dec.Decode(&doc); err != nil {
		t.Fatalf("standard output is not a JSON document: %v\n%s", err, stdout)
	}
	if dec.More() {
		t.Fatalf("standard output holds more than one document:\n%s", stdout)
	}
	if !strings.HasSuffix(stdout, "}\n") || strings.HasSuffix(stdout, "\n\n") {
		t.Fatalf("the document must end in exactly one newline: %q", stdout[len(stdout)-5:])
	}
	if doc["schema"] != facts.ScanSchema || doc["notices"] == nil || doc["rules"] == nil {
		t.Fatalf("schema, notices or rules missing: %v", doc["schema"])
	}
	if strings.Contains(stdout, "Abri dev, rule pack") {
		t.Fatal("the terminal report must not be printed with --json -")
	}
}

func TestSourceProblems(t *testing.T) {
	h := newHarness(t)
	h.settings(t, `{"permissions": {"allow": ["Bash"],}`)
	code, stdout, stderr := h.run("scan")
	if code != exitOK || stderr != "" || !strings.Contains(stdout, "a configuration file or field is malformed") {
		t.Fatalf("malformed: exit %d, stderr %q, stdout:\n%s", code, stderr, stdout)
	}
	if os.Geteuid() != 0 {
		h.settings(t, `{}`)
		if err := os.Chmod(filepath.Join(h.home, ".claude", "settings.json"), 0); err != nil {
			t.Fatal(err)
		}
		code, stdout, stderr = h.run("scan")
		if code != exitOK || stderr != "" || !strings.Contains(stdout, "a settings file cannot be read") {
			t.Fatalf("unreadable: exit %d, stderr %q, stdout:\n%s", code, stderr, stdout)
		}
	}
}

func TestRulePackFailure(t *testing.T) {
	h := newHarness(t)
	h.d.rules = fstest.MapFS{"VERSION": {Data: []byte("0.1.0\n")}}
	code, stdout, stderr := h.run("scan")
	if code != exitFailed || stdout != "" || !strings.HasPrefix(stderr, "abri: the rule pack could not be loaded: ") {
		t.Fatalf("exit %d, stdout %q, stderr %q", code, stdout, stderr)
	}
}

type failingAgent struct{ app.Agent }

func (failingAgent) Scan(context.Context, facts.ScanRequest) (facts.AgentResult, error) {
	return facts.AgentResult{}, errors.New("collector failed at /secret/path")
}

func TestAgentFailure(t *testing.T) {
	h := newHarness(t)
	h.d.wrapAgent = func(a app.Agent) app.Agent { return failingAgent{a} }
	code, stdout, stderr := h.run("scan")
	if code != exitPartial {
		t.Fatalf("exit %d, want %d", code, exitPartial)
	}
	if want := "level=WARN msg=\"agent could not be assessed\" agent=claude-code\n"; stderr != want {
		t.Fatalf("stderr = %q, want %q (no error text: it may name inspected paths)", stderr, want)
	}
	if !strings.Contains(stdout, "Not assessed: claude-code (Abri could not assess this agent).") {
		t.Fatalf("stdout:\n%s", stdout)
	}
	if strings.Contains(stdout, "No Claude Code configuration found.") || strings.Contains(stdout, "No findings.") {
		t.Fatalf("a failed agent must not read as an empty result:\n%s", stdout)
	}
}

func TestRuleEvaluationFailure(t *testing.T) {
	h := newHarness(t)
	h.settings(t, `{"permissions": {"allow": ["Bash"], "defaultMode": "default"}}`)
	broken := fstest.MapFS{}
	err := fs.WalkDir(rulefiles.Files, ".", func(p string, e fs.DirEntry, err error) error {
		if err != nil || e.IsDir() {
			return err
		}
		data, err := fs.ReadFile(rulefiles.Files, p)
		if p == "claude-code/CC-EXEC-001.yaml" {
			data = bytes.Replace(data, []byte("f.attrs.breadth == 'any'"), []byte("f.attrs.missing == 'any'"), 1)
		}
		broken[p] = &fstest.MapFile{Data: data}
		return err
	})
	if err != nil {
		t.Fatal(err)
	}
	h.d.rules = broken
	code, _, stderr := h.run("scan")
	if code != exitPartial || !strings.Contains(stderr, `msg="rule could not be evaluated" rule=CC-EXEC-001`) {
		t.Fatalf("exit %d, stderr %q", code, stderr)
	}
}

func TestUnsupportedPlatform(t *testing.T) {
	h := newHarness(t)
	h.d.goos = "windows"
	code, stdout, stderr := h.run("scan")
	if code != exitFailed || stdout != "" || stderr != "abri: unsupported platform: windows\n" {
		t.Fatalf("exit %d, stdout %q, stderr %q", code, stdout, stderr)
	}
}

func TestDebugStream(t *testing.T) {
	h := newHarness(t)
	h.settings(t, `{"env": {"GITHUB_TOKEN": "ABRICANARYDEBUG0000000001"}}`)
	_, plain, _ := h.run("scan")
	code, stdout, stderr := h.run("scan", "--debug")
	if code != exitOK || stdout != plain {
		t.Fatalf("--debug must not change standard output (exit %d)", code)
	}
	if !strings.Contains(stderr, `level=DEBUG msg="scan finished"`) {
		t.Fatalf("stderr = %q", stderr)
	}
	if strings.Contains(stderr+stdout, "ABRICANARY") {
		t.Fatal("an env value reached an output")
	}
}

// project lays a project under the home with a shared settings file that allows Bash.
func (h *harness) project(t *testing.T) string {
	t.Helper()
	dir := filepath.Join(h.home, "projects", "app")
	if err := os.MkdirAll(filepath.Join(dir, ".claude"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, ".claude", "settings.json"), []byte(`{"permissions": {"allow": ["Bash"], "defaultMode": "default"}}`), 0o600); err != nil {
		t.Fatal(err)
	}
	return dir
}

func (h *harness) write(t *testing.T, rel, content string) string {
	t.Helper()
	path := filepath.Join(h.d.root, rel)
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

// TestStateFileProblem: a state file that is missing, malformed, unreadable or over a limit makes
// trust unknown and the unassessed list say so, never empty; the scan exits 0 (spec FR-228).
func TestStateFileProblem(t *testing.T) {
	statePath := func(h *harness) string { return filepath.Join(h.home, ".claude.json") }
	tests := []struct {
		name  string
		setup func(t *testing.T, h *harness)
		trust string
		list  string
	}{
		{"missing", func(*testing.T, *harness) {}, "Claude Code's state file was not found", "could not be listed: Claude Code's state file was not found"},
		{"malformed", func(t *testing.T, h *harness) { h.write(t, "Users/test/.claude.json", `{"projects": {`) }, "a configuration file or field is malformed", "could not be listed: a configuration file or field is malformed"},
		{"too deep", func(t *testing.T, h *harness) {
			h.write(t, "Users/test/.claude.json", `{"x":`+strings.Repeat(`[`, 40)+strings.Repeat(`]`, 40)+`}`)
		}, "a file is larger or more deeply nested than Abri reads", "could not be listed: a file is larger or more deeply nested than Abri reads"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			h := newHarness(t)
			project := h.project(t)
			tt.setup(t, h)
			code, stdout, stderr := h.run("scan", "--project", project)
			if code != exitOK || stderr != "" {
				t.Fatalf("exit %d, stderr %q", code, stderr)
			}
			for _, want := range []string{"workspace trust: unknown (" + tt.trust, tt.list} {
				if !strings.Contains(stdout, want) {
					t.Errorf("stdout lacks %q:\n%s", want, stdout)
				}
			}
			if strings.Contains(stdout, "No findings.") {
				t.Errorf("an undecided trust must not read as an empty result:\n%s", stdout)
			}
		})
	}
	t.Run("unreadable", func(t *testing.T) {
		if os.Geteuid() == 0 {
			t.Skip("root reads everything")
		}
		h := newHarness(t)
		project := h.project(t)
		h.write(t, "Users/test/.claude.json", `{}`)
		if err := os.Chmod(statePath(h), 0); err != nil {
			t.Fatal(err)
		}
		code, stdout, stderr := h.run("scan", "--project", project)
		if code != exitOK || stderr != "" || !strings.Contains(stdout, "could not be listed: a settings file cannot be read") {
			t.Fatalf("exit %d, stderr %q, stdout:\n%s", code, stderr, stdout)
		}
	})
}

// TestManagedProblem: a managed source that cannot be parsed or decided makes the permission
// results unknown, with the reason and the sources named; the scan exits 0.
func TestManagedProblem(t *testing.T) {
	managed := "Library/Application Support/ClaudeCode/managed-settings.json"
	t.Run("malformed", func(t *testing.T) {
		h := newHarness(t)
		h.settings(t, `{"permissions": {"allow": ["Bash"], "defaultMode": "default"}}`)
		h.write(t, managed, `{"permissions": `)
		code, stdout, stderr := h.run("scan")
		if code != exitOK || stderr != "" {
			t.Fatalf("exit %d, stderr %q", code, stderr)
		}
		for _, want := range []string{
			"managed settings: could not be decided: a configuration file or field is malformed (/Library/Application Support/ClaudeCode/managed-settings.json)",
			"Claude Code refuses to start when a managed settings source cannot be parsed",
			"Could not decide",
		} {
			if !strings.Contains(stdout, want) {
				t.Errorf("stdout lacks %q:\n%s", want, stdout)
			}
		}
		if strings.Contains(stdout, "CC-EXEC-001 v6 ") && strings.Contains(stdout, "HIGH") {
			t.Errorf("no finding may be claimed while the managed tier is undecided:\n%s", stdout)
		}
	})
	t.Run("a profile is not interpreted", func(t *testing.T) {
		h := newHarness(t)
		h.settings(t, `{"permissions": {"allow": ["Bash"], "defaultMode": "default"}}`)
		h.write(t, "Library/Managed Preferences/com.anthropic.claudecode.plist", "")
		code, stdout, stderr := h.run("scan")
		if code != exitOK || stderr != "" || !strings.Contains(stdout, "a managed configuration profile is present, and Abri does not read it") {
			t.Fatalf("exit %d, stderr %q, stdout:\n%s", code, stderr, stdout)
		}
	})
}

// TestLauncherProblem: a claude program that Abri cannot map gives an unknown version with its
// reason and no failure.
func TestLauncherProblem(t *testing.T) {
	h := newHarness(t)
	h.settings(t, `{"permissions": {"allow": ["Bash"], "defaultMode": "default"}}`)
	h.write(t, "tools/bin/claude", "#!/bin/sh\n")
	h.env["PATH"] = filepath.Join(h.d.root, "tools", "bin")
	code, stdout, stderr := h.run("scan")
	if code != exitOK || stderr != "" {
		t.Fatalf("exit %d, stderr %q", code, stderr)
	}
	for _, want := range []string{
		"Claude Code version unknown\n  version not read: the claude program is not in an install layout Abri reads\n",
		"updates: /tools/bin/claude: not known (the claude program is not in an install layout Abri reads)",
	} {
		if !strings.Contains(stdout, want) {
			t.Errorf("stdout lacks %q:\n%s", want, stdout)
		}
	}
	h.env["PATH"] = filepath.Join(h.d.root, "empty")
	code, stdout, stderr = h.run("scan")
	if code != exitOK || stderr != "" || !strings.Contains(stdout, "version not read: no claude program was found on the search path") {
		t.Fatalf("no launcher: exit %d, stderr %q, stdout:\n%s", code, stderr, stdout)
	}
}

// TestSensitiveProblem: a credential location that cannot be checked or decided is unknown with
// its reason and never read as safe; the scan exits 0, and no content of any key reaches either
// stream (spec FR-228b).
func TestSensitiveProblem(t *testing.T) {
	const content = "PRIVATE-KEY-SENTINEL-4711"
	anyShell := `{"permissions": {"allow": ["Bash"], "defaultMode": "default"}}`
	t.Run("permission bits that deny", func(t *testing.T) {
		if os.Geteuid() == 0 {
			t.Skip("root reads everything")
		}
		h := newHarness(t)
		h.settings(t, anyShell)
		key := h.write(t, "Users/test/.ssh/id_ed25519", content)
		if err := os.Chmod(key, 0); err != nil {
			t.Fatal(err)
		}
		code, stdout, stderr := h.run("scan")
		if code != exitOK || stderr != "" {
			t.Fatalf("exit %d, stderr %q", code, stderr)
		}
		for _, want := range []string{"CC-FILE-001 v5", "does not read access control lists", "~/.ssh/id_ed25519"} {
			if !strings.Contains(stdout, want) {
				t.Errorf("stdout lacks %q:\n%s", want, stdout)
			}
		}
		if strings.Contains(stdout, "can read your keys") {
			t.Errorf("an undecided key must not be reported as readable:\n%s", stdout)
		}
	})
	t.Run("a directory that is a link", func(t *testing.T) {
		h := newHarness(t)
		h.settings(t, anyShell)
		h.write(t, "elsewhere/id_ed25519", content)
		if err := os.Symlink(filepath.Join(filepath.Dir(h.home), "elsewhere"), filepath.Join(h.home, ".ssh")); err != nil {
			t.Fatal(err)
		}
		code, stdout, stderr := h.run("scan")
		if code != exitOK || stderr != "" || !strings.Contains(stdout, "symbolic link, which Abri does not follow") {
			t.Fatalf("exit %d, stderr %q, stdout:\n%s", code, stderr, stdout)
		}
		if strings.Contains(stdout, "No findings.") || strings.Contains(stdout, content) {
			t.Errorf("stdout:\n%s", stdout)
		}
	})
	t.Run("a readable key is reported without its content", func(t *testing.T) {
		h := newHarness(t)
		h.settings(t, anyShell)
		h.write(t, "Users/test/.ssh/id_ed25519", content)
		code, stdout, stderr := h.run("scan", "--debug")
		if code != exitOK || !strings.Contains(stdout, "CC-FILE-001 v5") || !strings.Contains(stdout, "you can read it") {
			t.Fatalf("exit %d, stdout:\n%s", code, stdout)
		}
		if strings.Contains(stdout, content) || strings.Contains(stderr, content) {
			t.Errorf("key content reached an output stream:\nstdout:\n%s\nstderr:\n%s", stdout, stderr)
		}
	})
}

// TestSandboxKeyProblem: a sandbox key of the wrong type leaves every result it could change
// unknown, with the reason; the scan exits 0 (spec FR-228b).
func TestSandboxKeyProblem(t *testing.T) {
	h := newHarness(t)
	h.settings(t, `{"sandbox": {"enabled": "yes"}, "permissions": {"defaultMode": "default"}}`)
	code, stdout, stderr := h.run("scan")
	if code != exitOK || stderr != "" {
		t.Fatalf("exit %d, stderr %q", code, stderr)
	}
	for _, want := range []string{"Could not decide", "CC-EXEC-001 v6", "CC-EXEC-002 v4", "a configuration file or field is malformed"} {
		if !strings.Contains(stdout, want) {
			t.Errorf("stdout lacks %q:\n%s", want, stdout)
		}
	}
	if strings.Contains(stdout, "No findings.") {
		t.Errorf("an undecided sandbox must not read as an empty result:\n%s", stdout)
	}
}

type recordingAgent struct {
	app.Agent
	request *facts.ScanRequest
}

func (a recordingAgent) Scan(ctx context.Context, req facts.ScanRequest) (facts.AgentResult, error) {
	*a.request = req
	return a.Agent.Scan(ctx, req)
}

func TestPluginCacheOverridePresence(t *testing.T) {
	for _, tc := range []struct {
		name, value string
		present     bool
	}{
		{name: "absent"},
		{name: "empty", present: true},
		{name: "nonempty", value: "sensitive-cache-path", present: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			h := newHarness(t)
			if tc.present {
				h.env["CLAUDE_CODE_PLUGIN_CACHE_DIR"] = tc.value
			}
			var captured facts.ScanRequest
			h.d.wrapAgent = func(a app.Agent) app.Agent { return recordingAgent{Agent: a, request: &captured} }
			code, stdout, stderr := h.run("scan")
			if code != exitOK || captured.PluginCacheOverride != tc.present {
				t.Fatalf("exit %d, override present %v, stderr %q", code, captured.PluginCacheOverride, stderr)
			}
			if _, ok := captured.Env["CLAUDE_CODE_PLUGIN_CACHE_DIR"]; ok || strings.Contains(stdout, "sensitive-cache-path") || strings.Contains(stderr, "sensitive-cache-path") {
				t.Fatal("override value escaped into scan request or output")
			}
		})
	}
}

func (h *harness) putFile(t *testing.T, rel, content string) {
	t.Helper()
	path := filepath.Join(h.home, rel)
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
}

func TestFR3B10TerminalInventory(t *testing.T) {
	h := newHarness(t)
	h.settings(t, `{"enabledPlugins": {"tool@market": true}}`)
	install := filepath.Join(h.home, ".claude", "plugins", "cache", "tool")
	h.putFile(t, ".claude/plugins/cache/tool/.claude-plugin/plugin.json", `{"version": "1.0.0"}`)
	h.putFile(t, ".claude/plugins/cache/tool/skills/review/SKILL.md", "body that must not be read")
	h.putFile(t, ".claude/plugins/installed_plugins.json", `{"plugins": {"tool@market": [{"scope": "user", "installPath": "`+install+`", "version": "1.0.0"}]}}`)
	h.putFile(t, ".claude/plugins/known_marketplaces.json", `{"market": {"source": {"source": "github", "repo": "o/r"}}}`)

	code, plain, stderr := h.run("scan")
	if code != exitOK || stderr != "" {
		t.Fatalf("exit %d, stderr %q", code, stderr)
	}
	code, detailed, stderr := h.run("scan", "--versions")
	if code != exitOK || stderr != "" {
		t.Fatalf("--versions: exit %d, stderr %q", code, stderr)
	}
	if !strings.Contains(plain, "plugin tool from market (user): enabled; version 1.0.0 (configured, manifest)") {
		t.Errorf("the default report must give each plugin's version state and source:\n%s", plain)
	}
	if strings.Contains(plain, "skill review") || !strings.Contains(detailed, "    skill review: version unknown") {
		t.Errorf("component detail belongs behind --versions only:\n%s\n---\n%s", plain, detailed)
	}
	var extra []string
	for _, line := range strings.Split(detailed, "\n") {
		if !strings.Contains(plain+"\n", line+"\n") {
			extra = append(extra, line)
		}
	}
	// --versions adds the component line and lists the plugin's skill among the instruction files.
	allowed := []string{"    skill review", "  plugin tool skill "}
	if len(extra) != 2 || !strings.HasPrefix(extra[0], allowed[0]) && !strings.HasPrefix(extra[1], allowed[0]) ||
		!strings.HasPrefix(extra[0], allowed[1]) && !strings.HasPrefix(extra[1], allowed[1]) {
		t.Errorf("--versions may add component and instruction file lines only, added %q", extra)
	}
}

func TestVersionsFlagIsUsage(t *testing.T) {
	if !strings.Contains(usage, "--versions") {
		t.Errorf("usage does not name --versions: %s", usage)
	}
}

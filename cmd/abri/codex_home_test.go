package main

import (
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/volodymyrdovhan/abri/internal/facts"
	"github.com/volodymyrdovhan/abri/internal/safefs"
)

// --codex-home protects that home's secrets in the Claude Code scan as well.
func TestCodexHomeFlagReachesTheClaudeCodeScan(t *testing.T) {
	h := newHarness(t)
	project := filepath.Join(h.home, "work")
	for name, content := range map[string]string{
		".git/HEAD": "", "CLAUDE.md": "@codex/secrets/other.md\n@codex/plain.md\n", "codex/secrets/other.md": "CANARY", "codex/plain.md": "x",
	} {
		full := filepath.Join(project, filepath.FromSlash(name))
		if err := os.MkdirAll(filepath.Dir(full), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(full, []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	var opened []string
	h.d.wrapObserve = func(next func(safefs.Op, string)) func(safefs.Op, string) {
		return func(op safefs.Op, p string) {
			if op == safefs.OpOpen {
				opened = append(opened, p)
			}
			next(op, p)
		}
	}
	if code, _, stderr := h.run("scan", "--project", project, "--codex-home", filepath.Join(project, "codex")); code != exitOK {
		t.Fatalf("exit %d: %s", code, stderr)
	}
	if !slices.ContainsFunc(opened, func(p string) bool { return strings.HasSuffix(p, "/codex/plain.md") }) {
		t.Errorf("the ordinary import was not read: %v", opened)
	}
	if slices.ContainsFunc(opened, func(p string) bool { return strings.Contains(p, "/secrets/") }) {
		t.Errorf("opened %v", opened)
	}
}

// --antigravity-home assesses that folder and protects its private files in every agent's scan. The
// folder lies in the project, where an import of Claude Code and a link that Codex follows lead to it.
func TestAntigravityHomeFlag(t *testing.T) {
	h := newHarness(t)
	project := filepath.Join(h.home, "work")
	other := filepath.Join(project, "other")
	for name, content := range map[string]string{
		"work/.git/HEAD": "", "work/CLAUDE.md": "@other/antigravity-cli/brain/a.md\n@other/plain.md\n",
		"work/other/antigravity-cli/settings.json": `{"toolPermission": "always-proceed"}`, "work/other/plain.md": "x",
		"work/other/antigravity-cli/brain/a.md": "CANARY", "work/other/antigravity-cli/brain/b.md": "CANARY",
		".gemini/antigravity-cli/settings.json": `{"toolPermission": "strict"}`, ".codex/config.toml": "",
	} {
		h.putFile(t, name, content)
	}
	if err := os.Symlink("other/antigravity-cli/brain/b.md", filepath.Join(project, "AGENTS.md")); err != nil {
		t.Fatal(err)
	}
	var opened []string
	h.d.wrapObserve = func(next func(safefs.Op, string)) func(safefs.Op, string) {
		return func(op safefs.Op, p string) {
			if op == safefs.OpOpen {
				opened = append(opened, p)
			}
			next(op, p)
		}
	}
	_, stdout, _ := h.run("scan", "--project", project)
	if strings.Contains(stdout, "AG-EXEC-001") {
		t.Errorf("the default home is strict:\n%s", stdout)
	}
	opened = nil
	_, stdout, _ = h.run("scan", "--project", project, "--antigravity-home", other)
	if !strings.Contains(stdout, "AG-EXEC-001") {
		t.Errorf("the named home was not assessed:\n%s", stdout)
	}
	if !slices.ContainsFunc(opened, func(p string) bool { return strings.HasSuffix(p, "/other/plain.md") }) {
		t.Errorf("the ordinary import was not read: %v", opened)
	}
	if slices.ContainsFunc(opened, func(p string) bool { return strings.Contains(p, "/brain/") }) {
		t.Errorf("opened %v", opened)
	}
}

// The scans of a home that --antigravity-home names are kept apart from those of the default home, and
// diff compares them only when it is given the same folder.
func TestAntigravityHomeDiff(t *testing.T) {
	h := tracked(t)
	project, other := filepath.Join(h.home, "work"), filepath.Join(h.home, "other")
	const strict, always = `{"toolPermission": "strict"}`, `{"toolPermission": "always-proceed"}`
	h.putFile(t, "work/README.md", "x")
	h.putFile(t, ".gemini/antigravity-cli/settings.json", strict)
	h.putFile(t, "other/antigravity-cli/settings.json", strict)
	h.firstScan(t, "--project", project)
	h.firstScan(t, "--project", project, "--antigravity-home", other)
	h.putFile(t, "other/antigravity-cli/settings.json", always)
	h.d.now = func() time.Time { return time.Date(2026, 12, 26, 12, 0, 0, 0, time.UTC) }
	h.firstScan(t, "--project", project)
	h.firstScan(t, "--project", project, "--antigravity-home", other)

	shells := func(args ...string) int {
		path := filepath.Join(h.tree(t), "diff.json")
		code, stdout, stderr := h.run(append([]string{"diff", "--project", project, "--json", path}, args...)...)
		if code != exitOK || stderr != "" || strings.Contains(stdout, facts.AntigravityHomeScope) {
			t.Fatalf("exit %d, stderr %q:\n%s", code, stderr, stdout)
		}
		n := 0
		for _, ch := range diffDocument(t, path).Changes.Changes {
			if ch.Kind == facts.KindCapabilityShell && ch.Direction == facts.DirectionWidened {
				n++
			}
		}
		return n
	}
	if n := shells("--antigravity-home", other); n != 1 {
		t.Errorf("the named home has %d widened shell entries, want 1", n)
	}
	if n := shells(); n != 0 {
		t.Errorf("the default home has %d widened shell entries, want none", n)
	}
}

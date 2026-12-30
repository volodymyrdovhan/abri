package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/volodymyrdovhan/abri/internal/safefs"
)

// HOME may name the home folder in another letter case than the disk does. The reports still show ~,
// and imports, trust, the search path and plugin records in either spelling are understood (review N1).
func TestHomeInAnotherLetterCase(t *testing.T) {
	report := func(named string) (string, []string) {
		h := newHarness(t)
		typed := filepath.Join(filepath.Dir(h.home), named)
		if _, err := os.Stat(typed); err != nil {
			t.Skipf("this volume tells letter case apart: %v", err)
		}
		install := filepath.Join(typed, ".claude", "plugins", "cache", "m", "p", "1.0.0")
		for name, content := range map[string]string{
			".git/HEAD": "", "CLAUDE.md": "@~/file.md\n@" + typed + "/other.md\n", "file.md": "x", "other.md": "x",
			".claude.json":                           `{"projects": {}}`,
			".claude/settings.json":                  `{"permissions": {"allow": ["Read(~/**)"]}, "env": {"CLAUDE_CONFIG_DIR": "` + typed + `/.claude"}}`,
			".ssh/id_rsa":                            "CANARY",
			".claude/plugins/installed_plugins.json": `{"version": 2, "plugins": {"p@m": [{"scope": "user", "installPath": "` + install + `", "version": "1.0.0"}]}}`,
			".claude/plugins/cache/m/p/1.0.0/.claude-plugin/plugin.json": `{"name": "p"}`,
			".local/bin/claude": "",
		} {
			full := filepath.Join(h.home, filepath.FromSlash(name))
			if err := os.MkdirAll(filepath.Dir(full), 0o755); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(full, []byte(content), 0o600); err != nil {
				t.Fatal(err)
			}
		}
		h.d.home = func() (string, error) { return typed, nil }
		h.env["PATH"] = filepath.Join(typed, ".local", "bin")
		h.env["CLAUDE_CONFIG_DIR"] = filepath.Join(typed, ".claude")
		var opened []string
		h.d.wrapObserve = func(next func(safefs.Op, string)) func(safefs.Op, string) {
			return func(op safefs.Op, p string) {
				if op == safefs.OpOpen {
					opened = append(opened, strings.TrimPrefix(p, h.home))
				}
				next(op, p)
			}
		}
		_, stdout, stderr := h.run("scan", "--project", typed, "--json", "-")
		if strings.Contains(strings.ToLower(stdout+stderr), "/users/test") {
			t.Errorf("HOME=%s: the report shows the home's full path", named)
		}
		return stdout, opened
	}
	want, _ := report("test")
	got, opened := report("Test")
	if got != want {
		t.Errorf("the report depends on the letter case of HOME:\n%s\nwant\n%s", got, want)
	}
	for _, name := range []string{"/file.md", "/other.md", "/.claude/plugins/cache/m/p/1.0.0/.claude-plugin/plugin.json"} {
		found := false
		for _, p := range opened {
			found = found || p == name
		}
		if !found {
			t.Errorf("%s was not read: %v", name, opened)
		}
	}
	if !strings.Contains(got, "trust-not-persisted") {
		t.Error("trust in the home folder is not unknown")
	}
}

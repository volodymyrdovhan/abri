package main

import (
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/volodymyrdovhan/abri/internal/safefs"
)

// TestLinuxFixtures scans each invented Linux system of testdata/linux with the Linux platform and
// compares the terminal output with expected.txt. ABRI_UPDATE_GOLDENS=1 rewrites them.
func TestLinuxFixtures(t *testing.T) {
	for _, name := range []string{"open", "sandbox", "sandbox-required", "managed"} {
		t.Run(name, func(t *testing.T) {
			fixture := filepath.Join("..", "..", "testdata", "linux", name)
			root, err := filepath.EvalSymlinks(t.TempDir())
			if err != nil {
				t.Fatal(err)
			}
			err = filepath.WalkDir(fixture, func(path string, entry fs.DirEntry, err error) error {
				rel, _ := filepath.Rel(fixture, path)
				if err != nil || rel == "expected.txt" {
					return err
				}
				if entry.IsDir() {
					return os.MkdirAll(filepath.Join(root, rel), 0o700)
				}
				data, err := os.ReadFile(path)
				if err != nil {
					return err
				}
				return os.WriteFile(filepath.Join(root, rel), data, 0o600)
			})
			if err != nil {
				t.Fatal(err)
			}
			home := filepath.Join(root, "home", "alex")
			h := newHarness(t)
			h.d.goos, h.d.root = "linux", root
			h.d.home = func() (string, error) { return home, nil }

			code, stdout, stderr := h.run("scan", "--project", filepath.Join(home, "work", "app"))
			if code == exitFailed || code == exitUsage || stderr != "" {
				t.Fatalf("exit %d, stderr %q", code, stderr)
			}
			if strings.Contains(stdout, "ABRICANARY") {
				t.Fatal("a credential reached the output")
			}
			output := strings.ReplaceAll(stdout, root, "{fixture}")
			golden := filepath.Join(fixture, "expected.txt")
			if os.Getenv("ABRI_UPDATE_GOLDENS") == "1" {
				if err := os.WriteFile(golden, []byte(output), 0o644); err != nil {
					t.Fatal(err)
				}
			}
			want, err := os.ReadFile(golden)
			if err != nil {
				t.Fatal(err)
			}
			if output != string(want) {
				t.Errorf("output differs from %s:\n%s", golden, output)
			}
		})
	}
}

// A first scan on a new Linux home saves its snapshot, and the next finds it.
func TestLinuxSnapshot(t *testing.T) {
	h := newHarness(t)
	h.d.goos, h.tracking = "linux", true
	for _, args := range [][]string{{"scan"}, {"diff"}} {
		code, stdout, stderr := h.run(args...)
		if code != exitOK || stderr != "" {
			t.Fatalf("%v: exit %d, stdout %q, stderr %q", args, code, stdout, stderr)
		}
	}
	if _, err := os.Stat(filepath.Join(h.home, ".abri", "snapshots")); err != nil {
		t.Fatal(err)
	}
}

// Both configuration homes' credential files and the SSH key are reported and never opened, however
// the scan is led to them: an import, a link, a second name or a custom home.
func TestLinuxCredentialsAreNeverOpened(t *testing.T) {
	h := newHarness(t)
	h.d.goos, h.tracking = "linux", true
	const canary = "ABRICANARYLINUXCRED0000001"
	credentials := []string{".claude/.credentials.json", "alt/.credentials.json", ".ssh/id_ed25519"}
	for _, name := range credentials {
		h.putFile(t, name, canary)
	}
	h.putFile(t, ".claude/settings.json", `{"permissions": {"allow": ["Bash"], "defaultMode": "default"}}`)
	h.putFile(t, "alt/settings.json", `{"permissions": {"defaultMode": "default"}}`)
	h.putFile(t, "work/.git/HEAD", "")
	h.putFile(t, "work/CLAUDE.md", "@plain.md\n@linked.md\n@hard.md\n@~/.claude/.credentials.json\n@~/alt/.credentials.json\n")
	h.putFile(t, "work/plain.md", "plain")
	h.putFile(t, ".codex/config.toml", "")
	project := filepath.Join(h.home, "work")
	for link, target := range map[string]string{"work/linked.md": "alt/.credentials.json", "work/AGENTS.md": ".ssh/id_ed25519"} {
		if err := os.Symlink(filepath.Join(h.home, target), filepath.Join(h.home, link)); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.Link(filepath.Join(h.home, ".claude/.credentials.json"), filepath.Join(project, "hard.md")); err != nil {
		t.Fatal(err)
	}
	var secrets []os.FileInfo
	for _, name := range credentials {
		info, err := os.Stat(filepath.Join(h.home, name))
		if err != nil {
			t.Fatal(err)
		}
		secrets = append(secrets, info)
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

	reports := t.TempDir()
	jsonPath, htmlPath := filepath.Join(reports, "r.json"), filepath.Join(reports, "r.html")
	var outputs strings.Builder
	// The second round compares with the snapshot of the first.
	scope := []string{"--project", project, "--config-dir", filepath.Join(h.home, ".claude"), "--config-dir", filepath.Join(h.home, "alt")}
	for _, args := range [][]string{
		append([]string{"scan", "--json", jsonPath, "--html", htmlPath}, scope...),
		append([]string{"diff"}, scope...),
		append([]string{"scan"}, scope...),
		// The default home's file is still checked when only another home is assessed.
		{"scan", "--config-dir", filepath.Join(h.home, "alt")},
	} {
		// Each scan is checked against its own reports, never an earlier one's.
		own := ""
		if args[0] == "scan" {
			if !slices.Contains(args, "--json") {
				args = append(args, "--json", filepath.Join(t.TempDir(), "r.json"))
			}
			own = args[slices.Index(args, "--json")+1]
		}
		code, stdout, stderr := h.run(args...)
		if code == exitFailed || code == exitUsage {
			t.Fatalf("%v: exit %d, stderr %q", args, code, stderr)
		}
		for _, name := range credentials[:2] {
			if own != "" && !strings.Contains(stdout+fileText(t, own), "~/"+name) {
				t.Errorf("%v: %s is not reported", args, name)
			}
		}
		outputs.WriteString(stdout + stderr)
		if own != "" {
			outputs.WriteString(fileText(t, own))
		}
	}

	if !slices.ContainsFunc(opened, func(p string) bool { return strings.HasSuffix(p, "plain.md") }) {
		t.Fatalf("the ordinary import was not read: %v", opened)
	}
	for _, p := range opened {
		info, err := os.Stat(p)
		if filepath.Base(p) == ".credentials.json" || filepath.Base(p) == "id_ed25519" ||
			err == nil && slices.ContainsFunc(secrets, func(s os.FileInfo) bool { return os.SameFile(s, info) }) {
			t.Errorf("a credential was opened: %s", p)
		}
	}

	outputs.WriteString(fileText(t, htmlPath))
	snapshots := 0
	err := filepath.WalkDir(filepath.Join(h.home, ".abri"), func(path string, entry fs.DirEntry, err error) error {
		if err != nil || entry.IsDir() {
			return err
		}
		snapshots++
		outputs.WriteString(fileText(t, path))
		return nil
	})
	if err != nil || snapshots == 0 {
		t.Fatalf("no snapshot to check: %v", err)
	}
	if strings.Contains(outputs.String(), "ABRICANARY") {
		t.Fatal("a credential reached an output")
	}
}

func fileText(t *testing.T, path string) string {
	t.Helper()
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	return string(data)
}

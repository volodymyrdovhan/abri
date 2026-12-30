package main

import (
	"bytes"
	"errors"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"syscall"
	"testing"

	"github.com/volodymyrdovhan/abri/internal/reportfile"
	"github.com/volodymyrdovhan/abri/internal/safefs"
)

// The report-writing contract (spec FR-401, FR-412 to FR-414, SC-405): every refusal and failure
// case, each checking the exit status, the line on standard error, that nothing was changed, that
// no temporary file is left, and which reports the "Reports written" section lists.

const settingsText = `{"permissions": {"allow": ["Bash"], "defaultMode": "default"}}`

// tree is a folder under the harness root for the files of one case.
func (h *harness) tree(t *testing.T) string {
	t.Helper()
	dir := filepath.Join(h.d.root, "out")
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	return dir
}

func put(t *testing.T, path, content string) string {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(content), 0o644); err != nil {
		t.Fatal(err)
	}
	return path
}

func mustRead(t *testing.T, path string) string {
	t.Helper()
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	return string(data)
}

// writtenLines are the files the "Reports written" section lists, in order.
func writtenLines(output string) []string {
	var out []string
	for _, line := range strings.Split(output, "\n") {
		if strings.HasPrefix(line, "  JSON report: ") || strings.HasPrefix(line, "  HTML report: ") {
			out = append(out, strings.TrimPrefix(line, "  "))
		}
	}
	return out
}

// noTemporaryFiles checks that none of the folders holds a leftover temporary report file.
func noTemporaryFiles(t *testing.T, dirs ...string) {
	t.Helper()
	for _, dir := range dirs {
		entries, err := os.ReadDir(dir)
		if err != nil {
			continue
		}
		for _, e := range entries {
			if strings.HasPrefix(e.Name(), ".abri-") {
				t.Errorf("temporary file %s left in %s", e.Name(), dir)
			}
		}
	}
}

// refused checks one refused report: exit 1, one standard-error line that names the report and the
// reason class, and nothing else on standard error.
func refused(t *testing.T, code int, stderr, kind string, reason reportfile.Reason) {
	t.Helper()
	if code != exitFailed {
		t.Errorf("exit %d, want %d", code, exitFailed)
	}
	want := "abri: " + kind + " report "
	var lines []string
	for _, line := range strings.Split(strings.TrimSpace(stderr), "\n") {
		if strings.HasPrefix(line, want) {
			lines = append(lines, line)
		}
	}
	if len(lines) != 1 || !strings.Contains(lines[0], " was not written: "+string(reason)+" (") {
		t.Errorf("stderr = %q, want one %s line with reason %s", stderr, kind, reason)
	}
}

func TestSC405ReportFailures(t *testing.T) {
	t.Run("a symbolic link as the target", func(t *testing.T) {
		h := newHarness(t)
		dir := h.tree(t)
		victim := put(t, filepath.Join(dir, "victim.txt"), "victim")
		link := filepath.Join(dir, "r.html")
		if err := os.Symlink(victim, link); err != nil {
			t.Fatal(err)
		}
		code, stdout, stderr := h.run("scan", "--html", link)
		refused(t, code, stderr, "HTML", reportfile.ReasonSymlink)
		if mustRead(t, victim) != "victim" {
			t.Error("the link's target was changed")
		}
		if got, err := os.Readlink(link); err != nil || got != victim {
			t.Errorf("the link was changed: %q, %v", got, err)
		}
		if len(writtenLines(stdout)) != 0 {
			t.Errorf("nothing was written, yet:\n%s", stdout)
		}
		noTemporaryFiles(t, dir)
	})

	t.Run("a folder as the target", func(t *testing.T) {
		h := newHarness(t)
		dir := h.tree(t)
		code, _, stderr := h.run("scan", "--json", dir)
		refused(t, code, stderr, "JSON", reportfile.ReasonNotRegular)
		noTemporaryFiles(t, dir, filepath.Dir(dir))
	})

	t.Run("a named pipe as the target", func(t *testing.T) {
		h := newHarness(t)
		pipe := filepath.Join(h.tree(t), "pipe")
		if err := syscall.Mkfifo(pipe, 0o600); err != nil {
			t.Fatal(err)
		}
		code, _, stderr := h.run("scan", "--html", pipe)
		refused(t, code, stderr, "HTML", reportfile.ReasonNotRegular)
	})

	t.Run("a missing folder", func(t *testing.T) {
		h := newHarness(t)
		target := filepath.Join(h.tree(t), "missing", "r.html")
		code, _, stderr := h.run("scan", "--html", target)
		refused(t, code, stderr, "HTML", reportfile.ReasonDirectoryMissing)
		if _, err := os.Lstat(filepath.Dir(target)); err == nil {
			t.Error("a folder was created")
		}
	})

	t.Run("a read-only folder", func(t *testing.T) {
		if os.Geteuid() == 0 {
			t.Skip("permissions do not bind the superuser")
		}
		h := newHarness(t)
		dir := filepath.Join(h.tree(t), "ro")
		if err := os.Mkdir(dir, 0o500); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = os.Chmod(dir, 0o755) })
		code, _, stderr := h.run("scan", "--html", filepath.Join(dir, "r.html"))
		refused(t, code, stderr, "HTML", reportfile.ReasonPermissionDenied)
		noTemporaryFiles(t, dir)
	})

	t.Run("a non-ASCII name that does not exist yet", func(t *testing.T) {
		h := newHarness(t)
		dir := h.tree(t)
		code, _, stderr := h.run("scan", "--html", filepath.Join(dir, "résumé.html"))
		refused(t, code, stderr, "HTML", reportfile.ReasonAmbiguousName)
		noTemporaryFiles(t, dir)
	})

	// Each of these names a file that the scan reads or checks as a source.
	sources := []struct {
		name  string
		setup func(t *testing.T, h *harness, dir string) (target string, extra []string)
	}{
		{"a settings file", func(t *testing.T, h *harness, _ string) (string, []string) {
			return h.write(t, "Users/test/.claude/settings.json", settingsText), nil
		}},
		{"a source reached through a symbolic link to its folder", func(t *testing.T, h *harness, dir string) (string, []string) {
			h.write(t, "Users/test/.claude/settings.json", settingsText)
			link := filepath.Join(dir, "claude-link")
			if err := os.Symlink(filepath.Join(h.home, ".claude"), link); err != nil {
				t.Fatal(err)
			}
			return filepath.Join(link, "settings.json"), nil
		}},
		{"a hard link to a source", func(t *testing.T, h *harness, dir string) (string, []string) {
			src := h.write(t, "Users/test/.claude/settings.json", settingsText)
			alias := filepath.Join(dir, "alias.html")
			if err := os.Link(src, alias); err != nil {
				t.Fatal(err)
			}
			return alias, nil
		}},
		{"the destination of a link that is a source", func(t *testing.T, h *harness, dir string) (string, []string) {
			destination := put(t, filepath.Join(dir, "real-settings.json"), settingsText)
			if err := os.MkdirAll(filepath.Join(h.home, ".claude"), 0o755); err != nil {
				t.Fatal(err)
			}
			if err := os.Symlink(destination, filepath.Join(h.home, ".claude", "settings.json")); err != nil {
				t.Fatal(err)
			}
			return destination, nil
		}},
		{"a source that does not exist", func(_ *testing.T, h *harness, _ string) (string, []string) {
			return filepath.Join(h.home, ".claude", "settings.json"), nil
		}},
		{"an optional instruction file that does not exist", func(_ *testing.T, h *harness, _ string) (string, []string) {
			return filepath.Join(h.home, ".claude", "CLAUDE.md"), nil
		}},
		{"a source below a missing file's link", func(t *testing.T, h *harness, dir string) (string, []string) {
			link := filepath.Join(dir, "claude-link")
			if err := os.Symlink(filepath.Join(h.home, ".claude"), link); err != nil {
				t.Fatal(err)
			}
			return filepath.Join(link, "settings.json"), nil
		}},
		{"a plugin file below a protected name", func(t *testing.T, h *harness, _ string) (string, []string) {
			if err := os.CopyFS(filepath.Join(h.home, ".claude"), os.DirFS("../../testdata/fixtures/plugin-canary-components/user/.claude")); err != nil {
				t.Fatal(err)
			}
			// The fixture names its home with a placeholder that the fixture harness expands.
			record := filepath.Join(h.home, ".claude", "plugins", "installed_plugins.json")
			if err := os.WriteFile(record, []byte(strings.ReplaceAll(mustRead(t, record), "{home}", h.home)), 0o600); err != nil {
				t.Fatal(err)
			}
			return filepath.Join(h.home, ".claude", "plugins", "cache", "market", "tool", "1.0.0", "hooks", "0123456789abcdef0123456789abcdef01234567", "hooks.json"), nil
		}},
		{"a file named as the project", func(t *testing.T, _ *harness, dir string) (string, []string) {
			file := put(t, filepath.Join(dir, "not-a-folder.txt"), "x")
			return file, []string{"--project", file}
		}},
		{"a file named as the configuration home", func(t *testing.T, _ *harness, dir string) (string, []string) {
			file := put(t, filepath.Join(dir, "home-file.txt"), "x")
			return file, []string{"--config-dir", file}
		}},
	}
	for _, tc := range sources {
		for _, flag := range []string{"--json", "--html"} {
			t.Run("source: "+tc.name+" "+flag, func(t *testing.T) {
				h := newHarness(t)
				dir := h.tree(t)
				target, extra := tc.setup(t, h, dir)
				before, existed := "", false
				if data, err := os.ReadFile(target); err == nil {
					before, existed = string(data), true
				}
				code, stdout, stderr := h.run(append([]string{"scan", flag, target}, extra...)...)
				kind := map[string]string{"--json": "JSON", "--html": "HTML"}[flag]
				refused(t, code, stderr, kind, reportfile.ReasonIsSource)
				if existed {
					if got := mustRead(t, target); got != before {
						t.Errorf("the source was changed: %q", got)
					}
				} else if _, err := os.Lstat(target); err == nil {
					t.Error("the missing source was created")
				}
				if len(writtenLines(stdout)) != 0 {
					t.Errorf("nothing was written, yet:\n%s", stdout)
				}
				noTemporaryFiles(t, dir, filepath.Dir(target))
			})
		}
	}

	t.Run("a source swapped for a hard link of the target between the check and the open", func(t *testing.T) {
		h := newHarness(t)
		dir := h.tree(t)
		source := h.write(t, "Users/test/.claude/settings.json", settingsText)
		target := put(t, filepath.Join(dir, "r.html"), "previous report")
		swapped := false
		h.d.wrapObserve = func(inner func(safefs.Op, string)) func(safefs.Op, string) {
			return func(op safefs.Op, path string) {
				inner(op, path)
				if op == safefs.OpOpen && path == source && !swapped {
					swapped = true
					if err := os.Remove(source); err != nil {
						t.Fatal(err)
					}
					if err := os.Link(target, source); err != nil {
						t.Fatal(err)
					}
				}
			}
		}
		code, _, stderr := h.run("scan", "--html", target)
		if !swapped {
			t.Fatal("the swap never happened")
		}
		refused(t, code, stderr, "HTML", reportfile.ReasonIsSource)
		if mustRead(t, target) != "previous report" {
			t.Error("the target was overwritten")
		}
		noTemporaryFiles(t, dir, filepath.Dir(source))
	})

	t.Run("JSON and HTML naming one file", func(t *testing.T) {
		names := []struct {
			name  string
			setup func(t *testing.T, dir string) (string, string)
		}{
			{"different case", func(_ *testing.T, dir string) (string, string) {
				return filepath.Join(dir, "r.json"), filepath.Join(dir, "R.JSON")
			}},
			{"through a link to the folder", func(t *testing.T, dir string) (string, string) {
				link := filepath.Join(dir, "self")
				if err := os.Symlink(dir, link); err != nil {
					t.Fatal(err)
				}
				return filepath.Join(dir, "r.json"), filepath.Join(link, "r.json")
			}},
			{"a hard link", func(t *testing.T, dir string) (string, string) {
				a := put(t, filepath.Join(dir, "a.json"), "a")
				b := filepath.Join(dir, "b.html")
				if err := os.Link(a, b); err != nil {
					t.Fatal(err)
				}
				return a, b
			}},
		}
		for _, tc := range names {
			t.Run(tc.name, func(t *testing.T) {
				h := newHarness(t)
				dir := h.tree(t)
				jsonPath, htmlPath := tc.setup(t, dir)
				before := map[string]string{}
				for _, p := range []string{jsonPath, htmlPath} {
					if data, err := os.ReadFile(p); err == nil {
						before[p] = string(data)
					}
				}
				code, stdout, stderr := h.run("scan", "--json", jsonPath, "--html", htmlPath)
				if code != exitFailed {
					t.Errorf("exit %d, want %d", code, exitFailed)
				}
				for _, kind := range []string{"JSON", "HTML"} {
					if !strings.Contains(stderr, "abri: "+kind+" report ") || strings.Count(stderr, "was not written: duplicate-output (") != 2 {
						t.Errorf("both reports must be refused as duplicates; stderr:\n%s", stderr)
					}
				}
				for p, was := range before {
					if mustRead(t, p) != was {
						t.Errorf("%s was changed", p)
					}
				}
				if len(writtenLines(stdout)) != 0 {
					t.Errorf("nothing was written, yet:\n%s", stdout)
				}
				noTemporaryFiles(t, dir)
			})
		}
	})

	t.Run("a parent folder replaced by a link after pinning", func(t *testing.T) {
		h := newHarness(t)
		base := h.tree(t)
		chosen, evil, moved := filepath.Join(base, "chosen"), filepath.Join(base, "evil"), filepath.Join(base, "chosen.moved")
		for _, d := range []string{chosen, evil} {
			if err := os.Mkdir(d, 0o755); err != nil {
				t.Fatal(err)
			}
		}
		h.d.reportHooks = reportfile.Hooks{AfterPin: func() {
			if err := os.Rename(chosen, moved); err != nil {
				t.Fatal(err)
			}
			if err := os.Symlink(evil, chosen); err != nil {
				t.Fatal(err)
			}
		}}
		code, stdout, stderr := h.run("scan", "--html", filepath.Join(chosen, "r.html"))
		if code != exitOK || stderr != "" {
			t.Fatalf("exit %d, stderr %q", code, stderr)
		}
		if entries, _ := os.ReadDir(evil); len(entries) != 0 {
			t.Errorf("the report followed the new link: %d entries in the other folder", len(entries))
		}
		if !strings.HasPrefix(mustRead(t, filepath.Join(moved, "r.html")), "<!doctype html>") {
			t.Error("the report is not in the folder that was named")
		}
		if got := writtenLines(stdout); len(got) != 1 {
			t.Errorf("Reports written lists %v", got)
		}
	})

	t.Run("several reports with one failure", func(t *testing.T) {
		h := newHarness(t)
		dir := h.tree(t)
		jsonPath := filepath.Join(dir, "ok.json")
		code, stdout, stderr := h.run("scan", "--json", jsonPath, "--html", filepath.Join(dir, "missing", "r.html"))
		refused(t, code, stderr, "HTML", reportfile.ReasonDirectoryMissing)
		if !strings.HasPrefix(mustRead(t, jsonPath), "{\n") {
			t.Error("the report that could be written was not kept")
		}
		if got := writtenLines(stdout); len(got) != 1 || !strings.HasPrefix(got[0], "JSON report: ") || !strings.HasSuffix(got[0], "ok.json") {
			t.Errorf("Reports written lists %v, want only the JSON report", got)
		}
		if _, err := os.Lstat(filepath.Join(dir, "missing")); err == nil {
			t.Error("a folder was created")
		}
	})

	t.Run("a failed report takes precedence over a partial scan", func(t *testing.T) {
		h := newHarness(t)
		h.d.wrapAgent = nil
		dir := h.tree(t)
		code, _, _ := h.run("scan", "--json", filepath.Join(dir, "missing", "r.json"))
		if code != exitFailed {
			t.Errorf("exit %d, want %d", code, exitFailed)
		}
	})

	for name, hooks := range map[string]reportfile.Hooks{
		"an interrupted write": {Writer: func(w io.Writer) io.Writer { return &failAfter{w: w, n: 5} }},
		"a failing sync":       {Sync: func(*os.File) error { return errors.New("sync failed") }},
	} {
		t.Run(name, func(t *testing.T) {
			h := newHarness(t)
			dir := h.tree(t)
			target := put(t, filepath.Join(dir, "r.html"), "previous report")
			h.d.reportHooks = hooks
			code, stdout, stderr := h.run("scan", "--html", target)
			refused(t, code, stderr, "HTML", reportfile.ReasonWriteFailed)
			if mustRead(t, target) != "previous report" {
				t.Error("the previous report was changed")
			}
			if len(writtenLines(stdout)) != 0 {
				t.Errorf("nothing was written, yet:\n%s", stdout)
			}
			noTemporaryFiles(t, dir)
		})
	}

	t.Run("an existing report is replaced and ends at mode 0600", func(t *testing.T) {
		h := newHarness(t)
		dir := h.tree(t)
		jsonPath := put(t, filepath.Join(dir, "r.json"), "previous")
		htmlPath := filepath.Join(dir, "r.html")
		code, stdout, stderr := h.run("scan", "--json", jsonPath, "--html", htmlPath)
		if code != exitOK || stderr != "" {
			t.Fatalf("exit %d, stderr %q", code, stderr)
		}
		for _, p := range []string{jsonPath, htmlPath} {
			info, err := os.Stat(p)
			if err != nil || info.Mode().Perm() != 0o600 {
				t.Errorf("%s: mode %v, %v; want 0600", p, info.Mode().Perm(), err)
			}
		}
		if got := writtenLines(stdout); len(got) != 2 || !strings.HasPrefix(got[0], "JSON report: ") || !strings.HasPrefix(got[1], "HTML report: ") {
			t.Errorf("Reports written lists %v, want JSON then HTML", got)
		}
		if !strings.Contains(stdout, "Sensitive: ") {
			t.Error("a terminal report that wrote files must state that they are sensitive")
		}
		noTemporaryFiles(t, dir)
	})

	t.Run("a post-scan source: a file the scan reports without reading", func(t *testing.T) {
		h := newHarness(t)
		repo := filepath.Join(h.home, "projects", "repo")
		if err := os.MkdirAll(filepath.Join(repo, ".git"), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.MkdirAll(filepath.Join(repo, "app"), 0o755); err != nil {
			t.Fatal(err)
		}
		// The project's own .mcp.json is read; the repository root's, above it, is reported as
		// outside the scope and never opened.
		mcp := put(t, filepath.Join(repo, ".mcp.json"), "{}")
		code, stdout, stderr := h.run("scan", "--project", filepath.Join(repo, "app"), "--json", mcp)
		refused(t, code, stderr, "JSON", reportfile.ReasonIsSource)
		if mustRead(t, mcp) != "{}" {
			t.Error("the file the scan reports was overwritten")
		}
		_ = stdout
	})
}

// failAfter fails every write after n bytes.
type failAfter struct {
	w io.Writer
	n int
}

func (f *failAfter) Write(p []byte) (int, error) {
	n := min(f.n, len(p))
	_, _ = f.w.Write(p[:n])
	return n, errors.New("disk full")
}

func TestFR401Flags(t *testing.T) {
	h := newHarness(t)
	dir := h.tree(t)
	for _, args := range [][]string{
		{"scan", "--html", "-"},
		{"scan", "--html"},
		{"scan", "--html", "a.html", "--html", "b.html"},
		{"scan", "--json", "a.json", "--json", "b.json"},
		{"scan", "--json", "-", "--json", "a.json"},
		{"scan", "--json", ""},
		{"scan", "--html", ""},
		{"scan", "--json", filepath.Join(dir, "r"), "--html", filepath.Join(dir, "r")},
		{"scan", "--json", filepath.Join(dir, "r"), "--html", filepath.Join(dir, ".", "x", "..", "r")},
		{"scan", "--json", "r", "--html", "./r"},
	} {
		code, stdout, stderr := h.run(args...)
		if code != exitUsage || stdout != "" || stderr != usage {
			t.Errorf("%v: exit %d, stdout %q, stderr %q", args, code, stdout, stderr)
		}
	}
	if entries, _ := os.ReadDir(dir); len(entries) != 0 {
		t.Errorf("a usage error wrote %d files", len(entries))
	}

	// A relative path resolves against the working directory, which the harness sets to its root.
	code, stdout, stderr := h.run("scan", "--html", "relative.html")
	if code != exitOK || stderr != "" {
		t.Fatalf("exit %d, stderr %q", code, stderr)
	}
	if _, err := os.Lstat(filepath.Join(h.d.root, "relative.html")); err != nil {
		t.Errorf("the relative report is not in the working directory: %v", err)
	}
	if got := writtenLines(stdout); len(got) != 1 {
		t.Errorf("Reports written lists %v", got)
	}

	// With --json - the document is the only thing on standard output; the files written are listed
	// on standard error.
	code, stdout, stderr = h.run("scan", "--json", "-", "--html", filepath.Join(dir, "page.html"))
	if code != exitOK {
		t.Fatalf("exit %d, stderr %q", code, stderr)
	}
	if !strings.HasPrefix(stdout, "{\n") || !strings.HasSuffix(stdout, "}\n") || bytes.Contains([]byte(stdout), []byte("Reports written")) {
		t.Errorf("standard output must hold the JSON document only:\n%.200s", stdout)
	}
	if got := writtenLines(stderr); !slices.Equal(got, []string{"HTML report: " + filepath.Join(dir, "page.html")}) && len(got) != 1 {
		t.Errorf("stderr lists %v", got)
	}
}

// TestOutputModes checks the terminal modes of the output specification: colour only when standard
// output is a terminal and the standard no-colour variable is unset or empty; colour repeats the severity word and never
// replaces it; nothing is wrapped or truncated, however long a path is.
func TestOutputModes(t *testing.T) {
	long := strings.Repeat("deep-folder-name/", 40)
	run := func(terminal bool, noColour *string) string {
		h := newHarness(t)
		h.settings(t, settingsText)
		h.d.isTerminal = terminal
		if noColour != nil {
			h.env[noColourVariable] = *noColour
		}
		project := filepath.Join(h.home, "projects", long)
		if err := os.MkdirAll(project, 0o755); err != nil {
			t.Skipf("the file system cannot hold a path this long: %v", err)
		}
		code, stdout, stderr := h.run("scan", "--project", project)
		if code != exitOK || stderr != "" {
			t.Fatalf("exit %d, stderr %q", code, stderr)
		}
		return stdout
	}
	set, empty := "1", ""
	tests := []struct {
		name     string
		terminal bool
		noColour *string
		colour   bool
	}{
		{"a terminal", true, nil, true},
		{"a pipe", false, nil, false},
		{"a terminal with the no-colour variable set", true, &set, false},
		{"a terminal with the no-colour variable empty", true, &empty, true},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			out := run(tc.terminal, tc.noColour)
			if got := strings.Contains(out, "\x1b["); got != tc.colour {
				t.Errorf("colour = %v, want %v", got, tc.colour)
			}
			plain := regexp.MustCompile("\x1b\\[[0-9;]*m").ReplaceAllString(out, "")
			if !regexp.MustCompile(`HIGH \(evidence: [a-z]+\)`).MatchString(plain) {
				t.Errorf("the severity must be written as a word even with colour:\n%s", plain)
			}
			if strings.Contains(plain, "\x1b") {
				t.Error("a control sequence other than colour reached the output")
			}
			if !strings.Contains(plain, strings.TrimSuffix(long, "/")) {
				t.Error("a long path was wrapped or truncated")
			}
		})
	}
}

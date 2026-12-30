package app_test

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/volodymyrdovhan/abri/internal/facts"
)

// The performance fixture of spec FR-605: one home with 20 MCP servers, 50 skills and 10 plugins
// with their records and cache folders, and 5 projects, all from fixed names.
const (
	perfServers  = 20
	perfSkills   = 50
	perfPlugins  = 10
	perfProjects = 5
	// perfBase is the only folder the generator writes below: the container's view of the
	// checkout's gitignored bin folder.
	perfBase = "/work/bin"
)

// perfDestination checks a destination for the generator and opens it: it must be an existing,
// empty, real folder below base, with no link at any level from base down, and its resolved path
// below base too. Everything is then created through the returned root, which a link swapped in
// later cannot lead out of.
func perfDestination(base, dest string) (*os.Root, error) {
	base, dest = filepath.Clean(base), filepath.Clean(dest)
	rel, err := filepath.Rel(base, dest)
	if err != nil || rel == "." || rel == ".." || strings.HasPrefix(rel, ".."+string(filepath.Separator)) {
		return nil, fmt.Errorf("%s is not below %s", dest, base)
	}
	level := base
	var checked os.FileInfo
	for _, part := range append([]string{""}, strings.Split(rel, string(filepath.Separator))...) {
		level = filepath.Join(level, part)
		info, err := os.Lstat(level)
		if err != nil {
			return nil, err
		}
		if info.Mode()&os.ModeSymlink != 0 || !info.IsDir() {
			return nil, fmt.Errorf("%s is not a real folder", level)
		}
		checked = info
	}
	resolved, err := filepath.EvalSymlinks(dest)
	if err != nil {
		return nil, err
	}
	resolvedBase, err := filepath.EvalSymlinks(base)
	if err != nil {
		return nil, err
	}
	if !strings.HasPrefix(resolved, resolvedBase+string(filepath.Separator)) {
		return nil, fmt.Errorf("%s resolves outside %s", dest, base)
	}
	entries, err := os.ReadDir(dest)
	if err != nil {
		return nil, err
	}
	if len(entries) > 0 {
		return nil, fmt.Errorf("%s is not empty", dest)
	}
	root, err := os.OpenRoot(dest)
	if err != nil {
		return nil, err
	}
	// A parent swapped for a link after the checks would make the open land elsewhere: the folder
	// that was opened must be the one that was checked.
	opened, err := root.Lstat(".")
	if err != nil || !os.SameFile(checked, opened) {
		_ = root.Close()
		return nil, fmt.Errorf("%s changed while it was being checked", dest)
	}
	return root, nil
}

// writePerfFixture lays the fixture through root. embed is the absolute path the scan will see the
// folder at, for the records that name absolute paths.
func writePerfFixture(root *os.Root, embed string) error {
	put := func(name string, content any) error {
		if err := root.MkdirAll(filepath.Dir(name), 0o755); err != nil {
			return err
		}
		f, err := root.OpenFile(name, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
		if err != nil {
			return err
		}
		data, ok := content.(string)
		if !ok {
			encoded, err := json.MarshalIndent(content, "", "  ")
			if err != nil {
				return errors.Join(err, f.Close())
			}
			data = string(encoded) + "\n"
		}
		_, err = f.WriteString(data)
		return errors.Join(err, f.Close())
	}
	home := embed + "/user"
	servers, projects := map[string]any{}, map[string]any{}
	for i := 1; i <= perfServers; i++ {
		servers[fmt.Sprintf("server%02d", i)] = map[string]any{"type": "stdio", "command": "node", "args": []string{fmt.Sprintf("server%02d.js", i)}}
	}
	var args []string
	for i := 1; i <= perfProjects; i++ {
		p := fmt.Sprintf("%s/projects/p%d", home, i)
		projects[p] = map[string]any{"hasTrustDialogAccepted": true}
		args = append(args, "--project", p)
	}
	enabled, records, markets := map[string]any{}, map[string]any{}, map[string]any{}
	for i := 1; i <= perfPlugins; i++ {
		id := fmt.Sprintf("plugin%02d@market", i)
		enabled[id] = true
		cache := fmt.Sprintf(".claude/plugins/cache/market/plugin%02d/1.0.0", i)
		records[id] = []any{map[string]any{"scope": "user", "installPath": home + "/" + cache, "version": "1.0.0", "gitCommitSha": "0123456789abcdef0123456789abcdef01234567"}}
		if err := put("user/"+cache+"/.claude-plugin/plugin.json", map[string]any{"name": fmt.Sprintf("plugin%02d", i), "version": "1.0.0"}); err != nil {
			return err
		}
		if err := put("user/"+cache+"/skills/tool/SKILL.md", "---\nname: tool\ndescription: A plugin skill\n---\nUse the tool.\n"); err != nil {
			return err
		}
	}
	markets["market"] = map[string]any{"source": map[string]any{"source": "github", "repo": "owner/market"}, "autoUpdate": false}
	files := map[string]any{
		"scan.json":                  map[string]any{"os": "macos", "env": map[string]string{}, "args": args, "claudeCodeVersion": "2.1.292"},
		"user/.claude.json":          map[string]any{"projects": projects, "mcpServers": servers},
		"user/.claude/settings.json": map[string]any{"permissions": map[string]any{"defaultMode": "default", "allow": []string{"Bash(npm test)"}}, "enabledPlugins": enabled},
		"user/.claude/plugins/installed_plugins.json":  map[string]any{"version": 2, "plugins": records},
		"user/.claude/plugins/known_marketplaces.json": markets,
	}
	for i := 1; i <= perfSkills; i++ {
		files[fmt.Sprintf("user/.claude/skills/skill%02d/SKILL.md", i)] = fmt.Sprintf("---\nname: skill%02d\ndescription: Skill %d\n---\nDo task %d.\n", i, i, i)
	}
	for i := 1; i <= perfProjects; i++ {
		files[fmt.Sprintf("user/projects/p%d/CLAUDE.md", i)] = fmt.Sprintf("# Project %d\nRun the tests.\n", i)
		files[fmt.Sprintf("user/projects/p%d/.claude/settings.json", i)] = map[string]any{"permissions": map[string]any{"allow": []string{"Read(./docs/**)"}}}
	}
	for name, content := range files {
		if err := put(name, content); err != nil {
			return err
		}
	}
	for i := 1; i <= perfProjects; i++ {
		if err := root.MkdirAll(fmt.Sprintf("user/projects/p%d/.git", i), 0o755); err != nil {
			return err
		}
	}
	return nil
}

// TestWritePerfFixture writes the fixture for `make perf` and `make verify-offline`. It runs only
// when ABRI_PERF_FIXTURE names the destination; ABRI_PERF_ROOT is the path the host binary sees it
// at.
func TestWritePerfFixture(t *testing.T) {
	dest := os.Getenv("ABRI_PERF_FIXTURE")
	if dest == "" {
		t.Skip("ABRI_PERF_FIXTURE is not set")
	}
	embed := os.Getenv("ABRI_PERF_ROOT")
	if !filepath.IsAbs(embed) {
		t.Fatal("ABRI_PERF_ROOT must be the absolute path the host sees the destination at")
	}
	root, err := perfDestination(perfBase, dest)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = root.Close() }()
	if err := writePerfFixture(root, embed); err != nil {
		t.Fatal(err)
	}
}

// TestPerfFixtureRefusesUnsafeDestination: the generator writes only into an existing, empty, real
// folder below the base, and a folder swapped for a link after it was opened gets nothing.
func TestPerfFixtureRefusesUnsafeDestination(t *testing.T) {
	base := tempRoot(t)
	mk := func(rel string) string {
		p := filepath.Join(base, rel)
		if err := os.MkdirAll(p, 0o755); err != nil {
			t.Fatal(err)
		}
		return p
	}
	outside := tempRoot(t)
	link := func(rel, target string) string {
		p := filepath.Join(base, rel)
		if err := os.Symlink(target, p); err != nil {
			t.Fatal(err)
		}
		return p
	}
	full := mk("full")
	if err := os.WriteFile(filepath.Join(full, "x"), nil, 0o600); err != nil {
		t.Fatal(err)
	}
	mk("real/inner")
	for name, dest := range map[string]string{
		"a link at the destination":  link("dest-link", outside),
		"a link at a parent level":   filepath.Join(link("parent-link", filepath.Join(base, "real")), "inner"),
		"a folder that is not empty": full,
		"a path outside the base":    outside,
		"the base itself":            base,
	} {
		if root, err := perfDestination(base, dest); err == nil {
			_ = root.Close()
			t.Errorf("%s was accepted", name)
		}
	}

	t.Run("a folder swapped for a link after it was opened", func(t *testing.T) {
		dest := mk("swap")
		root, err := perfDestination(base, dest)
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = root.Close() }()
		if err := os.Rename(dest, filepath.Join(base, "moved")); err != nil {
			t.Fatal(err)
		}
		target := mk("target")
		if err := os.Symlink(target, dest); err != nil {
			t.Fatal(err)
		}
		if err := writePerfFixture(root, dest); err != nil {
			t.Fatal(err)
		}
		if entries, _ := os.ReadDir(target); len(entries) != 0 {
			t.Errorf("the generator wrote %d entries through the link", len(entries))
		}
		if _, err := os.Stat(filepath.Join(base, "moved", "user", ".claude.json")); err != nil {
			t.Errorf("the generator did not write into the folder it opened: %v", err)
		}
	})
}

func tempRoot(t *testing.T) string {
	t.Helper()
	dir, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	return dir
}

// TestPerfFixtureShape generates the fixture into a temporary folder and scans it through the
// harness, so the generator cannot drift from the shape `make perf` relies on.
func TestPerfFixtureShape(t *testing.T) {
	dir := tempRoot(t)
	root, err := os.OpenRoot(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = root.Close() }()
	if err := writePerfFixture(root, dir); err != nil {
		t.Fatal(err)
	}
	scan := scanFixture(t, prepareFixture(t, dir), fixtureClock).scan
	count := func(kind string, keep func(facts.Fact) bool) int {
		seen := map[string]bool{}
		for _, f := range scan.Facts {
			if f.Kind == kind && keep(f) {
				seen[f.Subject] = true
			}
		}
		return len(seen)
	}
	all := func(facts.Fact) bool { return true }
	userSkill := func(f facts.Fact) bool {
		path, _ := f.Attrs["path"].(string)
		return strings.Contains(path, "/.claude/skills/skill")
	}
	if n := count(facts.KindMCPServer, all); n != perfServers {
		t.Errorf("%d MCP servers, want %d", n, perfServers)
	}
	if n := count(facts.KindInstruction, userSkill); n != perfSkills {
		t.Errorf("%d user skills, want %d", n, perfSkills)
	}
	if n := count(facts.KindPlugin, all); n != perfPlugins {
		t.Errorf("%d plugins, want %d", n, perfPlugins)
	}
	if n := len(scan.Scope.Projects); n != perfProjects {
		t.Errorf("%d projects, want %d", n, perfProjects)
	}
	if scan.Partial {
		t.Error("the fixture scan is partial")
	}
}

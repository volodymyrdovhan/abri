package collect

import (
	"go/ast"
	"go/parser"
	"go/token"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/volodymyrdovhan/abri/internal/facts"
	"github.com/volodymyrdovhan/abri/internal/platform"
	"github.com/volodymyrdovhan/abri/internal/platform/fake"
	"github.com/volodymyrdovhan/abri/internal/safefs"
)

func TestAgentScope(t *testing.T) {
	root, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	for _, dir := range []string{"user/.claude", "user/other", "user/projects/repo/app", "user/projects/repo/lib"} {
		if err := os.MkdirAll(filepath.Join(root, dir), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.Symlink(filepath.Join(root, "user/projects/repo/app"), filepath.Join(root, "user/shortcut")); err != nil {
		t.Fatal(err)
	}
	var seen []string
	agent := Agent{Anchors: fake.New(root, platform.MacOS), Observe: func(_ safefs.Op, p string) { seen = append(seen, p) }}
	abs := func(rel string) string { return filepath.Join(root, rel) }

	scope := func(configDirs, projects []string, env map[string]string) ([]string, []string) {
		t.Helper()
		homes, got, err := agent.Scope(facts.ScanRequest{ConfigDirs: configDirs, Projects: projects, Env: env})
		if err != nil {
			t.Fatal(err)
		}
		return homes, got
	}

	homes, projects := scope([]string{abs("user/.claude"), abs("user/other")}, []string{abs("user/projects/repo/lib"), abs("user/projects/repo/app")}, nil)
	wantHomes := []string{abs("user/.claude"), abs("user/other")}
	wantProjects := []string{abs("user/projects/repo/app"), abs("user/projects/repo/lib")}
	if !slices.Equal(homes, wantHomes) || !slices.Equal(projects, wantProjects) {
		t.Fatalf("scope = %v %v, want %v %v", homes, projects, wantHomes, wantProjects)
	}

	same := map[string]func() ([]string, []string){
		"reversed flags": func() ([]string, []string) {
			return scope([]string{abs("user/other"), abs("user/.claude")}, []string{abs("user/projects/repo/app"), abs("user/projects/repo/lib")}, nil)
		},
		"repeated flags": func() ([]string, []string) {
			return scope([]string{abs("user/.claude"), abs("user/other"), abs("user/.claude")}, []string{abs("user/projects/repo/app"), abs("user/projects/repo/lib"), abs("user/projects/repo/app")}, nil)
		},
		"a project named through a link": func() ([]string, []string) {
			return scope([]string{abs("user/.claude"), abs("user/other")}, []string{abs("user/shortcut"), abs("user/projects/repo/lib")}, nil)
		},
		"an unclean path": func() ([]string, []string) {
			return scope([]string{abs("user/other/../.claude"), abs("user/other")}, []string{abs("user/projects/repo/app/"), abs("user/projects/repo/lib")}, nil)
		},
	}
	for name, run := range same {
		h, p := run()
		if !slices.Equal(h, wantHomes) || !slices.Equal(p, wantProjects) {
			t.Errorf("%s: scope = %v %v, want %v %v", name, h, p, wantHomes, wantProjects)
		}
	}

	// The environment variable names the same home as --config-dir does.
	envHomes, _ := scope(nil, nil, map[string]string{"CLAUDE_CONFIG_DIR": abs("user/.claude")})
	flagHomes, _ := scope([]string{abs("user/.claude")}, nil, nil)
	if !slices.Equal(envHomes, flagHomes) || len(envHomes) != 1 {
		t.Errorf("env %v, flag %v", envHomes, flagHomes)
	}
	// Without either, the default home is the scope.
	defaultHomes, _ := scope(nil, nil, nil)
	if !slices.Equal(defaultHomes, []string{abs("user/.claude")}) {
		t.Errorf("default = %v", defaultHomes)
	}
	// A relative path is not a scope member, as for a scan.
	relHomes, _ := scope([]string{"relative/home"}, nil, nil)
	if len(relHomes) != 0 {
		t.Errorf("a relative home entered the scope: %v", relHomes)
	}
	if len(seen) == 0 {
		t.Error("the metadata checks must reach the observer")
	}
}

// countingAnchors counts how often the operating system is asked for, which only resolve does.
type countingAnchors struct {
	fake.Platform
	calls *int
}

func (c countingAnchors) OS() platform.OS { *c.calls++; return c.Platform.OS() }

// TestResolveOnlyReadsTheOS keeps `OS()` in resolve alone, so counting it counts resolutions
// (spec FR-613).
func TestResolveOnlyReadsTheOS(t *testing.T) {
	files, err := filepath.Glob("*.go")
	if err != nil {
		t.Fatal(err)
	}
	var in []string
	fset := token.NewFileSet()
	for _, name := range files {
		if strings.HasSuffix(name, "_test.go") {
			continue
		}
		file, err := parser.ParseFile(fset, name, nil, 0)
		if err != nil {
			t.Fatal(err)
		}
		for _, decl := range file.Decls {
			fn, ok := decl.(*ast.FuncDecl)
			if !ok || fn.Body == nil {
				continue
			}
			ast.Inspect(fn.Body, func(n ast.Node) bool {
				if call, ok := n.(*ast.CallExpr); ok && len(call.Args) == 0 {
					if sel, ok := call.Fun.(*ast.SelectorExpr); ok && sel.Sel.Name == "OS" {
						in = append(in, fn.Name.Name)
					}
				}
				return true
			})
		}
	}
	if !slices.Equal(in, []string{"resolve"}) {
		t.Errorf("OS() is called in %v, want once, in resolve", in)
	}
}

// TestScanResolvesItsScopeOnce (spec FR-613): a scan resolves the homes and projects once, however
// they are spelled, and reports the same scope that Scope gives.
func TestScanResolvesItsScopeOnce(t *testing.T) {
	root, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	for _, dir := range []string{"user/.claude", "user/other", "user/projects/app"} {
		if err := os.MkdirAll(filepath.Join(root, dir), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	for link, target := range map[string]string{"user/home-link": "user/other", "user/app-link": "user/projects/app"} {
		if err := os.Symlink(filepath.Join(root, target), filepath.Join(root, link)); err != nil {
			t.Fatal(err)
		}
	}
	abs := func(rel string) string { return filepath.Join(root, rel) }
	cases := map[string]struct {
		os  platform.OS
		req facts.ScanRequest
	}{
		"repeated and linked spellings": {platform.MacOS, facts.ScanRequest{
			ConfigDirs: []string{abs("user/other"), abs("user/home-link"), abs("user/other/")},
			Projects:   []string{abs("user/projects/app"), abs("user/app-link"), abs("user/projects/app")},
		}},
		"CLAUDE_CONFIG_DIR with the default home present": {platform.MacOS, facts.ScanRequest{
			Env: map[string]string{"CLAUDE_CONFIG_DIR": abs("user/other")},
		}},
		"a failing resolution": {platform.Linux, facts.ScanRequest{}},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			calls := 0
			agent := Agent{Anchors: countingAnchors{fake.New(root, tc.os), &calls}}
			res, scanErr := agent.Scan(t.Context(), tc.req)
			if calls != 1 {
				t.Errorf("Scan resolved %d times, want 1", calls)
			}
			calls = 0
			homes, projects, scopeErr := agent.Scope(tc.req)
			if calls != 1 {
				t.Errorf("Scope resolved %d times, want 1", calls)
			}
			if (scanErr == nil) != (scopeErr == nil) {
				t.Fatalf("Scan error %v, Scope error %v: they must agree", scanErr, scopeErr)
			}
			if !slices.Equal(res.Scope.Homes, homes) || !slices.Equal(res.Scope.Projects, projects) {
				t.Errorf("Scan scope %v %v, Scope %v %v", res.Scope.Homes, res.Scope.Projects, homes, projects)
			}
			if tc.os == platform.MacOS && (len(homes) != 1 || homes[0] != abs("user/other")) {
				t.Errorf("homes = %v, want only %s", homes, abs("user/other"))
			}
		})
	}
}

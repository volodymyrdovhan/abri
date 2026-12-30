package app_test

import (
	"go/ast"
	"go/parser"
	"go/token"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/volodymyrdovhan/abri/internal/agents/claudecode"
	"github.com/volodymyrdovhan/abri/internal/facts"
)

// TestFR412EveryReadSourceObserved checks that every location a scan read or checked and reports as
// present or not found was reported to the access observer, which is how the report writer refuses a
// report file that the scan read or checked (spec FR-412). A walk stops at the first folder that
// does not exist, so a location below it is accounted for by that folder: a report cannot be
// written there either. Locations the scan reports without reading them (unknown, with a reason
// such as outside-scope or plugin-cache-override) are covered by the post-scan pass of the report
// writer, which cmd/abri tests.
func TestFR412EveryReadSourceObserved(t *testing.T) {
	for _, name := range fixtureNames(t) {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			run := runFixture(t, name)
			seen := map[string]bool{}
			for _, a := range run.accesses {
				seen[a.path] = true
			}
			absolute := func(display string) string {
				switch {
				case strings.Contains(display, claudecode.IdentityPlaceholder):
					// The real name was observed; the display name is reduced (ADR 0011).
					return ""
				case display == "~":
					return filepath.Join(run.root, "user")
				case strings.HasPrefix(display, "~/"):
					return filepath.Join(run.root, "user", display[2:])
				case strings.HasPrefix(display, "/etc/codex"):
					// macOS keeps /etc below /private, and the display path leaves that out.
					return filepath.Join(run.root, "private", display)
				case strings.HasPrefix(display, "/"):
					return filepath.Join(run.root, display)
				}
				return ""
			}
			check := func(what, display string) {
				p := absolute(display)
				if p == "" {
					return
				}
				frontier := p
				for dir := run.root; dir != p; {
					rel, _ := filepath.Rel(dir, p)
					next := filepath.Join(dir, strings.Split(rel, string(filepath.Separator))[0])
					if _, err := os.Lstat(next); err != nil {
						frontier = next
						break
					}
					dir = next
				}
				if !seen[frontier] {
					t.Errorf("%s: %s %s (checked up to %s) was never reported to the observer", name, what, display, frontier)
				}
			}
			for _, s := range run.scan.Sources {
				// A configuration home named in settings is listed, not read; its own check is below.
				if s.State != facts.StateUnknown && s.Role != facts.RoleHome {
					check("source", s.Path)
				}
			}
			for _, h := range run.scan.Scope.ConfigHomes {
				if h.Assessed {
					check("home", h.Path)
				}
			}
		})
	}
}

// directAccess are the package functions that touch the file system. Production code outside the
// adapters below calls none of them, so every read goes through safefs and so reaches the observer.
var directAccess = map[string][]string{
	"os": {
		"Open", "OpenFile", "ReadFile", "ReadDir", "Stat", "Lstat", "Readlink", "OpenRoot", "DirFS",
		"CopyFS", "Executable", "UserCacheDir", "UserConfigDir",
	},
	"filepath": {"EvalSymlinks", "Walk", "WalkDir", "Glob", "Abs"},
	"fs":       {"ReadFile", "ReadDir", "Stat", "WalkDir", "Glob", "Sub"},
}

// TestFR412NoDirectFileAccess scans the production code for calls that read the file system without
// going through safefs (spec FR-030, FR-412). safefs is the reader, reportfile the writer; the
// platform packages read through safefs too; cmd/abri only asks the operating system for the home
// and the working directory.
func TestFR412NoDirectFileAccess(t *testing.T) {
	exempt := []string{"internal/safefs", "internal/reportfile", "internal/rulepack", "internal/schematest", "rules"}
	var files []string
	for _, dir := range []string{"../../internal", "../../cmd"} {
		err := filepath.WalkDir(dir, func(p string, d fs.DirEntry, err error) error {
			if err != nil {
				return err
			}
			if !d.IsDir() && strings.HasSuffix(p, ".go") && !strings.HasSuffix(p, "_test.go") {
				files = append(files, p)
			}
			return nil
		})
		if err != nil {
			t.Fatal(err)
		}
	}
	if len(files) < 50 {
		t.Fatalf("found only %d production files; the walk is not reading the tree", len(files))
	}
	for _, file := range files {
		rel := filepath.ToSlash(strings.TrimPrefix(file, "../../"))
		if slices.ContainsFunc(exempt, func(e string) bool { return strings.HasPrefix(rel, e) }) {
			continue
		}
		parsed, err := parser.ParseFile(token.NewFileSet(), file, nil, 0)
		if err != nil {
			t.Fatal(err)
		}
		ast.Inspect(parsed, func(n ast.Node) bool {
			sel, ok := n.(*ast.SelectorExpr)
			if !ok {
				return true
			}
			pkg, ok := sel.X.(*ast.Ident)
			if !ok {
				return true
			}
			if slices.Contains(directAccess[pkg.Name], sel.Sel.Name) && pkg.Obj == nil {
				t.Errorf("%s: calls %s.%s, which reads the file system outside safefs", rel, pkg.Name, sel.Sel.Name)
			}
			return true
		})
	}
}

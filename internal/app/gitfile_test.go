package app_test

import (
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/volodymyrdovhan/abri/internal/facts"
	"github.com/volodymyrdovhan/abri/internal/safefs"
)

// TestFR415GitfileBound checks the fixtures whose .git is a file (a worktree or a submodule):
// instruction files are found up to the folder holding it, trust, the local settings file and the
// main checkout's read-through are not decided with the reason gitfile-main-checkout, and the file
// itself is never opened and no gitdir target is touched (spec FR-415, SC-408, ADR 0015).
func TestFR415GitfileBound(t *testing.T) {
	tests := []struct {
		fixture string
		// readThrough are the kinds the project does not provide itself.
		readThrough []string
	}{
		{"gitfile-worktree", []string{"agent", "command", "skill"}},
		{"gitfile-submodule", []string{"agent", "command"}},
		{"gitfile-own-components", nil},
	}
	for _, tc := range tests {
		t.Run(tc.fixture, func(t *testing.T) {
			run := runFixture(t, tc.fixture)

			for _, a := range run.accesses {
				if filepath.Base(a.path) == ".git" && a.op != safefs.OpLstat {
					t.Errorf("the .git file was accessed: %s %s", a.op, a.path)
				}
				if strings.Contains(a.path, "decoy-main") {
					t.Errorf("a gitdir target was accessed: %s %s", a.op, a.path)
				}
			}

			project := false
			for _, c := range run.scan.Contexts {
				if c.Project == "" || c.Session != facts.SessionInteractive {
					continue
				}
				project = true
				if c.Trusted != "unknown" || c.TrustReason != facts.ReasonGitfileMainCheckout {
					t.Errorf("trust is %q (%s), want unknown with gitfile-main-checkout", c.Trusted, c.TrustReason)
				}
			}
			if !project {
				t.Fatal("no project context")
			}

			local := false
			for _, s := range run.scan.Sources {
				if s.Scope == facts.ScopeProjectLocal {
					local = true
					if s.State != facts.StateUnknown || s.Reason != facts.ReasonGitfileMainCheckout {
						t.Errorf("local settings %s: %s (%s), want unknown with gitfile-main-checkout", s.Path, s.State, s.Reason)
					}
				}
			}
			if !local {
				t.Error("the local settings file is not reported")
			}

			parent := false
			var got []string
			for _, f := range run.scan.Facts {
				if f.Kind != facts.KindInstruction || f.Context == "" {
					continue
				}
				if f.Attrs["origin"] == "parent" && f.Attrs["location"] != true && f.Attrs["kind"] == "instruction" {
					parent = true
				}
				if f.Attrs["location"] == true && f.Attrs["reason"] == string(facts.ReasonGitfileMainCheckout) {
					if kind, _ := f.Attrs["kind"].(string); !slices.Contains(got, kind) {
						got = append(got, kind)
					}
				}
			}
			if !parent {
				t.Error("the instruction file in the folder holding .git was not found")
			}
			slices.Sort(got)
			if !slices.Equal(got, tc.readThrough) {
				t.Errorf("read-through unknowns for %v, want %v", got, tc.readThrough)
			}
		})
	}
}

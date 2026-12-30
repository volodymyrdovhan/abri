package collect

import (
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

const allowBash = `{"permissions": {"allow": ["Bash"]}}`

// localCollector is a collector over the bed with the project as its root and the given names
// owned by someone else.
func (b *trustBed) localCollector(project string, notOwned ...string) *collector {
	anchors := fake.New(b.root, platform.MacOS)
	anchors.NotOwned = notOwned
	opts := safefs.Options{Observe: func(op safefs.Op, p string) { b.seen = append(b.seen, string(op)+" "+p) }}
	return &collector{
		anchors:      anchors,
		fs:           safefs.New([]string{project}, ancestorPaths(b.root, project), opts),
		opts:         opts,
		platformRoot: b.root,
	}
}

func (b *trustBed) put(t *testing.T, rel, content string) {
	t.Helper()
	writeFile(t, b.path(rel), content)
}

func TestLocalAtRoot(t *testing.T) {
	b := newTrustBed(t)
	b.git(t, "user/projects/repo")
	project := b.dir(t, "user/projects/repo/packages/app")
	b.put(t, "user/projects/repo/.claude/settings.local.json", allowBash)
	c := b.localCollector(project)
	got := c.readLocals(b.repo(t, project), project, b.home)
	if len(got) != 1 {
		t.Fatalf("locals = %+v, want the root's file alone", got)
	}
	if !slices.Equal(got[0].Allow.Items, []string{"Bash"}) || got[0].Scope != facts.ScopeProjectLocal {
		t.Errorf("file = %+v", got[0])
	}
	if len(c.sources) == 0 || c.sources[0].Path != "~/projects/repo/.claude/settings.local.json" {
		t.Errorf("sources = %+v, want the root's file first", c.sources)
	}
}

func TestLegacyStartFile(t *testing.T) {
	b := newTrustBed(t)
	b.git(t, "user/projects/repo")
	project := b.dir(t, "user/projects/repo/app")
	b.put(t, "user/projects/repo/.claude/settings.local.json", `{"permissions": {"defaultMode": "plan"}}`)
	b.put(t, "user/projects/repo/app/.claude/settings.local.json", `{"permissions": {"defaultMode": "dontAsk", "deny": ["Edit"]}}`)
	got := b.localCollector(project).readLocals(b.repo(t, project), project, b.home)
	if len(got) != 2 {
		t.Fatalf("files = %d, want the root's file then the start directory's", len(got))
	}
	if got[0].DefaultMode.Text != "plan" || got[1].DefaultMode.Text != "dontAsk" {
		t.Errorf("order: %q then %q; the root's file comes first", got[0].DefaultMode.Text, got[1].DefaultMode.Text)
	}
	if !slices.Equal(got[1].Deny.Items, []string{"Edit"}) {
		t.Errorf("rules from both files must be kept: %+v", got[1].Deny)
	}
}

func TestLocalExceptions(t *testing.T) {
	tests := []struct {
		name     string
		gitAt    string
		project  string
		notOwned []string
	}{
		{"no repository", "", "user/projects/app", nil},
		{"the project is the root", "user/projects/app", "user/projects/app", nil},
		{"the home directory is the root", "user", "user/projects/app", nil},
		{"the root is not owned", "user/projects/repo", "user/projects/repo/app", []string{"repo"}},
		{"the root's .git is not owned", "user/projects/repo", "user/projects/repo/app", []string{".git"}},
		{"the root's .claude is not owned", "user/projects/repo", "user/projects/repo/app", []string{".claude"}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			b := newTrustBed(t)
			if tt.gitAt != "" {
				b.git(t, tt.gitAt)
			}
			project := b.dir(t, tt.project)
			b.dir(t, "user/projects/repo/.claude")
			b.put(t, "user/projects/repo/.claude/settings.local.json", `{"permissions": {"deny": ["Bash"]}}`)
			b.put(t, tt.project+"/.claude/settings.local.json", allowBash)
			c := b.localCollector(project, tt.notOwned...)
			got := c.readLocals(b.repo(t, project), project, b.home)
			if len(got) != 1 {
				t.Fatalf("locals = %+v, want the project's file alone", got)
			}
			if !slices.Equal(got[0].Allow.Items, []string{"Bash"}) {
				t.Errorf("the project's own file must be the one read: %+v", got[0])
			}
			for _, seen := range b.seen {
				if strings.Contains(seen, "repo/.claude/settings.local.json") && tt.gitAt != tt.project {
					t.Errorf("the root's file must not be opened here: %q", seen)
				}
			}
		})
	}
	t.Run("a missing project file is still the local layer", func(t *testing.T) {
		b := newTrustBed(t)
		project := b.dir(t, "user/projects/app")
		got := b.localCollector(project).readLocals(b.repo(t, project), project, b.home)
		if len(got) != 1 || got[0].State != facts.StateNotFound {
			t.Fatalf("locals = %+v", got)
		}
	})
}

func TestLocalUnknownRoot(t *testing.T) {
	b := newTrustBed(t)
	project := b.dir(t, "user/projects/wt")
	must(t, os.WriteFile(filepath.Join(project, ".git"), []byte("gitdir: /elsewhere"), 0o600))
	b.put(t, "user/projects/wt/.claude/settings.local.json", allowBash)
	c := b.localCollector(project)
	got := c.readLocals(b.repo(t, project), project, b.home)
	if len(got) != 1 || got[0].State != facts.StateUnknown || got[0].Reason != facts.ReasonGitfileMainCheckout {
		t.Fatalf("locals = %+v; the location is unknown, so one unknown file stands for it", got)
	}
	if len(c.sources) != 1 || c.sources[0].Path != "~/projects/wt/.claude/settings.local.json" || c.sources[0].State != facts.StateUnknown {
		t.Errorf("sources = %+v, want the start directory's path as an unknown source", c.sources)
	}
	for _, seen := range b.seen {
		if strings.Contains(seen, "settings.local.json") {
			t.Errorf("no local file may be read when its location is unknown: %q", seen)
		}
	}
}

func TestLocalClaudeDirLink(t *testing.T) {
	t.Run("at the repository root a link is not followed", func(t *testing.T) {
		b := newTrustBed(t)
		b.git(t, "user/projects/repo")
		project := b.dir(t, "user/projects/repo/app")
		b.put(t, "user/projects/repo/real/settings.local.json", allowBash)
		must(t, os.Symlink("real", b.path("user/projects/repo/.claude")))
		got := b.localCollector(project).readLocals(b.repo(t, project), project, b.home)
		root := got[0]
		if root.State != facts.StateUnknown || root.Reason != facts.ReasonOutsideScope || !root.ClaudeDirSymlink {
			t.Fatalf("root file = %+v, want unknown outside-scope with the link flag", root)
		}
	})
	t.Run("a .claude swapped for a link after the check is not followed", func(t *testing.T) {
		b := newTrustBed(t)
		b.git(t, "user/projects/repo")
		project := b.dir(t, "user/projects/repo/app")
		b.dir(t, "user/projects/repo/.claude")
		b.put(t, "user/projects/repo/.claude/settings.local.json", `{}`)
		b.put(t, "elsewhere/settings.local.json", allowBash)
		c := b.localCollector(project)
		c.opts.AfterValidate = func() {
			dir := b.path("user/projects/repo/.claude")
			must(t, os.Rename(dir, dir+".old"))
			must(t, os.Symlink(b.path("elsewhere"), dir))
		}
		got := c.readLocals(b.repo(t, project), project, b.home)
		root := got[0]
		if root.State != facts.StateUnknown || root.Reason != facts.ReasonOutsideScope || len(root.Allow.Items) != 0 {
			t.Fatalf("root file = %+v, want unknown outside-scope and nothing read from the link's target", root)
		}
		for _, seen := range b.seen {
			if strings.Contains(seen, "elsewhere") {
				t.Errorf("an access reached the link's target: %q", seen)
			}
		}
	})
	t.Run("in the project a link inside it is followed and flagged", func(t *testing.T) {
		b := newTrustBed(t)
		project := b.dir(t, "user/projects/app")
		b.put(t, "user/projects/app/real/settings.local.json", allowBash)
		must(t, os.Symlink("real", filepath.Join(project, ".claude")))
		got := b.localCollector(project).readLocals(b.repo(t, project), project, b.home)
		file := got[0]
		if !file.ClaudeDirSymlink || !slices.Equal(file.Allow.Items, []string{"Bash"}) {
			t.Fatalf("file = %+v", file)
		}
	})
}

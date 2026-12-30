package collect

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/volodymyrdovhan/abri/internal/agents/claudecode"
	"github.com/volodymyrdovhan/abri/internal/platform"
	"github.com/volodymyrdovhan/abri/internal/platform/fake"
	"github.com/volodymyrdovhan/abri/internal/safefs"
)

// aboveBed is an instruction bed whose safefs holds the metadata-only paths the walk may lstat.
func aboveBed(t *testing.T, project string) *instrBed {
	t.Helper()
	b := newInstrBed(t)
	abs := filepath.Join(b.root, project)
	b.c.fs = safefs.New([]string{abs}, append(ancestorPaths(b.root, abs), aboveRootPaths(b.root, abs)...), safefs.Options{Observe: func(op safefs.Op, p string) {
		b.seen = append(b.seen, string(op)+" "+p)
	}})
	b.c.anchors = fake.New(b.root, platform.MacOS)
	return b
}

func aboveLines(b *instrBed, entries []claudecode.AboveRootEntry) []string {
	var out []string
	for _, e := range entries {
		dir := e.Dir
		switch dir {
		case "", b.root:
			dir = "<root>"
		case "~":
			dir = "user"
		default:
			dir = strings.TrimPrefix(strings.Replace(dir, "~/", "user/", 1), "/")
		}
		line := dir + " " + e.Name
		if e.State != "present" {
			line += " [" + string(e.State) + " " + string(e.Reason) + "]"
		}
		out = append(out, line)
	}
	return out
}

func noOpens(t *testing.T, b *instrBed) {
	t.Helper()
	for _, s := range b.seen {
		if strings.HasPrefix(s, "open ") {
			t.Fatalf("something was opened: %s", s)
		}
	}
}

func TestFR3C04AboveRoot(t *testing.T) {
	t.Run("files above the repository root, nearest first", func(t *testing.T) {
		b := aboveBed(t, "work/repo/app")
		b.put(t, "work/repo/.git/HEAD", "")
		b.put(t, "work/repo/CLAUDE.md", "inside the repository: read elsewhere")
		b.put(t, "work/CLAUDE.md", "above")
		b.put(t, "work/AGENTS.md", "above")
		b.put(t, "work/.claude/AGENTS.md", "above")
		b.put(t, "work/.claude/CLAUDE.local.md", "not a name that is checked")
		b.put(t, "CLAUDE.md", "at the platform root")
		project := filepath.Join(b.root, "work", "repo", "app")
		repo := findRepository(b.c.fs, b.root, project)
		got := b.c.readAboveRoot(project, repo, nil)
		sameLines(t, aboveLines(b, got), []string{
			"work CLAUDE.md", "work AGENTS.md", "work .claude/AGENTS.md",
			"<root> CLAUDE.md",
		})
		noOpens(t, b)
	})

	t.Run("without a repository the walk starts above the project", func(t *testing.T) {
		b := aboveBed(t, "work/app")
		b.put(t, "work/app/CLAUDE.md", "the project: read elsewhere")
		b.put(t, "work/CLAUDE.md", "above")
		got := b.c.readAboveRoot(filepath.Join(b.root, "work", "app"), repoResult{}, nil)
		sameLines(t, aboveLines(b, got), []string{"work CLAUDE.md"})
	})

	t.Run("a linked or non-directory .claude makes the nested names unknown and is not followed", func(t *testing.T) {
		b := aboveBed(t, "a/b/app")
		b.put(t, "elsewhere/CLAUDE.md", "behind a link")
		b.put(t, "elsewhere/AGENTS.md", "behind a link")
		b.link(t, "../../elsewhere", "a/.claude")
		b.put(t, "a/b/.claude", "a file, not a folder")
		got := b.c.readAboveRoot(filepath.Join(b.root, "a", "b", "app"), repoResult{}, nil)
		sameLines(t, aboveLines(b, got), []string{
			"a/b .claude/CLAUDE.md [unknown unsupported]", "a/b .claude/AGENTS.md [unknown unsupported]",
			"a .claude/CLAUDE.md [unknown unsupported]", "a .claude/AGENTS.md [unknown unsupported]",
		})
		noOpens(t, b)
		for _, s := range b.seen {
			if strings.Contains(s, "a/.claude/") || strings.Contains(s, "a/b/.claude/") {
				t.Errorf("a name inside a linked .claude was looked at: %s", s)
			}
		}
	})

	t.Run("a selected configuration home's CLAUDE.md is user instructions", func(t *testing.T) {
		b := aboveBed(t, "user/work/app")
		b.put(t, "user/.claude/CLAUDE.md", "user instructions")
		b.put(t, "user/.claude/AGENTS.md", "listed")
		b.put(t, "user/CLAUDE.md", "in the home directory: counts")
		project := filepath.Join(b.root, "user", "work", "app")
		home := filepath.Join(b.root, "user", ".claude")
		sameLines(t, aboveLines(b, b.c.readAboveRoot(project, repoResult{}, []string{home})), []string{"user CLAUDE.md", "user .claude/AGENTS.md"})
		sameLines(t, aboveLines(b, b.c.readAboveRoot(project, repoResult{}, nil)), []string{"user CLAUDE.md", "user .claude/CLAUDE.md", "user .claude/AGENTS.md"})
	})

	t.Run("a folder swapped for a link between the two checks cannot cause a read", func(t *testing.T) {
		b := aboveBed(t, "a/app")
		b.put(t, "a/.claude/CLAUDE.md", "real")
		b.put(t, "elsewhere/CLAUDE.md", "behind the swap")
		swapped := false
		inner := b.c.fs
		_ = inner
		opts := safefs.Options{Observe: func(op safefs.Op, p string) {
			b.seen = append(b.seen, string(op)+" "+p)
			if op == safefs.OpLstat && strings.HasSuffix(p, filepath.Join("a", ".claude", "CLAUDE.md")) && !swapped {
				swapped = true
				must := func(err error) {
					if err != nil {
						t.Fatal(err)
					}
				}
				must(os.Rename(filepath.Join(b.root, "a", ".claude"), filepath.Join(b.root, "a", ".claude.old")))
				must(os.Symlink(filepath.Join(b.root, "elsewhere"), filepath.Join(b.root, "a", ".claude")))
			}
		}}
		abs := filepath.Join(b.root, "a", "app")
		b.c.fs = safefs.New([]string{abs}, append(ancestorPaths(b.root, abs), aboveRootPaths(b.root, abs)...), opts)
		got := b.c.readAboveRoot(abs, repoResult{}, nil)
		if !swapped {
			t.Fatal("the swap did not happen")
		}
		if len(got) == 0 {
			t.Fatalf("entries: %v", aboveLines(b, got))
		}
		noOpens(t, b)
	})

	t.Run("the walk is bounded by the platform root", func(t *testing.T) {
		b := aboveBed(t, "p")
		got := b.c.readAboveRoot(filepath.Join(b.root, "p"), repoResult{}, nil)
		if len(got) != 0 {
			t.Fatalf("%v", aboveLines(b, got))
		}
		if fmt.Sprint(aboveRootPaths(b.root, b.root)) == "[]" {
			t.Fatal("no paths registered for the root")
		}
	})
}

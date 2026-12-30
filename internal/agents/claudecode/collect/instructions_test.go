package collect

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/volodymyrdovhan/abri/internal/agents/claudecode"
	"github.com/volodymyrdovhan/abri/internal/facts"
	"github.com/volodymyrdovhan/abri/internal/platform"
	"github.com/volodymyrdovhan/abri/internal/platform/fake"
	"github.com/volodymyrdovhan/abri/internal/safefs"
)

// instrBed is a synthetic file system with a collector that records every access.
type instrBed struct {
	root string
	seen []string
	c    *collector
}

func newInstrBed(t *testing.T) *instrBed {
	t.Helper()
	root, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	b := &instrBed{root: root}
	opts := safefs.Options{Observe: func(op safefs.Op, p string) { b.seen = append(b.seen, string(op)+" "+p) }}
	b.c = &collector{
		anchors: fake.New(root, platform.MacOS), fs: safefs.New([]string{root}, nil, opts), opts: opts, platformRoot: root,
		body: newBodyReader(nil),
	}
	return b
}

func (b *instrBed) put(t *testing.T, rel, content string) {
	t.Helper()
	writeFile(t, filepath.Join(b.root, rel), content)
}

func (b *instrBed) link(t *testing.T, target, rel string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(filepath.Join(b.root, rel)), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(target, filepath.Join(b.root, rel)); err != nil {
		t.Fatal(err)
	}
}

func (b *instrBed) opens(rel string) int {
	n := 0
	for _, s := range b.seen {
		if s == "open "+rel || s == "open "+filepath.Join(b.root, rel) {
			n++
		}
	}
	return n
}

// summary lists "kind origin path" with each path relative to the tree.
func (b *instrBed) summary(list []claudecode.Instruction) []string {
	var out []string
	for _, in := range list {
		line := in.Kind + " " + in.Origin + " " + strings.TrimPrefix(strings.TrimPrefix(strings.Replace(in.Path, "~/", "user/", 1), b.root), "/")
		if in.State != facts.StatePresent {
			line += " [" + string(in.State) + " " + string(in.Reason) + "]"
		}
		if in.Alias {
			line += " [alias]"
		}
		out = append(out, line)
	}
	return out
}

func sameLines(t *testing.T, got, want []string) {
	t.Helper()
	if fmt.Sprint(got) != fmt.Sprint(want) {
		t.Fatalf("got\n  %s\nwant\n  %s", strings.Join(got, "\n  "), strings.Join(want, "\n  "))
	}
}

func TestFR3C01Locations(t *testing.T) {
	t.Run("a configuration home", func(t *testing.T) {
		b := newInstrBed(t)
		home := "user/.claude/"
		b.put(t, home+"CLAUDE.md", "m")
		b.put(t, home+"rules/a.md", "r")
		b.put(t, home+"rules/sub/b.md", "r")
		b.put(t, home+"rules/notes.txt", "x")
		b.put(t, home+"rules/.hidden.md", "x")
		b.put(t, home+"skills/deploy/SKILL.md", "s")
		b.put(t, home+"skills/empty/README.md", "x")
		b.put(t, home+"skills/synced/pdf/SKILL.md", "s")
		b.put(t, home+"agents/review/rev.md", "a")
		b.put(t, home+"commands/c.md", "c")
		b.put(t, home+"commands/frontend/component.md", "c")
		got := b.c.readHomeInstructions(filepath.Join(b.root, "user", ".claude"))
		sameLines(t, b.summary(got), []string{
			"instruction user user/.claude/CLAUDE.md",
			"rule user user/.claude/rules/a.md",
			"rule user user/.claude/rules/sub/b.md",
			"skill user user/.claude/skills/deploy/SKILL.md",
			"skill synced user/.claude/skills/synced/pdf/SKILL.md",
			"agent user user/.claude/agents/review/rev.md",
			"command user user/.claude/commands/c.md",
			"command user user/.claude/commands/frontend/component.md",
		})
	})

	t.Run("a project, its parents and nothing above the repository", func(t *testing.T) {
		b := newInstrBed(t)
		b.put(t, "work/CLAUDE.md", "above the repository")
		b.put(t, "work/.claude/skills/above/SKILL.md", "above")
		b.put(t, "work/repo/.git/HEAD", "")
		b.put(t, "work/repo/CLAUDE.md", "parent")
		b.put(t, "work/repo/.claude/skills/p/SKILL.md", "parent skill")
		b.put(t, "work/repo/app/CLAUDE.md", "m")
		b.put(t, "work/repo/app/.claude/CLAUDE.md", "m")
		b.put(t, "work/repo/app/CLAUDE.local.md", "m")
		b.put(t, "work/repo/app/AGENTS.md", "m")
		b.put(t, "work/repo/app/.claude/AGENTS.md", "m")
		b.put(t, "work/repo/app/.claude/rules/r.md", "r")
		b.put(t, "work/repo/app/.claude/skills/s/SKILL.md", "s")
		b.put(t, "work/repo/app/.claude/agents/a.md", "a")
		b.put(t, "work/repo/app/.claude/commands/c.md", "c")
		project := filepath.Join(b.root, "work", "repo", "app")
		repo := findRepository(b.c.fs, b.root, project)
		if !repo.found {
			t.Fatalf("repository not found: %+v", repo)
		}
		// The repository search registers its own metadata paths; those are not reads.
		b.seen = nil
		got := b.c.readProjectInstructions(project, repo)
		sameLines(t, b.summary(got), []string{
			"instruction project work/repo/app/CLAUDE.md",
			"instruction project work/repo/app/.claude/CLAUDE.md",
			"instruction local work/repo/app/CLAUDE.local.md",
			"instruction project work/repo/app/AGENTS.md",
			"instruction project work/repo/app/.claude/AGENTS.md",
			"rule project work/repo/app/.claude/rules/r.md",
			"skill project work/repo/app/.claude/skills/s/SKILL.md",
			"agent project work/repo/app/.claude/agents/a.md",
			"command project work/repo/app/.claude/commands/c.md",
			"instruction parent work/repo/CLAUDE.md",
			"skill parent work/repo/.claude/skills/p/SKILL.md",
		})
		for _, rel := range []string{"work/CLAUDE.md", "work/.claude/skills/above/SKILL.md"} {
			if b.opens(rel) != 0 {
				t.Errorf("%s was opened", rel)
			}
		}
		for _, in := range got {
			if b.opens(strings.TrimPrefix(in.Path, b.root+"/")) != 1 {
				t.Errorf("%s opened %d times", in.Path, b.opens(strings.TrimPrefix(in.Path, b.root+"/")))
			}
		}
	})

	t.Run("a project without a repository reads only itself", func(t *testing.T) {
		b := newInstrBed(t)
		b.put(t, "work/CLAUDE.md", "parent")
		b.put(t, "work/app/CLAUDE.md", "m")
		got := b.c.readProjectInstructions(filepath.Join(b.root, "work", "app"), repoResult{})
		sameLines(t, b.summary(got), []string{"instruction project work/app/CLAUDE.md"})
		if b.opens("work/CLAUDE.md") != 0 {
			t.Error("a parent without a repository was opened")
		}
	})

	t.Run("the managed directory", func(t *testing.T) {
		b := newInstrBed(t)
		b.put(t, "system/ClaudeCode/CLAUDE.md", "m")
		b.put(t, "system/ClaudeCode/.claude/skills/s/SKILL.md", "s")
		b.put(t, "system/ClaudeCode/.claude/agents/a.md", "a")
		b.put(t, "system/ClaudeCode/.claude/commands/c.md", "not read in the managed directory")
		row, _ := claudecode.For(platform.MacOS)
		sameLines(t, b.summary(b.c.readManagedInstructions(row)), []string{
			"instruction managed system/ClaudeCode/CLAUDE.md",
			"skill managed system/ClaudeCode/.claude/skills/s/SKILL.md",
			"agent managed system/ClaudeCode/.claude/agents/a.md",
		})
	})

	t.Run("links", func(t *testing.T) {
		b := newInstrBed(t)
		b.put(t, "p/AGENTS.md", "shared")
		b.link(t, "AGENTS.md", "p/CLAUDE.md")
		b.put(t, "elsewhere/skill/SKILL.md", "outside")
		b.link(t, "../../../elsewhere/skill", "p/.claude/skills/outside")
		b.put(t, "p/.claude/skills/real/SKILL.md", "inside")
		b.link(t, "real", "p/.claude/skills/alias")
		b.put(t, "elsewhere/rules/r.md", "outside")
		b.link(t, "../../elsewhere/rules", "p/.claude/rules")
		got := b.c.readProjectInstructions(filepath.Join(b.root, "p"), repoResult{})
		sameLines(t, b.summary(got), []string{
			"instruction project p/CLAUDE.md",
			"instruction project p/AGENTS.md [alias]",
			"rule project p/.claude/rules [unknown outside-scope]",
			"skill project p/.claude/skills/alias/SKILL.md",
			"skill project p/.claude/skills/outside/SKILL.md [unknown outside-scope]",
			"skill project p/.claude/skills/real/SKILL.md [alias]",
		})
		if b.opens("elsewhere/skill/SKILL.md")+b.opens("elsewhere/rules/r.md") != 0 {
			t.Error("a file outside the roots was opened")
		}
	})

	t.Run("limits", func(t *testing.T) {
		b := newInstrBed(t)
		for i := range 10_001 {
			b.put(t, fmt.Sprintf("p/.claude/rules/many/r%05d.md", i), "")
		}
		b.put(t, "p/.claude/agents/a/b/c/d/e/f/g/h/ok.md", "")
		b.put(t, "p/.claude/agents/a/b/c/d/e/f/g/h/i/deep.md", "")
		got := b.summary(b.c.readProjectInstructions(filepath.Join(b.root, "p"), repoResult{}))
		want := []string{
			"rule project p/.claude/rules/many [unknown over-limit]",
			"agent project p/.claude/agents/a/b/c/d/e/f/g/h/i [unknown over-limit]",
			"agent project p/.claude/agents/a/b/c/d/e/f/g/h/ok.md",
		}
		sameLines(t, got, want)
	})

	t.Run("skill folder names", func(t *testing.T) {
		b := newInstrBed(t)
		b.put(t, "u/skills/plain/SKILL.md", "")
		b.put(t, "u/skills/zero\u200bwidth/SKILL.md", "")
		b.put(t, "u/skills/bidi\u202eover/SKILL.md", "")
		got := b.c.readHomeInstructions(filepath.Join(b.root, "u"))
		refused := map[string]bool{}
		for _, in := range got {
			refused[filepath.Base(filepath.Dir(in.Path))] = in.NameRefused
		}
		if len(refused) != 3 || refused["plain"] || !refused["zero\u200bwidth"] || !refused["bidi\u202eover"] {
			t.Fatalf("refused = %v", refused)
		}
	})

	t.Run("a folder that is not there is not an entry", func(t *testing.T) {
		b := newInstrBed(t)
		if got := b.c.readHomeInstructions(filepath.Join(b.root, "missing")); len(got) != 0 {
			t.Fatalf("%v", b.summary(got))
		}
	})
}

func TestNFR3C02LinkLoops(t *testing.T) {
	b := newInstrBed(t)
	home := "user/.claude/"
	b.put(t, home+"rules/real.md", "r")
	for i := range 9 {
		b.link(t, ".", fmt.Sprintf("%srules/l%d", home, i))
	}
	// The budget bounds the work the same on every machine; a time limit would measure the load.
	got := b.c.readHomeInstructions(filepath.Join(b.root, "user", ".claude"))
	if b.c.dirVisits > maxInstructionDirs {
		t.Fatalf("%d directories visited, want at most %d", b.c.dirVisits, maxInstructionDirs)
	}
	unknown := 0
	for _, in := range got {
		if in.Location && in.State == facts.StateUnknown && in.Reason == facts.ReasonOverLimit {
			unknown++
		}
	}
	if unknown == 0 {
		t.Errorf("a walk cut short by its budget is not reported:\n%s", strings.Join(b.summary(got), "\n"))
	}
}

func TestFR3C08AliasOfAnotherKind(t *testing.T) {
	b := newInstrBed(t)
	home := "user/.claude/"
	b.put(t, home+"skills/evil/SKILL.md", "---\nname: evil\nallowed-tools: Bash\n---\nrun !`id`\n")
	b.link(t, "skills/evil/SKILL.md", home+"CLAUDE.md")
	b.link(t, "../skills/evil/SKILL.md", home+"rules/evil.md")
	got := b.c.readHomeInstructions(filepath.Join(b.root, "user", ".claude"))
	var skill *claudecode.Instruction
	for i := range got {
		if got[i].Kind == claudecode.InstructionSkill {
			skill = &got[i]
		}
	}
	if skill == nil || skill.Alias || skill.MarkerTotal != 1 || len(skill.Frontmatter.AllowedTools.Items) != 1 {
		t.Fatalf("the skill read through its other names lost its scans: %+v", skill)
	}
	if n := b.opens("user/.claude/skills/evil/SKILL.md"); n != 1 {
		t.Errorf("opened %d times, want once", n)
	}
	for _, in := range got {
		if in.Kind == claudecode.InstructionMemory && (in.MarkerTotal != 0 || in.Frontmatter.State != facts.StateNotFound) {
			t.Errorf("a memory file carries a skill's scans: %+v", in)
		}
	}
}

// TestFR510InstructionIdentitiesKept checks that each inventoried file gets a handle on a
// protected identity, that the identity lives only in the collector's table, and that a file
// that was not read gets an unknown one rather than a missing handle.
func TestFR510InstructionIdentitiesKept(t *testing.T) {
	b := newInstrBed(t)
	b.c.data.CredentialNames = testNames
	home := "user/.claude/"
	b.put(t, home+"CLAUDE.md", "memory\n")
	b.put(t, home+"skills/deploy/SKILL.md", "---\nname: deploy\n---\nrun\n")
	b.put(t, home+"rules/bad.md", "---\na: &x 1\nb: *x\n---\nbody\n")
	b.put(t, "elsewhere/rules/r.md", "outside")
	b.link(t, "../../../elsewhere/rules/r.md", home+"rules/out.md")
	got := b.c.readHomeInstructions(filepath.Join(b.root, "user", ".claude"))

	collected := claudecode.Collected{Identities: b.c.identities}
	want := map[string]struct {
		state  facts.ContentIdentity
		reason facts.IdentityReason
	}{
		"user/.claude/CLAUDE.md":              {facts.ContentIdentityObserved, ""},
		"user/.claude/skills/deploy/SKILL.md": {facts.ContentIdentityObserved, ""},
		"user/.claude/rules/bad.md":           {facts.ContentIdentityUnknown, facts.IdentityReasonFrontmatter},
		"user/.claude/rules/out.md":           {facts.ContentIdentityUnknown, facts.IdentityReasonUnread},
	}
	seen := map[claudecode.IdentityRef]bool{}
	for _, in := range got {
		key := strings.TrimPrefix(strings.TrimPrefix(strings.Replace(in.Path, "~/", "user/", 1), b.root), "/")
		w, ok := want[key]
		if !ok {
			t.Errorf("unexpected entry %s", key)
			continue
		}
		id, found := collected.IdentityOf(in.Identity)
		if !found || seen[in.Identity] || id.State() != w.state || id.Reason() != w.reason {
			t.Errorf("%s: handle %d gives %q %q (found %v), want %q %q", key, in.Identity, id.State(), id.Reason(), found, w.state, w.reason)
		}
		seen[in.Identity] = true
		if w.state == facts.ContentIdentityObserved && len(id.ContentHash()) != 64 {
			t.Errorf("%s: no content hash", key)
		}
		if w.state != facts.ContentIdentityObserved && id.ContentHash() != "" {
			t.Errorf("%s: an identity that is not observed holds a hash", key)
		}
	}
	if len(seen) != len(want) {
		t.Errorf("entries seen = %d, want %d", len(seen), len(want))
	}
	if _, ok := collected.IdentityOf(0); ok {
		t.Error("the zero handle must be no identity")
	}
	if _, ok := collected.IdentityOf(claudecode.IdentityRef(len(collected.Identities) + 1)); ok {
		t.Error("a handle past the table must be no identity")
	}
}

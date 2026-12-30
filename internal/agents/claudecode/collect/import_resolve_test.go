package collect

import (
	"fmt"
	"path/filepath"
	"strings"
	"testing"

	"github.com/volodymyrdovhan/abri/internal/agents/claudecode"
	"github.com/volodymyrdovhan/abri/internal/agents/protect"
	"github.com/volodymyrdovhan/abri/internal/facts"
)

// importBed is an instruction bed with a home, a repository and a project, a body reader that
// denies environment files, and the scope the collector would set.
func importBed(t *testing.T) (*instrBed, string, claudecode.Table) {
	t.Helper()
	b := newInstrBed(t)
	b.c.userHome = filepath.Join(b.root, "user")
	b.c.homes = []string{filepath.Join(b.root, "user", ".claude")}
	b.c.managedDir = filepath.Join(b.root, "system", "ClaudeCode")
	b.c.body = newBodyReader(protect.Matcher([]facts.SensitiveLocation{{Anchor: "project", Path: ".env", Kind: "file"}}, b.c.userHome))
	b.put(t, "user/projects/repo/.git/HEAD", "")
	row, _ := claudecode.For("macos")
	return b, filepath.Join(b.root, "user", "projects", "repo", "app"), row
}

func (b *instrBed) readProject(project string) []claudecode.Instruction {
	return b.c.readProjectInstructions(project, findRepository(b.c.fs, b.root, project))
}

// importLines summarises the imports of the first memory file as "hop status [path] [external]".
func importLines(b *instrBed, in claudecode.Instruction) []string {
	var out []string
	for _, im := range in.Imports {
		line := fmt.Sprintf("%d %s", im.Hop, im.Status)
		if im.From != "" {
			line += " from " + strings.Replace(im.From, "~/", "user/", 1)
			line = strings.TrimPrefix(line, "")
		}
		if im.Path != "" {
			line += " " + strings.TrimPrefix(strings.Replace(im.Path, "~/", "user/", 1), b.root+"/")
		}
		if im.External {
			line += " external"
		}
		if im.Reason != "" {
			line += " (" + string(im.Reason) + ")"
		}
		out = append(out, line)
	}
	return out
}

func TestFR3C07Imports(t *testing.T) {
	const app = "user/projects/repo/app/"
	const canary = "importCanary6m2"

	t.Run("a target inside the project is listed once, with its hop", func(t *testing.T) {
		b, project, _ := importBed(t)
		b.put(t, app+"CLAUDE.md", "See @docs/a.md and @docs/a.md\n")
		b.put(t, app+"docs/a.md", "text "+canary+"\n")
		got := b.readProject(project)
		sameLines(t, importLines(b, got[0]), []string{"1 inside user/projects/repo/app/docs/a.md", "1 inside user/projects/repo/app/docs/a.md"})
		var imported []string
		for _, in := range got {
			if in.Imported {
				imported = append(imported, fmt.Sprintf("%s hop %d", filepath.Base(in.Path), in.ImportHop))
				if in.ImportedBy != got[0].Source {
					t.Errorf("imported by %q, want %q", in.ImportedBy, got[0].Source)
				}
			}
		}
		sameLines(t, imported, []string{"a.md hop 1"})
		if b.opens(app+"docs/a.md") != 1 {
			t.Errorf("a.md was opened %d times", b.opens(app+"docs/a.md"))
		}
		if strings.Contains(fmt.Sprintf("%+v", got), canary) {
			t.Error("the target's text was kept")
		}
	})

	t.Run("four hops are loaded, a fifth is inspected, a sixth is not opened", func(t *testing.T) {
		b, project, _ := importBed(t)
		b.put(t, app+"CLAUDE.md", "@h1.md\n")
		for i := 1; i <= 6; i++ {
			next := ""
			if i < 6 {
				next = fmt.Sprintf("@h%d.md\n", i+1)
			}
			b.put(t, fmt.Sprintf("%sh%d.md", app, i), next+canary+fmt.Sprint(i)+"\n")
		}
		got := b.readProject(project)
		sameLines(t, importLines(b, got[0]), []string{
			"1 inside user/projects/repo/app/h1.md", "2 inside from user/projects/repo/app/h1.md user/projects/repo/app/h2.md",
			"3 inside from user/projects/repo/app/h2.md user/projects/repo/app/h3.md", "4 inside from user/projects/repo/app/h3.md user/projects/repo/app/h4.md",
			"5 inside from user/projects/repo/app/h4.md user/projects/repo/app/h5.md", "6 beyond-bound from user/projects/repo/app/h5.md",
		})
		if b.opens(app+"h5.md") != 1 || b.opens(app+"h6.md") != 0 {
			t.Errorf("h5 opened %d times, h6 %d times", b.opens(app+"h5.md"), b.opens(app+"h6.md"))
		}
		hops := map[string]int{}
		for _, in := range got {
			if in.Imported {
				hops[filepath.Base(in.Path)] = in.ImportHop
			}
		}
		if fmt.Sprint(hops) != "map[h1.md:1 h2.md:2 h3.md:3 h4.md:4 h5.md:5]" {
			t.Errorf("imported files %v", hops)
		}
	})

	t.Run("a cycle ends, and a diamond lists the shared file once", func(t *testing.T) {
		b, project, _ := importBed(t)
		b.put(t, app+"CLAUDE.md", "@a.md @b.md\n")
		b.put(t, app+"a.md", "@shared.md @CLAUDE.md\n")
		b.put(t, app+"b.md", "@shared.md\n")
		b.put(t, app+"shared.md", "@a.md\n")
		got := b.readProject(project)
		lines := importLines(b, got[0])
		cycles, shared := 0, 0
		for _, l := range lines {
			if strings.Contains(l, " cycle ") {
				cycles++
			}
			if strings.HasSuffix(l, "shared.md") {
				shared++
			}
		}
		if cycles != 2 || shared != 2 {
			t.Errorf("%d cycles and %d imports of the shared file: %v", cycles, shared, lines)
		}
		n := 0
		for _, in := range got {
			if in.Imported && filepath.Base(in.Path) == "shared.md" {
				n++
			}
		}
		if n != 1 || b.opens(app+"shared.md") != 1 {
			t.Errorf("the shared file is listed %d times and opened %d times", n, b.opens(app+"shared.md"))
		}
	})

	t.Run("the roots decide, never the approval", func(t *testing.T) {
		b, project, _ := importBed(t)
		b.put(t, app+"CLAUDE.md", "@~/.claude/notes.md @../shared.md @../docs/x.md @../../outside.md @~/other.md @"+filepath.Join(b.root, "elsewhere", "abs.md")+"\n")
		b.put(t, "user/.claude/notes.md", "in the home\n")
		b.put(t, "user/projects/repo/shared.md", "directly in a parent\n")
		b.put(t, "user/projects/repo/docs/x.md", "below a parent: "+canary+"\n")
		b.put(t, "user/projects/outside.md", canary+" above the repository\n")
		b.put(t, "user/other.md", canary+" in the home folder\n")
		b.put(t, "elsewhere/abs.md", canary+" absolute\n")
		got := b.readProject(project)
		sameLines(t, importLines(b, got[0]), []string{
			"1 inside user/.claude/notes.md external", "1 inside user/projects/repo/shared.md external",
			"1 outside-scope external", "1 outside-scope external", "1 outside-scope external", "1 outside-scope external",
		})
		for _, rel := range []string{"user/projects/repo/docs/x.md", "user/projects/outside.md", "user/other.md", "elsewhere/abs.md"} {
			if b.opens(rel) != 0 {
				t.Errorf("%s was opened", rel)
			}
		}
	})

	t.Run("a link that leaves the root, a protected file and a missing one are told apart", func(t *testing.T) {
		b, project, _ := importBed(t)
		b.put(t, app+"CLAUDE.md", "@link.md @.env @env-link.md @"+canary+"Missing.md @sub/deep.md\n")
		b.put(t, "secret/out.md", canary+" outside\n")
		b.link(t, "../../../../secret/out.md", "user/projects/repo/app/link.md")
		b.put(t, app+".env", "SECRET="+canary+"\n")
		b.link(t, ".env", "user/projects/repo/app/env-link.md")
		b.put(t, app+"sub/deep.md", "fine\n")
		got := b.readProject(project)
		sameLines(t, importLines(b, got[0]), []string{
			"1 outside-scope", "1 protected (protected-target)", "1 protected (protected-target)", "1 missing", "1 inside user/projects/repo/app/sub/deep.md",
		})
		for _, rel := range []string{"secret/out.md", app + ".env"} {
			if b.opens(rel) != 0 {
				t.Errorf("%s was opened", rel)
			}
		}
		if text := fmt.Sprintf("%+v", got); strings.Contains(text, canary) || strings.Contains(text, "Missing.md") || strings.Contains(text, ".env") || strings.Contains(text, "link.md") {
			t.Errorf("a written path or text was kept: %s", text)
		}
	})

	t.Run("two names for one target open it once", func(t *testing.T) {
		b, project, _ := importBed(t)
		b.put(t, app+"CLAUDE.md", "@real.md @alias.md\n")
		b.put(t, app+"real.md", "text\n")
		b.link(t, "real.md", "user/projects/repo/app/alias.md")
		got := b.readProject(project)
		imported := 0
		for _, in := range got {
			if in.Imported {
				imported++
			}
		}
		if b.opens(app+"real.md") != 1 || imported != 1 || len(got[0].Imports) != 2 {
			t.Errorf("opened %d times, %d listed, %d imports", b.opens(app+"real.md"), imported, len(got[0].Imports))
		}
	})

	t.Run("a target that is also in the inventory is not listed again", func(t *testing.T) {
		b, project, _ := importBed(t)
		b.put(t, app+"CLAUDE.md", "@AGENTS.md\n")
		b.put(t, app+"AGENTS.md", "agents\n")
		got := b.readProject(project)
		sameLines(t, b.summary(got), []string{"instruction project user/projects/repo/app/CLAUDE.md", "instruction project user/projects/repo/app/AGENTS.md"})
		if got[1].Alias || got[1].Imported || len(got[0].Imports) != 1 || got[0].Imports[0].Status != claudecode.ImportInside {
			t.Errorf("%+v %+v", got[1], got[0].Imports)
		}
		if b.opens(app+"AGENTS.md") != 1 {
			t.Errorf("AGENTS.md was opened %d times", b.opens(app+"AGENTS.md"))
		}
	})

	t.Run("only project-level files have external imports", func(t *testing.T) {
		b, project, row := importBed(t)
		b.put(t, "user/.claude/CLAUDE.md", "@notes/x.md @../outside-home.md\n")
		b.put(t, "user/.claude/notes/x.md", "in the home\n")
		b.put(t, "user/outside-home.md", "outside\n")
		home := b.c.readHomeInstructions(filepath.Join(b.root, "user", ".claude"))
		sameLines(t, importLines(b, home[0]), []string{"1 inside user/.claude/notes/x.md", "1 outside-scope"})
		b.put(t, "system/ClaudeCode/CLAUDE.md", "@../elsewhere.md\n")
		managed := b.c.readManagedInstructions(row)
		sameLines(t, importLines(b, managed[0]), []string{"1 outside-scope"})
		b.put(t, app+"CLAUDE.md", "@docs/a.md @~/.claude/notes/x.md\n")
		b.put(t, app+"docs/a.md", "a\n")
		got := b.readProject(project)
		sameLines(t, importLines(b, got[0]), []string{"1 inside user/projects/repo/app/docs/a.md", "1 inside user/.claude/notes/x.md external"})
	})

	t.Run("a block comment and a long list", func(t *testing.T) {
		b, project, _ := importBed(t)
		var text strings.Builder
		text.WriteString("<!-- @hidden.md -->\n")
		for i := range 300 {
			fmt.Fprintf(&text, "@missing%d.md\n", i)
		}
		b.put(t, app+"CLAUDE.md", text.String())
		got := b.readProject(project)
		if n := len(got[0].Imports); n != maxImportsPerFile+1 {
			t.Fatalf("%d imports", n)
		}
		first, last := got[0].Imports[0], got[0].Imports[maxImportsPerFile]
		if first.Status != claudecode.ImportUnknown || first.Reason != facts.ReasonUnsupported || last.Reason != facts.ReasonOverLimit || got[0].ImportTokens != 301 {
			t.Errorf("first %+v, last %+v, tokens %d", first, last, got[0].ImportTokens)
		}
	})
}

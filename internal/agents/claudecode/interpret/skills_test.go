package interpret

import (
	"testing"

	"github.com/volodymyrdovhan/abri/internal/agents/claudecode"
	"github.com/volodymyrdovhan/abri/internal/facts"
)

// skillFacts runs the instruction facts of one context and returns the tool grant and shell
// facts of the given kind, by path.
func skillFacts(t *testing.T, version, kind string, ls []layer, h claudecode.Home, p *claudecode.Project, states ...pluginState) map[string]facts.Fact {
	t.Helper()
	in := newInterpreter(version)
	ctx := facts.Context{ID: "ctx", Agent: claudecode.Agent, Session: facts.SessionInteractive}
	out := map[string]facts.Fact{}
	for _, f := range in.instructionFacts(ctx, h, p, ls, pluginResult{states: states}) {
		if f.Kind == kind {
			path, _ := f.Attrs["path"].(string)
			out[path] = f
		}
	}
	return out
}

func resultOf(f facts.Fact) string {
	result, _ := f.Attrs["result"].(string)
	reason, _ := f.Attrs["reason"].(string)
	because, _ := f.Attrs["because"].(string)
	return result + "/" + reason + "/" + because
}

func withGrants(in claudecode.Instruction, items ...string) claudecode.Instruction {
	in.Frontmatter = claudecode.Frontmatter{State: facts.StatePresent, AllowedTools: claudecode.List{State: facts.StatePresent, Items: items}}
	return in
}

func TestFR3C11Grants(t *testing.T) {
	user := layer{s: present("u", "user")}
	home := func(list ...claudecode.Instruction) claudecode.Home { return claudecode.Home{Instructions: list} }
	lock := func(set bool) layer {
		s := present("m", "managed")
		s.ManagedRulesOnly = claudecode.Value{State: facts.StatePresent, Bool: set}
		return layer{s: s, managed: true}
	}
	const current = "2.1.292"

	t.Run("a repository grant is reported whatever the trust", func(t *testing.T) {
		p := projectOf(withGrants(instr("skill", "project", ".claude/skills/s/SKILL.md"), "Bash"), withGrants(instr("command", "project", ".claude/commands/c.md"), "Write"))
		got := skillFacts(t, current, facts.KindInstructionTools, []layer{user}, home(), p)
		for path, want := range map[string]string{"~/.claude/skills/s/SKILL.md": "yes//", "~/.claude/commands/c.md": "yes//"} {
			if g := resultOf(got[path]); g != want {
				t.Errorf("%s: %s, want %s", path, g, want)
			}
		}
	})

	t.Run("a user, managed or synced grant is not reported", func(t *testing.T) {
		h := home(withGrants(instr("skill", "user", ".claude/skills/u/SKILL.md"), "Bash"), withGrants(instr("skill", "synced", ".claude/skills/synced/p/SKILL.md"), "Bash"))
		h.Managed.Instructions = []claudecode.Instruction{withGrants(instr("skill", "managed", "ClaudeCode/.claude/skills/m/SKILL.md"), "Bash")}
		for path, f := range skillFacts(t, current, facts.KindInstructionTools, []layer{user}, h, projectOf()) {
			if resultOf(f) != "no//" {
				t.Errorf("%s: %s", path, resultOf(f))
			}
		}
	})

	t.Run("a plugin skill counts as a repository one only in a project install", func(t *testing.T) {
		skill := withGrants(instr("skill", "plugin", "skills/s/SKILL.md"), "Bash")
		for scope, want := range map[string]string{"project": "yes//", "local": "yes//", "user": "no//"} {
			rec := claudecode.PluginRecord{ID: "t@m", Scope: scope, Instructions: []claudecode.Instruction{skill}}
			got := skillFacts(t, current, facts.KindInstructionTools, []layer{user}, home(), projectOf(), pluginState{rec: rec, applies: "yes"})
			if g := resultOf(got["~/skills/s/SKILL.md"]); g != want {
				t.Errorf("%s: %s, want %s", scope, g, want)
			}
		}
	})

	t.Run("a managed lock on permission rules", func(t *testing.T) {
		p := projectOf(withGrants(instr("skill", "project", ".claude/skills/s/SKILL.md"), "Bash"))
		for version, want := range map[string]string{
			"2.1.282": "no//managed-rules-only", current: "no//managed-rules-only",
			"2.1.281": "unknown/lock-effect-unproven/", "": "unknown/lock-effect-unproven/",
		} {
			got := skillFacts(t, version, facts.KindInstructionTools, []layer{user, lock(true)}, home(), p)
			if g := resultOf(got["~/.claude/skills/s/SKILL.md"]); g != want {
				t.Errorf("version %q: %s, want %s", version, g, want)
			}
		}
		if g := resultOf(skillFacts(t, current, facts.KindInstructionTools, []layer{user, lock(false)}, home(), p)["~/.claude/skills/s/SKILL.md"]); g != "yes//" {
			t.Errorf("lock set to false: %s", g)
		}
		unreadable := layer{s: claudecode.Settings{Source: "m", Scope: "managed", State: facts.StateUnknown, Reason: facts.ReasonMalformed}, managed: true}
		if g := resultOf(skillFacts(t, current, facts.KindInstructionTools, []layer{user, unreadable}, home(), p)["~/.claude/skills/s/SKILL.md"]); g != "unknown/malformed/" {
			t.Errorf("unreadable managed settings: %s", g)
		}
	})

	t.Run("an unreadable front matter in a repository skill is unknown", func(t *testing.T) {
		rejected := withFrontmatter(instr("skill", "project", ".claude/skills/r/SKILL.md"), facts.StateUnknown, facts.ReasonFrontmatterRejected, "", 0)
		got := skillFacts(t, current, facts.KindInstructionTools, []layer{user}, home(), projectOf(rejected))
		if g := resultOf(got["~/.claude/skills/r/SKILL.md"]); g != "unknown/frontmatter-rejected/" {
			t.Errorf("rejected: %s", g)
		}
		if got := skillFacts(t, current, facts.KindInstructionTools, []layer{user}, home(), projectOf(instr("skill", "project", ".claude/skills/n/SKILL.md"))); len(got) != 0 {
			t.Errorf("a skill without allowed-tools has a grant fact: %v", got)
		}
	})

	t.Run("breadth in words", func(t *testing.T) {
		in := newInterpreter(current)
		for _, c := range []struct {
			grants  []string
			summary string
		}{
			{[]string{"Bash"}, "any command"},
			{[]string{"Bash(git *)"}, "broad groups of commands"},
			{[]string{"Bash(git status)"}, "specific commands"},
			{[]string{"Read", "Edit"}, "file edits and other tools"},
			{[]string{"WebFetch"}, "web access"},
			{[]string{"Bash", "Write", "WebSearch", "Task"}, "any command, file edits, web access and other tools"},
			{nil, "tools"},
		} {
			if s, _ := in.grantSummary(c.grants); s != c.summary {
				t.Errorf("%v: %q, want %q", c.grants, s, c.summary)
			}
		}
	})
}

func TestFR3C12Markers(t *testing.T) {
	user := layer{s: present("u", "user")}
	home := func(list ...claudecode.Instruction) claudecode.Home { return claudecode.Home{Instructions: list} }
	const current = "2.1.292"
	marked := func(in claudecode.Instruction) claudecode.Instruction {
		in.Markers = []claudecode.Marker{{Form: claudecode.MarkerInline, Line: 3, Column: 7}, {Form: claudecode.MarkerBlock, Line: 9, Column: 1}}
		in.MarkerTotal = 2
		return in
	}
	disabled := func(managed bool, value bool) layer {
		s := present("s", "user")
		s.DisableSkillShell = claudecode.Value{State: facts.StatePresent, Bool: value}
		if managed {
			s.Scope = "managed"
		}
		return layer{s: s, managed: managed}
	}
	one := func(t *testing.T, in claudecode.Instruction, ls ...layer) facts.Fact {
		t.Helper()
		h, p := home(), projectOf(in)
		if in.Origin == "user" || in.Origin == "synced" || in.Origin == "managed" {
			h, p = home(in), projectOf()
			if in.Origin == "managed" {
				h = home()
				h.Managed.Instructions = []claudecode.Instruction{in}
			}
		}
		got := skillFacts(t, current, facts.KindInstructionShell, append([]layer{user}, ls...), h, p)
		f, ok := got[in.Path]
		if !ok {
			t.Fatalf("no shell fact for %s", in.Path)
		}
		return f
	}
	skill := func(origin string) claudecode.Instruction {
		return marked(instr("skill", origin, ".claude/skills/s/SKILL.md"))
	}

	t.Run("a definite marker in a loaded skill or command", func(t *testing.T) {
		for _, kind := range []string{"skill", "command"} {
			f := one(t, marked(instr(kind, "project", ".claude/x/S.md")))
			if g := resultOf(f); g != "yes//" {
				t.Errorf("%s: %s", kind, g)
			}
			if f.Attrs["locations"] != "command in backticks at 3:7, block at 9:1" {
				t.Errorf("%s locations: %v", kind, f.Attrs["locations"])
			}
		}
	})

	t.Run("more than twenty markers are counted", func(t *testing.T) {
		in := skill("project")
		in.MarkerTotal = 25
		in.Markers = make([]claudecode.Marker, 20)
		for i := range in.Markers {
			in.Markers[i] = claudecode.Marker{Form: claudecode.MarkerInline, Line: i + 1, Column: 1}
		}
		if g, _ := one(t, in).Attrs["locations"].(string); g[len(g)-len(" and 5 more"):] != " and 5 more" {
			t.Errorf("locations: %s", g)
		}
	})

	t.Run("disableSkillShellExecution", func(t *testing.T) {
		for name, c := range map[string]struct {
			origin string
			ls     []layer
			want   string
		}{
			"managed true wins":            {"project", []layer{disabled(true, true), disabled(false, false)}, "no//shell-disabled"},
			"managed false does not":       {"project", []layer{disabled(true, false)}, "yes//"},
			"user true stops a user skill": {"user", []layer{disabled(false, true)}, "no//shell-disabled"},
			"managed directory unaffected": {"managed", []layer{disabled(true, true)}, "yes//"},
			"synced never runs":            {"synced", nil, "no//synced"},
		} {
			if g := resultOf(one(t, skill(c.origin), c.ls...)); g != c.want {
				t.Errorf("%s: %s, want %s", name, g, c.want)
			}
		}
		broken := present("s", "user")
		broken.DisableSkillShell = claudecode.Value{State: facts.StateUnknown}
		if g := resultOf(one(t, skill("project"), layer{s: broken})); g != "unknown/malformed/" {
			t.Errorf("an unreadable setting: %s", g)
		}
	})

	t.Run("a pattern only in ordinary code is unknown, not harmless", func(t *testing.T) {
		in := instr("skill", "project", ".claude/skills/s/SKILL.md")
		in.MarkerUnknown = 2
		if g := resultOf(one(t, in)); g != "unknown/marker-in-code/" {
			t.Errorf("%s", g)
		}
		if got := skillFacts(t, current, facts.KindInstructionShell, []layer{user}, home(), projectOf(instr("skill", "project", ".claude/skills/n/SKILL.md"))); len(got) != 0 {
			t.Errorf("a skill without a marker has a shell fact: %v", got)
		}
	})

	t.Run("an unreadable front matter leaves it unknown", func(t *testing.T) {
		in := skill("project")
		in.Frontmatter = claudecode.Frontmatter{State: facts.StateUnknown, Reason: facts.ReasonFrontmatterRejected}
		if g := resultOf(one(t, in)); g != "unknown/frontmatter-rejected/" {
			t.Errorf("%s", g)
		}
	})
}

func TestFR3C11MalformedGrant(t *testing.T) {
	user := layer{s: present("u", "user")}
	bad := instr("skill", "project", ".claude/skills/s/SKILL.md")
	bad.Frontmatter = claudecode.Frontmatter{State: facts.StatePresent, AllowedTools: claudecode.List{State: facts.StateUnknown}}
	got := skillFacts(t, "2.1.292", facts.KindInstructionTools, []layer{user}, claudecode.Home{}, projectOf(bad))
	if g := resultOf(got["~/.claude/skills/s/SKILL.md"]); g != "unknown/malformed/" {
		t.Errorf("an allowed-tools value that is not a list: %s", g)
	}
}

func TestFR3C12UnreadBodyAndPrecedence(t *testing.T) {
	user := layer{s: present("u", "user")}
	unread := instr("skill", "project", ".claude/skills/s/SKILL.md")
	unread.State, unread.Reason = facts.StateUnknown, facts.ReasonOverLimit
	got := skillFacts(t, "2.1.292", facts.KindInstructionShell, []layer{user}, claudecode.Home{}, projectOf(unread))
	if g := resultOf(got["~/.claude/skills/s/SKILL.md"]); g != "unknown/over-limit/" {
		t.Errorf("a body that was not read: %s", g)
	}

	managedFalse := present("m", "managed")
	managedFalse.DisableSkillShell = claudecode.Value{State: facts.StatePresent, Bool: false}
	projectTrue := present("p", "project")
	projectTrue.DisableSkillShell = claudecode.Value{State: facts.StatePresent, Bool: true}
	marked := instr("skill", "project", ".claude/skills/s/SKILL.md")
	marked.Markers, marked.MarkerTotal = []claudecode.Marker{{Form: claudecode.MarkerInline, Line: 1, Column: 1}}, 1
	got = skillFacts(t, "2.1.292", facts.KindInstructionShell, []layer{{s: managedFalse, managed: true}, {s: projectTrue, project: true}, user}, claudecode.Home{}, projectOf(marked))
	if g := resultOf(got["~/.claude/skills/s/SKILL.md"]); g != "yes//" {
		t.Errorf("a managed false beats a project true: %s", g)
	}
}

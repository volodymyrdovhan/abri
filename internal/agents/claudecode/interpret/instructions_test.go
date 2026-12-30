package interpret

import (
	"fmt"
	"slices"
	"strings"
	"testing"

	"github.com/volodymyrdovhan/abri/internal/agents/claudecode"
	"github.com/volodymyrdovhan/abri/internal/facts"
)

// instr is a readable instruction file at a path.
func instr(kind, origin, key string) claudecode.Instruction {
	return claudecode.Instruction{
		Kind: kind, Origin: origin, Path: "~/" + key, Source: "src-" + origin + "-" + key, Key: key, State: facts.StatePresent,
		Frontmatter: claudecode.Frontmatter{State: facts.StateNotFound},
	}
}

func withFrontmatter(in claudecode.Instruction, state facts.State, reason facts.Reason, name string, paths int) claudecode.Instruction {
	in.Frontmatter = claudecode.Frontmatter{State: state, Reason: reason, Name: name, Paths: paths, HasDescription: name != ""}
	return in
}

func modeSettings(scope string, current, legacy string) claudecode.Settings {
	s := present("u", scope)
	set := func(v string) claudecode.InstructionMode {
		if v == "" {
			return claudecode.InstructionMode{State: facts.StateNotFound}
		}
		return claudecode.InstructionMode{State: facts.StatePresent, Mode: v}
	}
	s.Plugins.InstructionFiles = claudecode.InstructionFilesSetting{Current: set(current), Legacy: set(legacy)}
	return s
}

// decided runs the instruction facts of one context and indexes them by path.
func decided(t *testing.T, version string, ls []layer, h claudecode.Home, p *claudecode.Project, states ...pluginState) map[string]facts.Fact {
	t.Helper()
	in := newInterpreter(version)
	ctx := facts.Context{ID: "ctx", Agent: claudecode.Agent, Session: facts.SessionInteractive}
	out := map[string]facts.Fact{}
	for _, f := range in.instructionFacts(ctx, h, p, ls, pluginResult{states: states}) {
		if f.Kind == facts.KindInstructionHidden || f.Kind == facts.KindInstructionTools || f.Kind == facts.KindInstructionShell {
			continue
		}
		if f.Kind != facts.KindInstruction {
			t.Fatalf("unexpected fact kind %q", f.Kind)
		}
		path, _ := f.Attrs["path"].(string)
		if _, dup := out[path]; dup {
			t.Fatalf("two facts for %s", path)
		}
		out[path] = f
	}
	return out
}

type want struct{ phase, applies, because, reason string }

func check(t *testing.T, facts map[string]facts.Fact, path string, w want) {
	t.Helper()
	f, ok := facts[path]
	if !ok {
		t.Errorf("%s: no fact", path)
		return
	}
	got := want{f.Attrs["phase"].(string), f.Attrs["applies"].(string), f.Attrs["because"].(string), ""}
	if r, ok := f.Attrs["reason"].(string); ok {
		got.reason = r
	}
	if got != w {
		t.Errorf("%s = %+v, want %+v", path, got, w)
	}
}

func projectOf(list ...claudecode.Instruction) *claudecode.Project {
	return &claudecode.Project{Path: "~/p", Instructions: list}
}

func TestFR3C02Applicability(t *testing.T) {
	user := layer{s: present("u", "user")}
	home := func(list ...claudecode.Instruction) claudecode.Home { return claudecode.Home{Instructions: list} }
	const v = "2.1.292"

	t.Run("memory files, rules and components", func(t *testing.T) {
		p := projectOf(
			instr("instruction", "project", "CLAUDE.md"),
			instr("rule", "project", ".claude/rules/a.md"),
			withFrontmatter(instr("rule", "project", ".claude/rules/scoped.md"), facts.StatePresent, "", "", 2),
			withFrontmatter(instr("rule", "project", ".claude/rules/broken.md"), facts.StateUnknown, facts.ReasonMalformed, "", 0),
			withFrontmatter(instr("rule", "project", ".claude/rules/rejected.md"), facts.StateUnknown, facts.ReasonFrontmatterRejected, "", 0),
			instr("rule", "parent", "../.claude/rules/p.md"),
			instr("skill", "project", ".claude/skills/s/SKILL.md"),
			instr("command", "project", ".claude/commands/c.md"),
			instr("command", "parent", "../.claude/commands/c.md"),
		)
		got := decided(t, v, []layer{user}, home(), p)
		check(t, got, "~/CLAUDE.md", want{"startup", "yes", "", ""})
		check(t, got, "~/.claude/rules/a.md", want{"startup", "yes", "", ""})
		check(t, got, "~/.claude/rules/scoped.md", want{"on-demand", "conditional", "path-scoped", ""})
		check(t, got, "~/.claude/rules/broken.md", want{"startup", "yes", "", ""})
		if got["~/.claude/rules/broken.md"].Evidence.State != facts.EvidenceInferred {
			t.Errorf("a rule with broken YAML is %s, want inferred", got["~/.claude/rules/broken.md"].Evidence.State)
		}
		check(t, got, "~/.claude/rules/rejected.md", want{"unknown", "unknown", "frontmatter-rejected", "frontmatter-rejected"})
		check(t, got, "~/../.claude/rules/p.md", want{"startup", "unknown", "parent-rules", "no-documented-basis"})
		check(t, got, "~/.claude/skills/s/SKILL.md", want{"invocation", "conditional", "invoked", ""})
		check(t, got, "~/.claude/commands/c.md", want{"invocation", "conditional", "invoked", ""})
		check(t, got, "~/../.claude/commands/c.md", want{"invocation", "unknown", "parent-commands", "no-documented-basis"})
	})

	t.Run("a place that could not be listed is unknown", func(t *testing.T) {
		loc := instr("rule", "project", ".claude/rules")
		loc.Location, loc.State, loc.Reason = true, facts.StateUnknown, facts.ReasonOutsideScope
		got := decided(t, v, []layer{user}, home(), projectOf(loc))
		check(t, got, "~/.claude/rules", want{"unknown", "unknown", "location-unlisted", "outside-scope"})
	})

	t.Run("managed-only leaves out user, project and local files, not managed ones or path-scoped rules", func(t *testing.T) {
		managedOnly := layer{s: modeSettings("user", "managed-only", "")}
		h := home(instr("instruction", "user", ".claude/CLAUDE.md"))
		h.Managed.Instructions = []claudecode.Instruction{instr("instruction", "managed", "ClaudeCode/CLAUDE.md")}
		p := projectOf(
			instr("instruction", "project", "CLAUDE.md"), instr("instruction", "local", "CLAUDE.local.md"),
			instr("rule", "project", ".claude/rules/a.md"),
			withFrontmatter(instr("rule", "project", ".claude/rules/scoped.md"), facts.StatePresent, "", "", 1),
			instr("skill", "project", ".claude/skills/s/SKILL.md"),
		)
		got := decided(t, v, []layer{managedOnly}, h, p)
		check(t, got, "~/.claude/CLAUDE.md", want{"startup", "no", "instruction-files-managed-only", ""})
		check(t, got, "~/CLAUDE.md", want{"startup", "no", "instruction-files-managed-only", ""})
		check(t, got, "~/CLAUDE.local.md", want{"startup", "no", "instruction-files-managed-only", ""})
		check(t, got, "~/.claude/rules/a.md", want{"startup", "no", "instruction-files-managed-only", ""})
		check(t, got, "~/ClaudeCode/CLAUDE.md", want{"startup", "yes", "", ""})
		check(t, got, "~/.claude/rules/scoped.md", want{"on-demand", "conditional", "path-scoped", ""})
		check(t, got, "~/.claude/skills/s/SKILL.md", want{"invocation", "conditional", "invoked", ""})
	})

	t.Run("a mode set in project or local settings is ignored", func(t *testing.T) {
		project := layer{s: modeSettings("project", "managed-only", "managed-only"), project: true}
		got := decided(t, v, []layer{project, user}, home(), projectOf(instr("instruction", "project", "CLAUDE.md")))
		check(t, got, "~/CLAUDE.md", want{"startup", "yes", "", ""})
	})

	t.Run("claudeMdExcludes makes files that could match unknown, never not loaded", func(t *testing.T) {
		s := present("s", "project")
		s.ClaudeMdExcludes = claudecode.ExcludesSetting{State: facts.StatePresent, Count: 2}
		h := home()
		h.Managed.Instructions = []claudecode.Instruction{instr("instruction", "managed", "ClaudeCode/CLAUDE.md")}
		p := projectOf(instr("instruction", "project", "CLAUDE.md"), instr("rule", "project", ".claude/rules/a.md"), instr("skill", "project", ".claude/skills/s/SKILL.md"))
		got := decided(t, v, []layer{{s: s, project: true}, user}, h, p)
		check(t, got, "~/CLAUDE.md", want{"startup", "unknown", "may-be-excluded", "may-be-excluded"})
		check(t, got, "~/.claude/rules/a.md", want{"startup", "unknown", "may-be-excluded", "may-be-excluded"})
		check(t, got, "~/ClaudeCode/CLAUDE.md", want{"startup", "yes", "", ""})
		check(t, got, "~/.claude/skills/s/SKILL.md", want{"invocation", "conditional", "invoked", ""})
		empty := present("s", "project")
		empty.ClaudeMdExcludes = claudecode.ExcludesSetting{State: facts.StatePresent}
		check(t, decided(t, v, []layer{{s: empty, project: true}, user}, home(), p), "~/CLAUDE.md", want{"startup", "yes", "", ""})
		bad := present("s", "project")
		bad.ClaudeMdExcludes = claudecode.ExcludesSetting{State: facts.StateUnknown}
		check(t, decided(t, v, []layer{{s: bad, project: true}, user}, home(), p), "~/CLAUDE.md", want{"startup", "unknown", "excludes-unknown", "malformed"})
		unknownLocal := layer{s: claudecode.Settings{Source: "l", Scope: "project-local", State: facts.StateUnknown, Reason: facts.ReasonRepositoryRootUnknown}, project: true, local: true}
		check(t, decided(t, v, []layer{unknownLocal, user}, home(), p), "~/CLAUDE.md", want{"startup", "unknown", "excludes-unknown", "repository-root-unknown"})
		unreadable := layer{s: claudecode.Settings{Source: "u", Scope: "user", State: facts.StateUnknown, Reason: facts.ReasonMalformed}}
		check(t, decided(t, v, []layer{unreadable}, home(), p), "~/CLAUDE.md", want{"startup", "unknown", "instruction-files", "malformed"})
	})

	t.Run("a memory file over 4 MiB is unknown", func(t *testing.T) {
		big := instr("instruction", "project", "CLAUDE.md")
		big.OverLaunchLimit = true
		bigManaged := instr("instruction", "managed", "ClaudeCode/CLAUDE.md")
		bigManaged.OverLaunchLimit = true
		h := home()
		h.Managed.Instructions = []claudecode.Instruction{bigManaged}
		got := decided(t, v, []layer{user}, h, projectOf(big))
		check(t, got, "~/CLAUDE.md", want{"startup", "unknown", "over-launch-limit", "launch-limit-unproven"})
		check(t, got, "~/ClaudeCode/CLAUDE.md", want{"startup", "unknown", "over-launch-limit", "launch-limit-unproven"})
	})

	t.Run("skills", func(t *testing.T) {
		refused := instr("skill", "project", ".claude/skills/bad/SKILL.md")
		refused.NameRefused = true
		byName := withFrontmatter(instr("skill", "project", ".claude/skills/n/SKILL.md"), facts.StatePresent, "", "x", 0)
		byName.Frontmatter.NameRefused = true
		undecodable := instr("skill", "project", ".claude/skills/u/SKILL.md")
		undecodable.NameUndecodable = true
		inPlugin := instr("skill", "plugin", "skills/bad/SKILL.md")
		inPlugin.NameRefused = true
		synced := instr("skill", "synced", ".claude/skills/synced/pdf/SKILL.md")
		broken := withFrontmatter(instr("skill", "project", ".claude/skills/b/SKILL.md"), facts.StateUnknown, facts.ReasonMalformed, "", 0)
		rejected := withFrontmatter(instr("skill", "project", ".claude/skills/r/SKILL.md"), facts.StateUnknown, facts.ReasonFrontmatterRejected, "", 0)
		h := home(synced)
		got := decided(t, v, []layer{user}, h, projectOf(refused, byName, undecodable, broken, rejected), pluginState{rec: claudecode.PluginRecord{ID: "t@m", Instructions: []claudecode.Instruction{inPlugin}}, applies: "yes"})
		check(t, got, "~/.claude/skills/bad/SKILL.md", want{"invocation", "no", "name-refused", "name-refused"})
		check(t, got, "~/.claude/skills/n/SKILL.md", want{"invocation", "no", "name-refused", "name-refused"})
		check(t, got, "~/.claude/skills/u/SKILL.md", want{"invocation", "unknown", "name-undecodable", "invalid-encoding"})
		check(t, got, "~/skills/bad/SKILL.md", want{"invocation", "conditional", "invoked", ""})
		check(t, got, "~/.claude/skills/synced/pdf/SKILL.md", want{"invocation", "unknown", "synced", "account-dependent"})
		check(t, got, "~/.claude/skills/b/SKILL.md", want{"invocation", "conditional", "invoked", ""})
		if got["~/.claude/skills/b/SKILL.md"].Evidence.State != facts.EvidenceInferred {
			t.Error("a skill with broken YAML is not inferred")
		}
		check(t, got, "~/.claude/skills/r/SKILL.md", want{"unknown", "unknown", "frontmatter-rejected", "frontmatter-rejected"})
	})

	t.Run("agents", func(t *testing.T) {
		named := withFrontmatter(instr("agent", "project", ".claude/agents/ok.md"), facts.StatePresent, "", "ok", 0)
		noName := withFrontmatter(instr("agent", "project", ".claude/agents/noname.md"), facts.StatePresent, "", "", 0)
		none := instr("agent", "project", ".claude/agents/docs.md")
		broken := withFrontmatter(instr("agent", "project", ".claude/agents/broken.md"), facts.StateUnknown, facts.ReasonMalformed, "", 0)
		rejected := withFrontmatter(instr("agent", "project", ".claude/agents/rej.md"), facts.StateUnknown, facts.ReasonFrontmatterRejected, "", 0)
		pluginBroken := withFrontmatter(instr("agent", "plugin", "agents/broken.md"), facts.StateUnknown, facts.ReasonMalformed, "", 0)
		pluginNone := instr("agent", "plugin", "agents/plain.md")
		got := decided(t, v, []layer{user}, home(), projectOf(named, noName, none, broken, rejected),
			pluginState{rec: claudecode.PluginRecord{ID: "t@m", Instructions: []claudecode.Instruction{pluginBroken, pluginNone}}, applies: "yes"})
		check(t, got, "~/.claude/agents/ok.md", want{"invocation", "conditional", "invoked", ""})
		check(t, got, "~/.claude/agents/noname.md", want{"invocation", "no", "agent-skipped", "agent-skipped"})
		check(t, got, "~/.claude/agents/docs.md", want{"invocation", "no", "agent-skipped", "agent-skipped"})
		check(t, got, "~/.claude/agents/broken.md", want{"invocation", "no", "agent-skipped", "agent-skipped"})
		check(t, got, "~/.claude/agents/rej.md", want{"unknown", "unknown", "frontmatter-rejected", "frontmatter-rejected"})
		check(t, got, "~/agents/broken.md", want{"invocation", "conditional", "invoked", ""})
		check(t, got, "~/agents/plain.md", want{"invocation", "conditional", "invoked", ""})
	})

	t.Run("strictPluginOnlyCustomization", func(t *testing.T) {
		strict := func(on bool, kinds ...string) layer {
			s := present("m", "managed")
			s.Plugins.StrictCustomisation = claudecode.Value{State: facts.StatePresent, Bool: on}
			s.Plugins.StrictKinds = claudecode.List{State: facts.StatePresent, Items: kinds}
			return layer{s: s, managed: true}
		}
		named := withFrontmatter(instr("agent", "project", ".claude/agents/ok.md"), facts.StatePresent, "", "ok", 0)
		p := projectOf(instr("skill", "project", ".claude/skills/s/SKILL.md"), named, instr("command", "project", ".claude/commands/c.md"))
		h := home(instr("skill", "managed", "ClaudeCode/.claude/skills/m/SKILL.md"))
		for name, tt := range map[string]struct {
			layer                 layer
			skill, agent, command string
		}{
			"on for every kind": {strict(true), "unknown", "unknown", "unknown"},
			"a list of kinds":   {strict(true, "skills", "hooks"), "unknown", "conditional", "conditional"},
			"hooks only":        {strict(true, "hooks"), "conditional", "conditional", "conditional"},
			"an unknown kind":   {strict(true, "workflows"), "unknown", "unknown", "unknown"},
			"explicitly off":    {strict(false), "conditional", "conditional", "conditional"},
		} {
			got := decided(t, v, []layer{tt.layer, user}, h, p)
			for path, w := range map[string]string{"~/.claude/skills/s/SKILL.md": tt.skill, "~/.claude/agents/ok.md": tt.agent, "~/.claude/commands/c.md": tt.command} {
				if g := got[path].Attrs["applies"]; g != w {
					t.Errorf("%s: %s applies %v, want %s", name, path, g, w)
				}
			}
			if g := got["~/ClaudeCode/.claude/skills/m/SKILL.md"].Attrs["applies"]; g != "conditional" {
				t.Errorf("%s: a managed skill is %v", name, g)
			}
		}
	})

	t.Run("a plugin's files follow the plugin", func(t *testing.T) {
		skill := instr("skill", "plugin", "skills/s/SKILL.md")
		for applies, want := range map[string]string{"yes": "conditional", "no": "no", "unknown": "unknown"} {
			st := pluginState{rec: claudecode.PluginRecord{ID: "t@m", Instructions: []claudecode.Instruction{skill}}, applies: applies, reason: facts.ReasonPluginNotInstalled}
			got := decided(t, v, []layer{user}, home(), nil, st)
			if g := got["~/skills/s/SKILL.md"].Attrs["applies"]; g != want {
				t.Errorf("plugin %s: %v, want %s", applies, g, want)
			}
		}
	})

	t.Run("names above the repository root", func(t *testing.T) {
		p := projectOf()
		p.AboveRoot = []claudecode.AboveRootEntry{
			{Dir: "~", Name: "CLAUDE.md", Source: "a1", State: facts.StatePresent},
			{Dir: "~", Name: ".claude/CLAUDE.md", Source: "a2", State: facts.StateUnknown, Reason: facts.ReasonUnsupported},
		}
		got := decided(t, v, []layer{user}, home(), p)
		check(t, got, "~/CLAUDE.md", want{"startup", "yes", "", ""})
		if f := got["~/.claude/CLAUDE.md"]; f.Attrs["origin"] != "above-root" || f.Attrs["read"] != "unknown" {
			t.Errorf("%+v", f.Attrs)
		}
	})

	t.Run("the managed claudeMd text counts once, the last document winning", func(t *testing.T) {
		doc := func(id string, with bool) layer {
			s := present(id, "managed")
			if with {
				s.ClaudeMd = claudecode.Instruction{Kind: "instruction", Origin: claudecode.OriginManagedInline, Path: "claudeMd", Source: id, Key: "claudeMd", State: facts.StatePresent}
			}
			return layer{s: s, managed: true}
		}
		in := newInterpreter(v)
		ctx := facts.Context{ID: "ctx"}
		var out []facts.Fact
		for _, f := range in.instructionFacts(ctx, home(), nil, []layer{doc("last", true), doc("first", true), user}, pluginResult{}) {
			if f.Kind == facts.KindInstruction {
				out = append(out, f)
			}
		}
		if len(out) != 1 || out[0].Evidence.Sources[0].Source != "last" {
			t.Fatalf("%d facts: %+v", len(out), out)
		}
		check(t, map[string]facts.Fact{"claudeMd": out[0]}, "claudeMd", want{"startup", "yes", "", ""})
	})
}

func TestFR3C03AgentsMD(t *testing.T) {
	agents := instr("instruction", "project", "AGENTS.md")
	dotAgents := instr("instruction", "project", ".claude/AGENTS.md")
	user := layer{s: present("u", "user")}
	h := claudecode.Home{}
	decide := func(t *testing.T, version string, ls []layer, p *claudecode.Project) (string, string, string) {
		t.Helper()
		f := decided(t, version, ls, h, p)["~/AGENTS.md"]
		reason, _ := f.Attrs["reason"].(string)
		return f.Attrs["applies"].(string), f.Attrs["because"].(string), reason
	}

	t.Run("version boundaries", func(t *testing.T) {
		for version, w := range map[string][3]string{
			"2.1.276": {"no", "agents-md-version", ""},
			"2.1.277": {"unknown", "agents-md-session", "session-dependent"},
			"2.1.280": {"unknown", "agents-md-session", "session-dependent"},
			"2.1.281": {"yes", "no-claude-md", ""},
			"2.1.307": {"yes", "no-claude-md", ""},
			"":        {"unknown", "agents-md-version", "version-unknown"},
		} {
			a, b, c := decide(t, version, []layer{user}, projectOf(agents))
			if [3]string{a, b, c} != w {
				t.Errorf("%q: %s %s %s, want %v", version, a, b, c, w)
			}
		}
	})

	t.Run("any CLAUDE.md that counts, near or far", func(t *testing.T) {
		for name, p := range map[string]*claudecode.Project{
			"in the project":       projectOf(agents, instr("instruction", "project", "CLAUDE.md")),
			"inside .claude":       projectOf(agents, instr("instruction", "project", ".claude/CLAUDE.md")),
			"CLAUDE.local.md":      projectOf(agents, instr("instruction", "local", "CLAUDE.local.md")),
			"in a parent":          projectOf(agents, instr("instruction", "parent", "CLAUDE.md")),
			"above the repository": withAbove(projectOf(agents), claudecode.AboveRootEntry{Dir: "~", Name: "CLAUDE.md", Source: "a", State: facts.StatePresent}),
		} {
			if a, b, _ := decide(t, "2.1.292", []layer{user}, p); a != "no" || b != "claude-md-present" {
				t.Errorf("%s: %s %s", name, a, b)
			}
		}
	})

	t.Run("names that do not count", func(t *testing.T) {
		for name, p := range map[string]*claudecode.Project{
			"AGENTS.md alone":                projectOf(agents),
			"a second AGENTS.md":             projectOf(agents, dotAgents),
			"AGENTS.md above the repository": withAbove(projectOf(agents), claudecode.AboveRootEntry{Dir: "~/up", Name: "AGENTS.md", Source: "a", State: facts.StatePresent}),
			"a rule":                         projectOf(agents, instr("rule", "project", ".claude/rules/CLAUDE.md")),
		} {
			if a, b, _ := decide(t, "2.1.292", []layer{user}, p); a != "yes" || b != "no-claude-md" {
				t.Errorf("%s: %s %s", name, a, b)
			}
		}
	})

	t.Run("a place that could not be checked leaves it unknown", func(t *testing.T) {
		loc := instr("instruction", "parent", ".")
		loc.Location, loc.State, loc.Reason = true, facts.StateUnknown, facts.ReasonUnreadable
		for name, p := range map[string]*claudecode.Project{
			"an unreadable parent":     projectOf(agents, loc),
			"an unreadable name above": withAbove(projectOf(agents), claudecode.AboveRootEntry{Dir: "~", Name: ".claude/CLAUDE.md", Source: "a", State: facts.StateUnknown, Reason: facts.ReasonUnsupported}),
		} {
			if a, b, _ := decide(t, "2.1.292", []layer{user}, p); a != "unknown" || b != "claude-md-unchecked" {
				t.Errorf("%s: %s %s", name, a, b)
			}
		}
	})

	t.Run("the instructionFiles setting", func(t *testing.T) {
		withClaude := projectOf(agents, instr("instruction", "project", "CLAUDE.md"))
		for name, tt := range map[string]struct {
			version string
			ls      []layer
			project *claudecode.Project
			applies string
			because string
		}{
			"both files":                 {"2.1.292", []layer{{s: modeSettings("user", "claude-md-and-agents-md", "")}}, withClaude, "yes", "instruction-files-claude-md-and-agents-md"},
			"claude-md only":             {"2.1.292", []layer{{s: modeSettings("user", "claude-md", "")}}, projectOf(agents), "no", "instruction-files-claude-md"},
			"managed-only":               {"2.1.292", []layer{{s: modeSettings("user", "managed-only", "")}}, projectOf(agents), "no", "instruction-files-managed-only"},
			"the default named":          {"2.1.292", []layer{{s: modeSettings("user", "claude-md-or-agents-md", "")}}, withClaude, "no", "claude-md-present"},
			"project settings ignored":   {"2.1.292", []layer{{s: modeSettings("project", "claude-md", ""), project: true}, user}, projectOf(agents), "yes", "no-claude-md"},
			"managed beats user":         {"2.1.292", []layer{{s: modeSettings("managed", "claude-md-and-agents-md", ""), managed: true}, {s: modeSettings("user", "claude-md", "")}}, withClaude, "yes", "instruction-files-claude-md-and-agents-md"},
			"2.1.284 reads the old id":   {"2.1.284", []layer{{s: modeSettings("user", "", "claude-md")}}, projectOf(agents), "no", "instruction-files-claude-md"},
			"2.1.284 ignores the new id": {"2.1.284", []layer{{s: modeSettings("user", "claude-md", "")}}, projectOf(agents), "yes", "no-claude-md"},
			"2.1.285 reads the new id":   {"2.1.285", []layer{{s: modeSettings("user", "claude-md", "")}}, projectOf(agents), "no", "instruction-files-claude-md"},
			"2.1.285 reads the old id":   {"2.1.285", []layer{{s: modeSettings("user", "", "claude-md")}}, projectOf(agents), "no", "instruction-files-claude-md"},
			"both ids agree":             {"2.1.292", []layer{{s: modeSettings("user", "claude-md", "claude-md")}}, projectOf(agents), "no", "instruction-files-claude-md"},
			"both ids disagree":          {"2.1.292", []layer{{s: modeSettings("user", "claude-md", "managed-only")}}, projectOf(agents), "unknown", "instruction-files"},
			"before the plugin exists":   {"2.1.276", []layer{{s: modeSettings("user", "claude-md", "claude-md")}}, projectOf(agents), "no", "agents-md-version"},
		} {
			f := decided(t, tt.version, tt.ls, h, tt.project)["~/AGENTS.md"]
			if f.Attrs["applies"] != tt.applies || f.Attrs["because"] != tt.because {
				t.Errorf("%s: %v %v, want %s %s", name, f.Attrs["applies"], f.Attrs["because"], tt.applies, tt.because)
			}
		}
		bad := present("u", "user")
		bad.Plugins.InstructionFiles.Current = claudecode.InstructionMode{State: facts.StateUnknown}
		if a, b, _ := decide(t, "2.1.292", []layer{{s: bad}}, projectOf(agents)); a != "unknown" || b != "instruction-files" {
			t.Errorf("an unlisted value: %s %s", a, b)
		}
		unreadable := layer{s: claudecode.Settings{Source: "u", Scope: "user", State: facts.StateUnknown, Reason: facts.ReasonMalformed}}
		if a, b, c := decide(t, "2.1.292", []layer{unreadable}, projectOf(agents)); a != "unknown" || b != "instruction-files" || c != "malformed" {
			t.Errorf("unreadable settings: %s %s %s", a, b, c)
		}
	})

	t.Run("claudeMdExcludes can still exclude a file that would load", func(t *testing.T) {
		s := present("s", "project")
		s.ClaudeMdExcludes = claudecode.ExcludesSetting{State: facts.StatePresent, Count: 1}
		if a, b, c := decide(t, "2.1.292", []layer{{s: s, project: true}, user}, projectOf(agents)); a != "unknown" || b != "may-be-excluded" || c != "may-be-excluded" {
			t.Errorf("%s %s %s", a, b, c)
		}
	})

	t.Run("the conditions no file shows are stated", func(t *testing.T) {
		f := decided(t, "2.1.292", []layer{user}, h, projectOf(agents))["~/AGENTS.md"]
		found := false
		for _, l := range f.Evidence.Limitations {
			found = found || len(l) > 0 && l[0] == 'A' && contains(l, "--settings")
		}
		if !found {
			t.Errorf("limitations: %v", f.Evidence.Limitations)
		}
	})
}

func withAbove(p *claudecode.Project, entries ...claudecode.AboveRootEntry) *claudecode.Project {
	p.AboveRoot = entries
	return p
}

func contains(s, sub string) bool {
	for i := 0; i+len(sub) <= len(s); i++ {
		if s[i:i+len(sub)] == sub {
			return true
		}
	}
	return false
}

func TestFR3C10Outcomes(t *testing.T) {
	in := newInterpreter("2.1.292")
	ctx := facts.Context{ID: "ctx", Agent: claudecode.Agent, Session: facts.SessionInteractive}
	occ := func(cp rune, class string, line, col int, definite bool) claudecode.Occurrence {
		return claudecode.Occurrence{CodePoint: cp, Class: class, Line: line, Column: col, Definite: definite}
	}
	count := func(class string, definite bool, n int) claudecode.ClassCount {
		return claudecode.ClassCount{Class: class, Definite: definite, N: n}
	}
	with := func(modify func(*claudecode.Instruction)) claudecode.Instruction {
		inst := instr("instruction", "project", "CLAUDE.md")
		modify(&inst)
		return inst
	}
	many := make([]claudecode.Occurrence, 20)
	for i := range many {
		many[i] = occ(0x202E, claudecode.ClassBidi, i+1, 1, true)
	}
	cases := []struct {
		name     string
		inst     claudecode.Instruction
		hidden   string
		reason   string
		locs     string
		evidence facts.EvidenceState
	}{
		{"clean", with(func(*claudecode.Instruction) {}), "no", "", "", facts.EvidenceConfigured},
		{"a definite character", with(func(i *claudecode.Instruction) {
			i.Occurrences = []claudecode.Occurrence{occ(0x202E, claudecode.ClassBidi, 1, 3, true)}
			i.Classes = []claudecode.ClassCount{count(claudecode.ClassBidi, true, 1)}
		}), "yes", "", "U+202E at 1:3", facts.EvidenceConfigured},
		{"only a joiner whose use is not recognised", with(func(i *claudecode.Instruction) {
			i.Occurrences = []claudecode.Occurrence{occ(0x200D, claudecode.ClassJoiner, 2, 5, false)}
			i.Classes = []claudecode.ClassCount{count(claudecode.ClassJoiner, false, 1)}
		}), "unknown", "context-unrecognised", "U+200D at 2:5 (use not recognised)", facts.EvidenceUnknown},
		{"only invalid UTF-8", with(func(i *claudecode.Instruction) {
			i.Occurrences = []claudecode.Occurrence{occ(0, claudecode.ClassInvalidEncoding, 1, 3, false)}
			i.Classes = []claudecode.ClassCount{count(claudecode.ClassInvalidEncoding, false, 1)}
		}), "unknown", "invalid-encoding", "invalid UTF-8 at 1:3 (use not recognised)", facts.EvidenceUnknown},
		{"a definite character beside an unknown one", with(func(i *claudecode.Instruction) {
			i.Occurrences = []claudecode.Occurrence{occ(0x200D, claudecode.ClassJoiner, 1, 1, false), occ(0x202E, claudecode.ClassBidi, 1, 2, true)}
			i.Classes = []claudecode.ClassCount{count(claudecode.ClassBidi, true, 1), count(claudecode.ClassJoiner, false, 1)}
		}), "yes", "", "U+200D at 1:1 (use not recognised), U+202E at 1:2", facts.EvidenceConfigured},
		{"twenty kept of twenty-five", with(func(i *claudecode.Instruction) {
			i.Occurrences = many
			i.Classes = []claudecode.ClassCount{count(claudecode.ClassBidi, true, 25)}
		}), "yes", "", "", facts.EvidenceConfigured},
		{"over the read limit", with(func(i *claudecode.Instruction) {
			i.State, i.Reason = facts.StateUnknown, facts.ReasonOverLimit
		}), "unknown", "over-limit", "", facts.EvidenceUnknown},
		{"unreadable", with(func(i *claudecode.Instruction) {
			i.State, i.Reason = facts.StateUnknown, facts.ReasonUnreadable
		}), "unknown", "unreadable", "", facts.EvidenceUnknown},
		{"a protected target", with(func(i *claudecode.Instruction) {
			i.State, i.Reason = facts.StateUnknown, facts.ReasonProtectedTarget
		}), "unknown", "protected-target", "", facts.EvidenceUnknown},
	}
	for _, tt := range cases {
		t.Run(tt.name, func(t *testing.T) {
			f, ok := in.hiddenFact(ctx, tt.inst, nil)
			if !ok {
				t.Fatal("no fact")
			}
			reason, _ := f.Attrs["reason"].(string)
			if f.Attrs["hidden"] != tt.hidden || reason != tt.reason || f.Evidence.State != tt.evidence {
				t.Fatalf("hidden %v reason %q evidence %s", f.Attrs["hidden"], reason, f.Evidence.State)
			}
			if tt.locs != "" && f.Attrs["locations"] != tt.locs {
				t.Fatalf("locations %q, want %q", f.Attrs["locations"], tt.locs)
			}
			if len(f.Evidence.Sources) != 1 || !f.Evidence.Sources[0].Decides {
				t.Fatalf("evidence %+v", f.Evidence.Sources)
			}
		})
	}

	t.Run("the first twenty are listed and the rest counted", func(t *testing.T) {
		f, _ := in.hiddenFact(ctx, cases[5].inst, nil)
		locs, _ := f.Attrs["locations"].(string)
		if !strings.HasSuffix(locs, "U+202E at 20:1 and 5 more") || strings.Count(locs, "U+202E") != 20 || f.Attrs["definiteCount"] != 25 {
			t.Fatalf("locations %q, count %v", locs, f.Attrs["definiteCount"])
		}
	})
	t.Run("a name for a file already listed, a place not listed and a name above the root have no result", func(t *testing.T) {
		alias := with(func(i *claudecode.Instruction) { i.Alias = true })
		place := with(func(i *claudecode.Instruction) { i.Location = true })
		above := with(func(i *claudecode.Instruction) { i.Origin = originAboveRoot })
		for name, inst := range map[string]claudecode.Instruction{"alias": alias, "location": place, "above the root": above} {
			if _, ok := in.hiddenFact(ctx, inst, nil); ok {
				t.Errorf("%s has a hidden-character result", name)
			}
		}
	})
	t.Run("a plugin's file is told apart by the plugin", func(t *testing.T) {
		st := &pluginState{rec: claudecode.PluginRecord{ID: "t@m", Name: "t", Scope: "user", Position: 3}}
		a, _ := in.hiddenFact(ctx, with(func(*claudecode.Instruction) {}), st)
		b, _ := in.hiddenFact(ctx, with(func(*claudecode.Instruction) {}), nil)
		if a.Attrs["plugin"] != "t@m" || a.ID == b.ID || a.Subject == b.Subject {
			t.Fatalf("%+v %+v", a, b)
		}
	})
	t.Run("the facts of a context include one result per file", func(t *testing.T) {
		clean := instr("instruction", "project", "CLAUDE.md")
		bad := instr("rule", "project", ".claude/rules/r.md")
		bad.Occurrences = []claudecode.Occurrence{occ(0x202E, claudecode.ClassBidi, 1, 1, true)}
		bad.Classes = []claudecode.ClassCount{count(claudecode.ClassBidi, true, 1)}
		var hidden []string
		for _, f := range in.instructionFacts(ctx, claudecode.Home{}, projectOf(clean, bad), []layer{{s: present("u", "user")}}, pluginResult{}) {
			if f.Kind == facts.KindInstructionHidden {
				hidden = append(hidden, f.Attrs["path"].(string)+"="+f.Attrs["hidden"].(string))
			}
		}
		if fmt.Sprint(hidden) != "[~/CLAUDE.md=no ~/.claude/rules/r.md=yes]" {
			t.Fatalf("%v", hidden)
		}
	})
}

func TestFR3C07ImportFacts(t *testing.T) {
	in := newInterpreter("2.1.292")
	ctx := facts.Context{ID: "ctx", Agent: claudecode.Agent, Session: facts.SessionInteractive}
	user := []layer{{s: present("u", "user")}}
	withImports := func(origin, key string, imports ...claudecode.Import) claudecode.Instruction {
		inst := instr("instruction", origin, key)
		inst.Imports = imports
		return inst
	}
	homeWith := func(state claudecode.ProjectMCPState) claudecode.Home {
		return claudecode.Home{State: claudecode.StateFile{MCPProjects: map[string]claudecode.ProjectMCPState{"~/p": state}}}
	}
	external := claudecode.Import{Ordinal: 1, Hop: 1, Status: claudecode.ImportOutside, External: true}
	run := func(h claudecode.Home, inst claudecode.Instruction) []facts.Fact {
		var out []facts.Fact
		for _, f := range in.instructionFacts(ctx, h, projectOf(inst), user, pluginResult{}) {
			if f.Kind == facts.KindInstructionImport {
				out = append(out, f)
			}
		}
		return out
	}
	summary := func(fs []facts.Fact) string {
		var parts []string
		for _, f := range fs {
			parts = append(parts, fmt.Sprintf("%v/%v/%v/%v", f.Attrs["approval"], f.Attrs["loads"], f.Attrs["loadsBecause"], f.Attrs["status"]))
		}
		return strings.Join(parts, " ")
	}
	approved := claudecode.ProjectMCPState{State: facts.StatePresent, ExternalIncludes: claudecode.Value{State: facts.StatePresent, Bool: true}}
	declined := claudecode.ProjectMCPState{State: facts.StatePresent, ExternalIncludes: claudecode.Value{State: facts.StatePresent}}
	for name, tt := range map[string]struct {
		home claudecode.Home
		inst claudecode.Instruction
		want string
	}{
		"external and approved":          {homeWith(approved), withImports("project", "CLAUDE.md", external), "yes/yes//outside-scope"},
		"external and declined":          {homeWith(declined), withImports("project", "CLAUDE.md", external), "no/unknown/approval-required/outside-scope"},
		"external and never recorded":    {homeWith(claudecode.ProjectMCPState{State: facts.StateNotFound}), withImports("project", "CLAUDE.md", external), "no/unknown/approval-required/outside-scope"},
		"external and the state unknown": {homeWith(claudecode.ProjectMCPState{State: facts.StateUnknown}), withImports("project", "CLAUDE.md", external), "unknown/unknown/approval-required/outside-scope"},
		"a flag of the wrong type":       {homeWith(claudecode.ProjectMCPState{State: facts.StatePresent, ExternalIncludes: claudecode.Value{State: facts.StateUnknown}}), withImports("project", "CLAUDE.md", external), "unknown/unknown/approval-required/outside-scope"},
		"an AGENTS.md, not approved":     {homeWith(declined), withImports("project", "AGENTS.md", external), "no/no/agents-md-unapproved/outside-scope"},
		"an AGENTS.md, approved":         {homeWith(approved), withImports("project", "AGENTS.md", external), "yes/yes//outside-scope"},
		"not external":                   {homeWith(declined), withImports("project", "CLAUDE.md", claudecode.Import{Ordinal: 1, Hop: 1, Status: claudecode.ImportInside, Path: "~/p/a.md"}), "not-applicable/yes//inside"},
		"a fifth hop is not loaded":      {homeWith(declined), withImports("project", "CLAUDE.md", claudecode.Import{Ordinal: 1, Hop: 5, Status: claudecode.ImportInside, Path: "~/p/e.md"}), "not-applicable/no/four-hop-limit/inside"},
		"a fourth hop is":                {homeWith(declined), withImports("project", "CLAUDE.md", claudecode.Import{Ordinal: 1, Hop: 4, Status: claudecode.ImportInside, Path: "~/p/d.md"}), "not-applicable/yes//inside"},
		"a sixth hop":                    {homeWith(declined), withImports("project", "CLAUDE.md", claudecode.Import{Ordinal: 1, Hop: 6, Status: claudecode.ImportBeyondBound}), "not-applicable/no/four-hop-limit/beyond-bound"},
		"a missing target":               {homeWith(declined), withImports("project", "CLAUDE.md", claudecode.Import{Ordinal: 1, Hop: 1, Status: claudecode.ImportMissing}), "not-applicable/unknown//missing"},
		"a user file has no approval":    {homeWith(declined), withImports("user", "CLAUDE.md", claudecode.Import{Ordinal: 1, Hop: 1, Status: claudecode.ImportOutside}), "not-applicable/yes//outside-scope"},
	} {
		if g := summary(run(tt.home, tt.inst)); g != tt.want {
			t.Errorf("%s: %s, want %s", name, g, tt.want)
		}
	}

	t.Run("an imported file follows its importer, and past four hops it is not loaded", func(t *testing.T) {
		near := instr("instruction", "project", "a.md")
		near.Imported, near.ImportHop = true, 2
		far := instr("instruction", "project", "e.md")
		far.Imported, far.ImportHop = true, 5
		agents := instr("instruction", "project", "AGENTS.md")
		agents.Imported, agents.ImportHop = true, 1
		got := decided(t, "2.1.292", user, claudecode.Home{}, projectOf(near, far, agents))
		check(t, got, "~/a.md", want{"startup", "yes", "", ""})
		check(t, got, "~/e.md", want{"startup", "no", "four-hop-limit", ""})
		check(t, got, "~/AGENTS.md", want{"startup", "yes", "", ""})
	})
}

func TestFR3C04AboveRootNotChecked(t *testing.T) {
	user := layer{s: present("u", "user")}
	p := projectOf()
	p.AboveRoot = []claudecode.AboveRootEntry{
		{Dir: "~/w", Name: "CLAUDE.md", Source: "a", State: facts.StatePresent},
		{Dir: "~/w", Name: ".claude/CLAUDE.md", Source: "b", State: facts.StateUnknown, Reason: facts.ReasonUnreadable},
	}
	got := decided(t, "2.1.292", []layer{user}, claudecode.Home{}, p)
	check(t, got, "~/w/CLAUDE.md", want{"startup", "yes", "", ""})
	check(t, got, "~/w/.claude/CLAUDE.md", want{"unknown", "unknown", "above-root-unchecked", "unreadable"})
}

func TestFR3C03AgentsMDWithExcludes(t *testing.T) {
	excluding := present("s", "user")
	excluding.ClaudeMdExcludes = claudecode.ExcludesSetting{State: facts.StatePresent, Count: 1}
	p := projectOf(instr("instruction", "project", "AGENTS.md"), instr("instruction", "project", "CLAUDE.md"))
	got := decided(t, "2.1.292", []layer{{s: excluding}}, claudecode.Home{}, p)
	if f := got["~/AGENTS.md"]; f.Attrs["applies"] != "unknown" {
		t.Errorf("AGENTS.md beside a CLAUDE.md that may be excluded is %v, want unknown", f.Attrs["applies"])
	}
	got = decided(t, "2.1.292", []layer{{s: present("s", "user")}}, claudecode.Home{}, p)
	check(t, got, "~/AGENTS.md", want{"startup", "no", "claude-md-present", ""})
}

func TestFR3C07ImporterNotLoaded(t *testing.T) {
	user := layer{s: present("u", "user")}
	agents := instr("instruction", "project", "AGENTS.md")
	agents.Imports = []claudecode.Import{{Ordinal: 1, From: "~/AGENTS.md", Hop: 1, Status: claudecode.ImportInside, Path: "~/docs/x.md"}}
	imported := instr("instruction", "project", "docs/x.md")
	imported.Imported, imported.ImportHop, imported.ImportedBy = true, 1, agents.Source
	p := projectOf(agents, instr("instruction", "project", "CLAUDE.md"), imported)
	in := newInterpreter("2.1.292")
	ctx := facts.Context{ID: "ctx", Agent: claudecode.Agent, Session: facts.SessionInteractive}
	var file, link facts.Fact
	for _, f := range in.instructionFacts(ctx, claudecode.Home{}, p, []layer{user}, pluginResult{}) {
		switch {
		case f.Kind == facts.KindInstruction && f.Attrs["path"] == "~/docs/x.md":
			file = f
		case f.Kind == facts.KindInstructionImport:
			link = f
		}
	}
	if file.Attrs["applies"] != "no" || file.Attrs["because"] != "importer-not-loaded" {
		t.Errorf("a file imported by an AGENTS.md that is not read: %v because %v", file.Attrs["applies"], file.Attrs["because"])
	}
	if link.Attrs["loads"] != "no" || link.Attrs["loadsBecause"] != "importer-not-loaded" {
		t.Errorf("the import itself: %v because %v", link.Attrs["loads"], link.Attrs["loadsBecause"])
	}
}

func TestFR3C05AgentNeedsNameAndDescription(t *testing.T) {
	user := layer{s: present("u", "user")}
	described := withFrontmatter(instr("agent", "project", ".claude/agents/ok.md"), facts.StatePresent, "", "ok", 0)
	noDescription := described
	noDescription.Key, noDescription.Path, noDescription.Source = ".claude/agents/nodesc.md", "~/.claude/agents/nodesc.md", "src-nodesc"
	noDescription.Frontmatter.HasDescription = false
	got := decided(t, "2.1.292", []layer{user}, claudecode.Home{}, projectOf(described, noDescription))
	check(t, got, "~/.claude/agents/ok.md", want{"invocation", "conditional", "invoked", ""})
	check(t, got, "~/.claude/agents/nodesc.md", want{"invocation", "no", "agent-skipped", "agent-skipped"})
}

func TestFR3C08UnreadComponentIsUnknown(t *testing.T) {
	user := layer{s: present("u", "user")}
	for _, kind := range []string{"agent", "skill", "command", "rule"} {
		in := instr(kind, "project", ".claude/"+kind+"s/x.md")
		in.State, in.Reason = facts.StateUnknown, facts.ReasonProtectedTarget
		got := decided(t, "2.1.292", []layer{user}, claudecode.Home{}, projectOf(in))
		check(t, got, "~/.claude/"+kind+"s/x.md", want{"unknown", "unknown", "unreadable", "protected-target"})
	}
}

// TestFR511InstructionIdentityStates checks that a file's report-visible identity state follows
// its table entry, that an unknown one carries its reason, and that the identity itself is kept
// beside the scan and never in the fact.
func TestFR511InstructionIdentityStates(t *testing.T) {
	in := newInterpreter("2.1.292")
	in.table = claudecode.Collected{Identities: []facts.Identity{
		facts.NewIdentity(facts.ContentIdentityObserved, "", "OBSERVEDHASH0123456789", ""),
		facts.NewIdentity(facts.ContentIdentityUnknown, facts.IdentityReasonFrontmatter, "", ""),
	}}
	seen := instr(claudecode.InstructionRule, "project", ".claude/rules/seen.md")
	seen.Identity = 1
	unreadable := instr(claudecode.InstructionRule, "project", ".claude/rules/unreducible.md")
	unreadable.Identity = 2
	standIn := instr(claudecode.InstructionRule, "project", ".claude/rules/standin.md")

	ctx := facts.Context{ID: "ctx", Agent: claudecode.Agent, Session: facts.SessionInteractive}
	out := in.instructionFacts(ctx, claudecode.Home{}, projectOf(seen, unreadable, standIn), []layer{{s: present("u", "user")}}, pluginResult{})
	byPath := map[string]facts.Fact{}
	for _, f := range out {
		if f.Kind == facts.KindInstruction {
			byPath[f.Attrs["path"].(string)] = f
		}
	}
	tests := []struct {
		path, state, reason string
		kept                bool
		limited             bool
	}{
		{"~/.claude/rules/seen.md", "observed", "", true, false},
		{"~/.claude/rules/unreducible.md", "unknown", "frontmatter-not-reducible", true, true},
		{"~/.claude/rules/standin.md", "none", "", false, true},
	}
	for _, tt := range tests {
		f, ok := byPath[tt.path]
		if !ok {
			t.Errorf("%s: no fact", tt.path)
			continue
		}
		reason, _ := f.Attrs["contentIdentityReason"].(string)
		if f.Attrs["contentIdentity"] != tt.state || reason != tt.reason {
			t.Errorf("%s: contentIdentity %v reason %q, want %s %q", tt.path, f.Attrs["contentIdentity"], reason, tt.state, tt.reason)
		}
		if _, kept := in.found[f.ID]; kept != tt.kept {
			t.Errorf("%s: identity kept = %v, want %v", tt.path, kept, tt.kept)
		}
		if limited := slices.Contains(f.Evidence.Limitations, limitContentUnseen); limited != tt.limited {
			t.Errorf("%s: unseen limitation = %v, want %v", tt.path, limited, tt.limited)
		}
		if strings.Contains(fmt.Sprintf("%+v", f), "OBSERVEDHASH") {
			t.Errorf("%s: the hash reached the fact", tt.path)
		}
	}
}

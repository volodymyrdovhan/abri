package interpret

import (
	"fmt"
	"testing"

	"github.com/volodymyrdovhan/abri/internal/agents/claudecode"
	"github.com/volodymyrdovhan/abri/internal/facts"
)

func fmHook(source string) claudecode.Hook {
	return claudecode.Hook{
		Event: "PreToolUse", Matcher: "Bash", Type: "http", Source: source, Scope: facts.ScopeFrontmatter, Key: "hooks.PreToolUse[0].hooks[0]",
		State: facts.StatePresent, Endpoint: claudecode.Endpoint{State: facts.StatePresent, Scheme: "https", Host: "hooks.example.test"},
	}
}

// withHooks is a skill, command or agent whose frontmatter declares one HTTP hook.
func withHooks(kind, origin, key string) claudecode.Instruction {
	inst := instr(kind, origin, key)
	inst.Frontmatter = claudecode.Frontmatter{
		State: facts.StatePresent, Name: "x", HasDescription: true, HookCount: 1, MatcherChars: 4,
		Hooks:   claudecode.HookSource{State: facts.StatePresent, Items: []claudecode.Hook{fmHook(inst.Source)}},
		Servers: claudecode.MCPSource{State: facts.StateNotFound}, AllowedTools: claudecode.List{State: facts.StateNotFound},
	}
	return inst
}

func withServer(origin, key string) claudecode.Instruction {
	inst := instr("agent", origin, key)
	inst.Frontmatter = claudecode.Frontmatter{
		State: facts.StatePresent, Name: "x", HasDescription: true, Hooks: claudecode.HookSource{State: facts.StateNotFound},
		Servers: claudecode.MCPSource{Source: inst.Source, Scope: facts.ScopeFrontmatter, State: facts.StatePresent, Servers: []claudecode.MCPServer{{
			Name: "pw", Key: "mcpServers.pw", Transport: "stdio", Command: "npx", Source: inst.Source, Scope: facts.ScopeFrontmatter, State: facts.StatePresent,
		}}},
	}
	return inst
}

var (
	trusted   = &claudecode.Trust{State: claudecode.Trusted, Key: "~/p"}
	untrusted = &claudecode.Trust{State: claudecode.NotTrusted, Key: "~/p"}
	unclear   = &claudecode.Trust{State: claudecode.TrustUnknown, Key: "~/p", Reason: facts.ReasonTrustNotPersisted}
)

// extensions runs the frontmatter extensions of one context.
func extensions(version string, session facts.Session, ls []layer, h claudecode.Home, p *claudecode.Project, trust *claudecode.Trust, states ...pluginState) frontmatterResult {
	in := newInterpreter(version)
	ctx := facts.Context{ID: "ctx", Agent: claudecode.Agent, Session: session}
	return in.frontmatterExtensions(ctx, h, p, ls, trust, pluginResult{states: states})
}

// appliesOf is "applies/reason" of the only fact in a list.
func appliesOf(t *testing.T, fs []facts.Fact) string {
	t.Helper()
	if len(fs) != 1 {
		t.Fatalf("%d facts, want one: %+v", len(fs), fs)
	}
	reason, _ := fs[0].Attrs["reason"].(string)
	return fs[0].Attrs["applies"].(string) + "/" + reason
}

func TestFR3C06FrontmatterExtensions(t *testing.T) {
	user := layer{s: present("u", "user")}
	const v = "2.1.292"
	interactive, headless := facts.SessionInteractive, facts.SessionHeadless

	t.Run("a skill or command follows the rule for hooks in settings files", func(t *testing.T) {
		for _, kind := range []string{"skill", "command"} {
			project := projectOf(withHooks(kind, "project", ".claude/"+kind+"/x"))
			for name, tt := range map[string]struct {
				session facts.Session
				trust   *claudecode.Trust
				want    string
			}{
				"trusted":                  {interactive, trusted, "yes/"},
				"not trusted":              {interactive, untrusted, "no/"},
				"not trusted in claude -p": {headless, untrusted, "yes/"},
				"trust unknown":            {interactive, unclear, "unknown/trust-not-persisted"},
			} {
				got := extensions(v, tt.session, []layer{user}, claudecode.Home{}, project, tt.trust)
				if g := appliesOf(t, got.hooks); g != tt.want {
					t.Errorf("%s project %s: %s, want %s", kind, name, g, tt.want)
				}
			}
			home := claudecode.Home{Instructions: []claudecode.Instruction{withHooks(kind, "user", kind+"/y")}}
			for _, session := range []facts.Session{interactive, headless} {
				if g := appliesOf(t, extensions(v, session, []layer{user}, home, nil, nil).hooks); g != "yes/" {
					t.Errorf("user %s in %s: %s", kind, session, g)
				}
			}
		}
	})

	t.Run("a project agent needs the exact folder trusted and never applies in claude -p", func(t *testing.T) {
		project := projectOf(withHooks("agent", "project", ".claude/agents/a.md"))
		for name, tt := range map[string]struct {
			session facts.Session
			trust   *claudecode.Trust
			want    string
		}{
			"trusted":            {interactive, trusted, "yes/"},
			"trusted, claude -p": {headless, trusted, "no/"},
			"not trusted":        {interactive, untrusted, "no/"},
			"trust unknown":      {interactive, unclear, "unknown/trust-not-persisted"},
			"no state file":      {interactive, nil, "unknown/state-file-not-found"},
		} {
			if g := appliesOf(t, extensions(v, tt.session, []layer{user}, claudecode.Home{}, project, tt.trust).hooks); g != tt.want {
				t.Errorf("%s: %s, want %s", name, g, tt.want)
			}
		}
		parent := projectOf(withHooks("agent", "parent", "../.claude/agents/a.md"))
		if g := appliesOf(t, extensions(v, interactive, []layer{user}, claudecode.Home{}, parent, trusted).hooks); g != "unknown/no-documented-basis" {
			t.Errorf("a parent folder's agent: %s", g)
		}
		home := claudecode.Home{Instructions: []claudecode.Instruction{withHooks("agent", "user", "agents/u.md")}}
		if g := appliesOf(t, extensions(v, headless, []layer{user}, home, nil, nil).hooks); g != "yes/" {
			t.Errorf("a user agent in claude -p: %s", g)
		}
		home.Managed.Instructions = []claudecode.Instruction{withHooks("agent", "managed", "ClaudeCode/.claude/agents/m.md")}
		home.Instructions = nil
		if g := appliesOf(t, extensions(v, headless, []layer{user}, home, nil, nil).hooks); g != "yes/" {
			t.Errorf("a managed agent in claude -p: %s", g)
		}
	})

	t.Run("allowManagedHooksOnly blocks agent hooks and leaves skill hooks unknown", func(t *testing.T) {
		managed := present("m", "managed")
		managed.ManagedHooksOnly = claudecode.Value{State: facts.StatePresent, Bool: true}
		managed.PolicyKeys = map[string]claudecode.Kind{"allowManagedHooksOnly": claudecode.KindBool}
		h := claudecode.Home{Managed: claudecode.Managed{State: facts.StatePresent, MCPAdminDocuments: []claudecode.Settings{managed}}}
		h.Instructions = []claudecode.Instruction{withHooks("agent", "user", "agents/u.md"), withHooks("skill", "user", "skills/s")}
		h.Managed.Instructions = []claudecode.Instruction{withHooks("agent", "managed", "m/agent.md"), withHooks("skill", "managed", "m/skill")}
		got := extensions(v, interactive, []layer{user}, h, nil, nil)
		want := map[string]string{
			"~/agents/u.md": "no/", "~/skills/s": "unknown/no-documented-basis",
			"~/m/agent.md": "unknown/no-documented-basis", "~/m/skill": "unknown/no-documented-basis",
		}
		if len(got.hooks) != len(want) {
			t.Fatalf("%d facts", len(got.hooks))
		}
		for _, f := range got.hooks {
			reason, _ := f.Attrs["reason"].(string)
			if g := f.Attrs["applies"].(string) + "/" + reason; g != want[f.Attrs["instruction"].(string)] {
				t.Errorf("%v: %s, want %s", f.Attrs["instruction"], g, want[f.Attrs["instruction"].(string)])
			}
		}
	})

	t.Run("strictPluginOnlyCustomization leaves non-plugin, non-managed hooks unknown", func(t *testing.T) {
		managed := present("m", "managed")
		managed.Plugins.StrictCustomisation = claudecode.Value{State: facts.StatePresent, Bool: true}
		managed.Plugins.StrictKinds = claudecode.List{State: facts.StatePresent, Items: []string{"hooks"}}
		ls := []layer{{s: managed, managed: true}, user}
		h := claudecode.Home{Instructions: []claudecode.Instruction{withHooks("skill", "user", "skills/s")}}
		h.Managed.Instructions = []claudecode.Instruction{withHooks("skill", "managed", "m/skill")}
		st := pluginState{rec: claudecode.PluginRecord{ID: "t@m", Instructions: []claudecode.Instruction{withHooks("skill", "plugin", "skills/p")}}, applies: "yes"}
		got := extensions(v, interactive, ls, h, nil, nil, st)
		want := map[string]string{"~/skills/s": "unknown/plugin-policy-unproven", "~/m/skill": "yes/", "~/skills/p": "yes/"}
		for _, f := range got.hooks {
			reason, _ := f.Attrs["reason"].(string)
			if g := f.Attrs["applies"].(string) + "/" + reason; g != want[f.Attrs["instruction"].(string)] {
				t.Errorf("%v: %s, want %s", f.Attrs["instruction"], g, want[f.Attrs["instruction"].(string)])
			}
		}
	})

	t.Run("a file that does not load has no hooks that apply", func(t *testing.T) {
		refused := withHooks("skill", "project", ".claude/skills/bad/SKILL.md")
		refused.NameRefused = true
		skipped := withHooks("agent", "project", ".claude/agents/b.md")
		skipped.Frontmatter.Name = ""
		rejected := instr("skill", "project", ".claude/skills/r/SKILL.md")
		rejected.Frontmatter = claudecode.Frontmatter{
			State: facts.StateUnknown, Reason: facts.ReasonFrontmatterRejected, Hooks: claudecode.HookSource{State: facts.StateUnknown, Reason: facts.ReasonFrontmatterRejected},
			Servers: claudecode.MCPSource{State: facts.StateUnknown, Reason: facts.ReasonFrontmatterRejected},
		}
		got := extensions(v, interactive, []layer{user}, claudecode.Home{}, projectOf(refused, skipped, rejected), trusted)
		want := map[string]string{
			"~/.claude/skills/bad/SKILL.md": "no/", "~/.claude/agents/b.md": "no/", "~/.claude/skills/r/SKILL.md": "unknown/frontmatter-rejected",
		}
		if len(got.hooks) != 3 {
			t.Fatalf("%d facts: %+v", len(got.hooks), got.hooks)
		}
		for _, f := range got.hooks {
			reason, _ := f.Attrs["reason"].(string)
			if g := f.Attrs["applies"].(string) + "/" + reason; g != want[f.Attrs["instruction"].(string)] {
				t.Errorf("%v: %s, want %s", f.Attrs["instruction"], g, want[f.Attrs["instruction"].(string)])
			}
		}
	})

	t.Run("a plugin's skill follows the plugin and an agent's extensions are not read", func(t *testing.T) {
		skill := withHooks("skill", "plugin", "skills/s")
		agent := instr("agent", "plugin", "agents/a.md")
		agent.Frontmatter = claudecode.Frontmatter{State: facts.StatePresent, Ignored: []string{"hooks", "mcpServers"}, Hooks: claudecode.HookSource{State: facts.StateNotFound}, Servers: claudecode.MCPSource{State: facts.StateNotFound}}
		for applies, want := range map[string]string{"yes": "yes/", "no": "no/", "unknown": "unknown/plugin-not-installed"} {
			st := pluginState{rec: claudecode.PluginRecord{ID: "t@m", Instructions: []claudecode.Instruction{skill, agent}}, applies: applies, reason: facts.ReasonPluginNotInstalled}
			got := extensions(v, interactive, []layer{user}, claudecode.Home{}, nil, nil, st)
			if g := appliesOf(t, got.hooks); g != want || len(got.servers) != 0 {
				t.Errorf("plugin %s: %s, %d servers", applies, g, len(got.servers))
			}
		}
	})

	t.Run("disableAllHooks turns frontmatter hooks off", func(t *testing.T) {
		off := present("u", "user")
		off.DisableHooks = claudecode.Value{State: facts.StatePresent, Bool: true}
		home := claudecode.Home{Instructions: []claudecode.Instruction{withHooks("skill", "user", "skills/s")}}
		if g := appliesOf(t, extensions(v, interactive, []layer{{s: off}}, home, nil, nil).hooks); g != "no/" {
			t.Errorf("%s", g)
		}
	})

	t.Run("an agent's inline server follows the same trust rules", func(t *testing.T) {
		project := projectOf(withServer("project", ".claude/agents/a.md"))
		for name, tt := range map[string]struct {
			session facts.Session
			trust   *claudecode.Trust
			want    string
		}{
			"trusted": {interactive, trusted, "yes/"}, "claude -p": {headless, trusted, "no/"},
			"not trusted": {interactive, untrusted, "no/"}, "trust unknown": {interactive, unclear, "unknown/trust-not-persisted"},
		} {
			if g := appliesOf(t, extensions(v, tt.session, []layer{user}, claudecode.Home{}, project, tt.trust).servers); g != tt.want {
				t.Errorf("%s: %s, want %s", name, g, tt.want)
			}
		}
		home := claudecode.Home{Instructions: []claudecode.Instruction{withServer("user", "agents/u.md")}}
		got := extensions(v, headless, []layer{user}, home, nil, nil)
		if g := appliesOf(t, got.servers); g != "yes/" || got.servers[0].Attrs["scope"] != facts.ScopeFrontmatter || got.servers[0].Attrs["origin"] != "user" {
			t.Errorf("a user agent's server: %s %v", g, got.servers[0].Attrs)
		}
	})
}

func TestFR3C06HookLimit(t *testing.T) {
	user := layer{s: present("u", "user")}
	skill := func(origin string, hooks, chars int) claudecode.Instruction {
		inst := withHooks("skill", origin, "skills/"+origin+"/s")
		inst.Frontmatter.HookCount, inst.Frontmatter.MatcherChars = hooks, chars
		return inst
	}
	run := func(version string, list ...claudecode.Instruction) string {
		got := extensions(version, facts.SessionInteractive, []layer{user}, claudecode.Home{Instructions: list}, nil, nil)
		out := ""
		for _, f := range got.hooks {
			reason, _ := f.Attrs["reason"].(string)
			out += f.Attrs["applies"].(string) + "/" + reason + " "
		}
		return out
	}
	for name, tt := range map[string]struct {
		version string
		list    []claudecode.Instruction
		want    string
	}{
		"1,024 hooks on 2.1.304":     {"2.1.304", []claudecode.Instruction{skill("user", 1024, 10)}, "yes/ "},
		"1,025 hooks on 2.1.304":     {"2.1.304", []claudecode.Instruction{skill("user", 1025, 10)}, "unknown/hook-limit "},
		"1,025 hooks on 2.1.303":     {"2.1.303", []claudecode.Instruction{skill("user", 1025, 10)}, "yes/ "},
		"16,384 matcher characters":  {"2.1.304", []claudecode.Instruction{skill("user", 1, 16384)}, "yes/ "},
		"16,385 matcher characters":  {"2.1.304", []claudecode.Instruction{skill("user", 1, 16385)}, "unknown/hook-limit "},
		"the version unknown, over":  {"", []claudecode.Instruction{skill("user", 1025, 10)}, "unknown/hook-limit "},
		"the version unknown, under": {"", []claudecode.Instruction{skill("user", 3, 10)}, "yes/ "},
		"two files add up": {"2.1.307", []claudecode.Instruction{skill("user", 600, 10), func() claudecode.Instruction {
			s := skill("user", 500, 10)
			s.Key, s.Source = "skills/other", "src-other"
			return s
		}()}, "unknown/hook-limit unknown/hook-limit "},
		"commands count with skills": {"2.1.307", []claudecode.Instruction{skill("user", 1000, 10), func() claudecode.Instruction {
			c := skill("user", 30, 10)
			c.Kind, c.Key = "command", "commands/c"
			return c
		}()}, "unknown/hook-limit unknown/hook-limit "},
		"agents are not skills": {"2.1.307", []claudecode.Instruction{skill("user", 1000, 10), func() claudecode.Instruction {
			a := skill("user", 500, 10)
			a.Kind, a.Key = "agent", "agents/a.md"
			return a
		}()}, "yes/ yes/ "},
	} {
		if g := run(tt.version, tt.list...); g != tt.want {
			t.Errorf("%s: %q, want %q", name, g, tt.want)
		}
	}
	t.Run("sources are counted apart", func(t *testing.T) {
		project := projectOf(skill("project", 1000, 10))
		home := claudecode.Home{Instructions: []claudecode.Instruction{skill("user", 1000, 10)}}
		st := pluginState{rec: claudecode.PluginRecord{ID: "t@m", Instructions: []claudecode.Instruction{skill("plugin", 1000, 10)}}, applies: "yes"}
		got := extensions("2.1.307", facts.SessionInteractive, []layer{user}, home, project, trusted, st)
		for _, f := range got.hooks {
			if f.Attrs["applies"] != "yes" {
				t.Errorf("%v: %v", f.Attrs["instruction"], f.Attrs["applies"])
			}
		}
	})
}

func TestFR3C06References(t *testing.T) {
	in := newInterpreter("2.1.292")
	ctx := facts.Context{ID: "ctx", Agent: claudecode.Agent, Session: facts.SessionInteractive}
	agent := func(name string) claudecode.Instruction {
		inst := instr("agent", "user", "agents/a.md")
		inst.Frontmatter.References = []claudecode.MCPReference{{Name: name, Key: "mcpServers[0]"}}
		return inst
	}
	server := func(name, subject, applies, scope string) facts.Fact {
		attrs := map[string]any{"name": name, "applies": applies, "scope": scope}
		if applies == "unknown" {
			attrs["reason"] = "malformed"
		}
		return facts.Fact{Kind: facts.KindMCPServer, Subject: subject, Attrs: attrs}
	}
	loaded := decision{applies: appliesConditional}
	check := func(name string, d decision, servers []facts.Fact, ref string, want string) {
		t.Helper()
		got := in.referenceFacts(ctx, []serverReference{{inst: agent(ref), ref: agent(ref).Frontmatter.References[0], d: d}}, servers)
		g := "none"
		if len(got) == 1 {
			reason, _ := got[0].Attrs["reason"].(string)
			g = fmt.Sprintf("%v/%v/%s", got[0].Attrs["result"], got[0].Attrs["applies"], reason)
		}
		if g != want {
			t.Errorf("%s: %s, want %s", name, g, want)
		}
	}
	check("one match", loaded, []facts.Fact{server("github", "s1", "yes", "user")}, "github", "matched/yes/")
	check("a match that does not apply", loaded, []facts.Fact{server("github", "s1", "no", "user"), server("other", "s2", "yes", "user")}, "github", "unmatched/unknown/reference-unmatched")
	check("a match that is unknown", loaded, []facts.Fact{server("github", "s1", "unknown", "user")}, "github", "matched/unknown/malformed")
	check("no server of that name", loaded, []facts.Fact{server("other", "s2", "yes", "user")}, "github", "unmatched/unknown/reference-unmatched")
	check("two servers of that name", loaded, []facts.Fact{server("github", "s1", "yes", "user"), server("github", "s2", "yes", "project")}, "github", "unknown/unknown/unsupported")
	check("the agent's own server is not a match", loaded, []facts.Fact{server("github", "s1", "yes", facts.ScopeFrontmatter)}, "github", "unmatched/unknown/reference-unmatched")
	check("a source that could not be read", loaded, []facts.Fact{server("github", "s1", "yes", "user"), {Kind: facts.KindMCPServer, Subject: "u", Attrs: map[string]any{"applies": "unknown", "scope": "project"}}}, "github", "unknown/unknown/unsupported")
	check("a withheld name", loaded, []facts.Fact{server("<identity>", "s1", "yes", "user")}, "<identity>", "unknown/unknown/identity-withheld")
	check("an agent that does not load", decision{applies: appliesNo}, nil, "github", "none")
	check("an agent that may not load", decision{applies: appliesUnknown, reason: facts.ReasonPluginPolicyUnproven}, []facts.Fact{server("github", "s1", "yes", "user")}, "github", "unknown/unknown/plugin-policy-unproven")
}

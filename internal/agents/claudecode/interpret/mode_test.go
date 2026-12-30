package interpret

import (
	"testing"

	"github.com/volodymyrdovhan/abri/internal/agents/claudecode"
	"github.com/volodymyrdovhan/abri/internal/facts"
)

func present(id, scope string) claudecode.Settings {
	return claudecode.Settings{
		Source: id, Scope: scope, State: facts.StatePresent,
		DefaultMode: claudecode.Value{State: facts.StateNotFound}, DisableBypass: claudecode.Value{State: facts.StateNotFound},
		DisableAuto:   claudecode.Value{State: facts.StateNotFound},
		SkipDangerous: claudecode.Value{State: facts.StateNotFound},
		Allow:         claudecode.List{State: facts.StateNotFound}, Ask: claudecode.List{State: facts.StateNotFound},
		Deny: claudecode.List{State: facts.StateNotFound}, EnvState: facts.StateNotFound,
	}
}

func notFound(id, scope string) claudecode.Settings {
	s := present(id, scope)
	s.State = facts.StateNotFound
	return s
}

func withMode(s claudecode.Settings, mode string) claudecode.Settings {
	s.DefaultMode = claudecode.Value{State: facts.StatePresent, Text: mode}
	return s
}

func newInterpreter(version string) interpreter {
	return interpreter{
		opt:     Options{Version: version, Launchers: []string{"bash", "python*", "npm run"}, FeatureFlagVariables: []string{"DISABLE_TELEMETRY"}},
		sources: map[string]facts.Source{"u": {ID: "u", Path: "~/.claude/settings.json", Scope: "user"}, "s": {ID: "s", Path: "~/p/.claude/settings.json", Scope: "project"}, "l": {ID: "l", Path: "~/p/.claude/settings.local.json", Scope: "project-local"}},
		found:   facts.Identities{},
	}
}

func TestModeResolution(t *testing.T) {
	user := func(mode string) layer {
		if mode == "" {
			return layer{s: present("u", "user")}
		}
		return layer{s: withMode(present("u", "user"), mode)}
	}
	shared := func(mode string) layer {
		s := present("s", "project")
		if mode != "" {
			s = withMode(s, mode)
		}
		return layer{s: s, project: true}
	}
	local := func(mode string) layer {
		s := present("l", "project-local")
		if mode != "" {
			s = withMode(s, mode)
		}
		return layer{s: s, project: true, local: true}
	}
	malformedUser := layer{s: claudecode.Settings{Source: "u", Scope: "user", State: facts.StateUnknown, Reason: facts.ReasonMalformed}}
	telemetry := present("u", "user")
	telemetry.Env = []claudecode.EnvEntry{{Name: "DISABLE_TELEMETRY", Form: claudecode.FormLiteral}}
	wrongAutoSwitch := present("u", "user")
	wrongAutoSwitch.DisableAuto = claudecode.Value{State: facts.StateUnknown}
	disabledBypass := withMode(present("u", "user"), "bypassPermissions")
	disabledBypass.DisableBypass = claudecode.Value{State: facts.StatePresent, Text: "disable"}

	tests := []struct {
		name      string
		version   string
		session   facts.Session
		layers    []layer
		start     string
		effective string
		reason    facts.Reason
	}{
		{"user value wins", "2.1.292", facts.SessionHeadless, []layer{user("acceptEdits")}, "acceptEdits", effectiveYes, ""},
		{"manual is default", "2.1.292", facts.SessionHeadless, []layer{user("manual")}, "default", effectiveYes, ""},
		{"local beats user", "2.1.292", facts.SessionHeadless, []layer{local("default"), shared(""), user("bypassPermissions")}, "default", effectiveYes, ""},
		{"project bypass starts Manual", "2.1.292", facts.SessionHeadless, []layer{local(""), shared("bypassPermissions"), user("acceptEdits")}, "default", effectiveYes, ""},
		{"project bypass before 2.1.257 applies", "2.1.256", facts.SessionHeadless, []layer{shared("bypassPermissions"), user("")}, "bypassPermissions", effectiveYes, ""},
		{"project bypass, version unknown", "", facts.SessionHeadless, []layer{shared("bypassPermissions"), user("")}, "", effectiveUnknown, facts.ReasonVersionUnknown},
		{"project auto falls to the built-in default", "2.1.292", facts.SessionInteractive, []layer{shared("auto"), user("dontAsk")}, "auto", effectiveDepends, ""},
		{"interactive built-in is auto", "2.1.292", facts.SessionInteractive, []layer{user("")}, "auto", effectiveDepends, ""},
		{"headless built-in on 2.1.302 is default", "2.1.302", facts.SessionHeadless, []layer{user("")}, "default", effectiveYes, ""},
		{"headless built-in, version unknown, is default", "", facts.SessionHeadless, []layer{user("")}, "default", effectiveYes, ""},
		{"headless before 2.1.302 with a flag variable", "2.1.296", facts.SessionHeadless, []layer{{s: telemetry}}, "auto", effectiveDepends, ""},
		{"bypass disabled", "2.1.292", facts.SessionHeadless, []layer{{s: disabledBypass}}, "default", effectiveYes, ""},
		{"unknown file above the winner", "2.1.292", facts.SessionHeadless, []layer{malformedUser}, "", effectiveUnknown, facts.ReasonMalformed},
		{"known higher scope decides", "2.1.292", facts.SessionHeadless, []layer{local("default"), malformedUser}, "default", effectiveYes, ""},
		{"invalid value", "2.1.292", facts.SessionHeadless, []layer{user("yolo")}, "", effectiveUnknown, facts.ReasonMalformed},
		{"a disableAutoMode of the wrong type could end auto mode", "2.1.292", facts.SessionInteractive, []layer{{s: wrongAutoSwitch}}, "", effectiveUnknown, facts.ReasonMalformed},
		{"the same value does not matter when the mode is not auto", "2.1.292", facts.SessionInteractive, []layer{{s: withMode(wrongAutoSwitch, "dontAsk")}}, "dontAsk", effectiveYes, ""},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			m := newInterpreter(tt.version).resolveMode(tt.layers, tt.session)
			if m.start != tt.start || m.effective != tt.effective || m.reason != tt.reason {
				t.Fatalf("got start %q, effective %q, reason %q; want %q, %q, %q", m.start, m.effective, m.reason, tt.start, tt.effective, tt.reason)
			}
		})
	}

	t.Run("pre-2.1.302 headless default carries the limitation", func(t *testing.T) {
		m := newInterpreter("2.1.296").resolveMode([]layer{user("")}, facts.SessionHeadless)
		if len(m.limitations) != 1 || m.evidence != facts.EvidenceInferred {
			t.Fatalf("limitations %v, evidence %s", m.limitations, m.evidence)
		}
	})
}

func TestContexts(t *testing.T) {
	c := claudecode.Collected{
		Homes:    []claudecode.Home{{Path: "~/.claude", Settings: present("u", "user")}},
		Projects: []claudecode.Project{{Path: "~/p", Shared: notFound("s", "project"), Locals: []claudecode.Settings{notFound("l", "project-local")}}},
	}
	res := Interpret(c, Options{})
	if len(res.Contexts) != 4 {
		t.Fatalf("contexts = %d, want 4", len(res.Contexts))
	}
	seen := map[string]bool{}
	for _, ctx := range res.Contexts {
		if seen[ctx.ID] {
			t.Fatalf("duplicate context id %s", ctx.ID)
		}
		seen[ctx.ID] = true
		if (ctx.Project == "") != (ctx.Trusted == "") {
			t.Errorf("trust must be set for project contexts only: %+v", ctx)
		}
	}
	if len(res.Facts) != 34 {
		t.Fatalf("facts = %d, want a mode, shell, sandbox, network, file-read, file-edit, guardrail and deny-count fact per context, and a version fact and an unknown state-file entry for the home", len(res.Facts))
	}
}

func managedDoc(id string, mutate func(*claudecode.Settings)) layer {
	s := present(id, facts.ScopeManaged)
	if mutate != nil {
		mutate(&s)
	}
	return layer{s: s, managed: true}
}

func TestManagedMode(t *testing.T) {
	user := func(mode string) layer { return layer{s: withMode(present("u", "user"), mode)} }
	setMode := func(mode string) func(*claudecode.Settings) {
		return func(s *claudecode.Settings) { *s = withMode(*s, mode) }
	}
	unknownTier := layer{s: claudecode.Settings{Source: "m", Scope: facts.ScopeManagedMDM, State: facts.StateUnknown, Reason: facts.ReasonManagedProfile}, managed: true}
	tests := []struct {
		name      string
		layers    []layer
		start     string
		effective string
		reason    facts.Reason
	}{
		{"a managed bypass default applies", []layer{managedDoc("m", setMode("bypassPermissions")), user("default")}, "bypassPermissions", effectiveYes, ""},
		{"a managed mode beats the user's", []layer{managedDoc("m", setMode("plan")), user("acceptEdits")}, "plan", effectiveYes, ""},
		{"a managed auto default is honoured", []layer{managedDoc("m", setMode("auto")), user("default")}, "auto", effectiveDepends, ""},
		{"managed disables bypass", []layer{managedDoc("m", func(s *claudecode.Settings) {
			s.DisableBypass = claudecode.Value{State: facts.StatePresent, Text: "disable"}
		}), user("bypassPermissions")}, "default", effectiveYes, ""},
		{"managed disables auto at the top level", []layer{managedDoc("m", func(s *claudecode.Settings) {
			s.DisableAuto = claudecode.Value{State: facts.StatePresent, Text: "disable"}
		}), user("auto")}, "default", effectiveYes, ""},
		{"a later drop-in's mode wins over an earlier one", []layer{managedDoc("m2", setMode("dontAsk")), managedDoc("m1", setMode("plan"))}, "dontAsk", effectiveYes, ""},
		{"an undecided managed tier", []layer{unknownTier, user("default")}, "", effectiveUnknown, facts.ReasonManagedProfile},
		{"nothing managed sets a mode", []layer{managedDoc("m", nil), user("acceptEdits")}, "acceptEdits", effectiveYes, ""},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			m := newInterpreter("2.1.292").resolveMode(tt.layers, facts.SessionInteractive)
			if m.start != tt.start || m.effective != tt.effective || m.reason != tt.reason {
				t.Fatalf("got start %q, effective %q, reason %q; want %q, %q, %q", m.start, m.effective, m.reason, tt.start, tt.effective, tt.reason)
			}
		})
	}
	t.Run("the managed file decides and is named", func(t *testing.T) {
		in := newInterpreter("2.1.292")
		m := in.resolveMode([]layer{managedDoc("m", setMode("plan")), user("acceptEdits")}, facts.SessionInteractive)
		decides := 0
		for _, ref := range m.refs {
			if ref.Decides {
				decides++
				if ref.Source != "m" {
					t.Errorf("decider = %q, want the managed file", ref.Source)
				}
			}
		}
		if decides != 1 || len(m.refs) < 2 {
			t.Errorf("refs = %+v, want every file that sets the mode and one decider", m.refs)
		}
	})
	t.Run("a type conflict is its own reason", func(t *testing.T) {
		conflicted := managedDoc("m", func(s *claudecode.Settings) { s.DefaultMode = claudecode.Value{State: facts.StateUnknown} })
		conflicted.conflict = true
		m := newInterpreter("2.1.292").resolveMode([]layer{conflicted, user("default")}, facts.SessionInteractive)
		if m.reason != facts.ReasonManagedTypeConflict {
			t.Errorf("reason = %q", m.reason)
		}
	})
}

func TestCouldBeAuto(t *testing.T) {
	unknown := func(project bool) layer {
		return layer{s: claudecode.Settings{Source: "x", State: facts.StateUnknown, Reason: facts.ReasonUnreadable}, project: project}
	}
	user := func(mode string) layer { return layer{s: withMode(present("u", "user"), mode)} }
	wrongType := layer{s: present("u", "user")}
	wrongType.s.DefaultMode = claudecode.Value{State: facts.StateUnknown}
	tests := []struct {
		name   string
		layers []layer
		want   bool
	}{
		{"nothing is undecided", []layer{user("default")}, false},
		{"only a project file is undecided", []layer{unknown(true), user("default")}, false},
		{"a user file is undecided", []layer{unknown(false), user("default")}, true},
		{"a managed file is undecided", []layer{{s: unknown(false).s, managed: true}, user("default")}, true},
		{"a user mode of auto sits below an undecided project file", []layer{unknown(true), user("auto")}, true},
		{"a user value of the wrong type", []layer{wrongType}, true},
		{"an invalid user mode is not auto", []layer{user("yolo")}, false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			m := newInterpreter("2.1.292").resolveMode(tt.layers, facts.SessionInteractive)
			if tt.want && (m.effective != effectiveUnknown || !m.couldBeAuto) {
				t.Fatalf("got effective %q couldBeAuto %v, want unknown and couldBeAuto", m.effective, m.couldBeAuto)
			}
			if !tt.want && m.couldBeAuto {
				t.Fatalf("couldBeAuto must be false, got %+v", m)
			}
		})
	}
}

func withDenyInsteadOfPrompting(s claudecode.Settings, v claudecode.Value) claudecode.Settings {
	s.DenyInsteadOfPrompting = v
	return s
}

func withAutoDuringPlan(s claudecode.Settings, v claudecode.Value) claudecode.Settings {
	s.AutoDuringPlan = v
	return s
}

func boolOf(b bool) claudecode.Value { return claudecode.Value{State: facts.StatePresent, Bool: b} }

var (
	valueUnknown  = claudecode.Value{State: facts.StateUnknown}
	valueNotFound = claudecode.Value{State: facts.StateNotFound}
)

// TestFR6B02PromptsRefused checks the reduction of permissions.denyInsteadOfPrompting: one true in
// a user or managed layer wins, a false does not undo it, an unreadable value or file is unknown,
// and a project file counts for nothing.
func TestFR6B02PromptsRefused(t *testing.T) {
	user := func(v claudecode.Value) layer {
		return layer{s: withDenyInsteadOfPrompting(present("u", "user"), v)}
	}
	managed := func(v claudecode.Value) layer {
		return layer{s: withDenyInsteadOfPrompting(present("m", "managed"), v), managed: true}
	}
	project := func(v claudecode.Value) layer {
		return layer{s: withDenyInsteadOfPrompting(present("s", "project"), v), project: true}
	}
	unreadable := layer{s: claudecode.Settings{Source: "u", Scope: "user", State: facts.StateUnknown, Reason: facts.ReasonUnreadable}}
	tests := []struct {
		name string
		ls   []layer
		want tri
	}{
		{"not set", []layer{user(valueNotFound)}, triNo},
		{"user true", []layer{user(boolOf(true))}, triYes},
		{"managed true over user false", []layer{managed(boolOf(true)), user(boolOf(false))}, triYes},
		{"managed false does not undo user true", []layer{managed(boolOf(false)), user(boolOf(true))}, triYes},
		{"false alone", []layer{user(boolOf(false))}, triNo},
		{"wrong type", []layer{user(valueUnknown)}, triUnknown},
		{"wrong type beside a true", []layer{user(valueUnknown), managed(boolOf(true))}, triYes},
		{"unreadable user file", []layer{unreadable}, triUnknown},
		{"a project file is ignored", []layer{project(boolOf(true)), user(valueNotFound)}, triNo},
		{"an unreadable project file is ignored", []layer{{s: claudecode.Settings{Scope: "project", State: facts.StateUnknown}, project: true}, user(valueNotFound)}, triNo},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := promptsRefused(tt.ls); got != tt.want {
				t.Fatalf("promptsRefused = %v, want %v", got, tt.want)
			}
		})
	}
}

// TestFR6B02PlanReview checks the reduction of useAutoModeDuringPlan: on by default, one false in a
// user, local or managed layer turns it off, an unreadable value is unknown, a shared project file
// counts for nothing.
func TestFR6B02PlanReview(t *testing.T) {
	user := func(v claudecode.Value) layer {
		return layer{s: withAutoDuringPlan(present("u", "user"), v)}
	}
	local := func(v claudecode.Value) layer {
		return layer{s: withAutoDuringPlan(present("l", "project-local"), v), project: true, local: true}
	}
	shared := func(v claudecode.Value) layer {
		return layer{s: withAutoDuringPlan(present("s", "project"), v), project: true}
	}
	managed := func(v claudecode.Value) layer {
		return layer{s: withAutoDuringPlan(present("m", "managed"), v), managed: true}
	}
	tests := []struct {
		name string
		ls   []layer
		want tri
	}{
		{"not set is on", []layer{user(valueNotFound)}, triYes},
		{"true is on", []layer{user(boolOf(true))}, triYes},
		{"user false is off", []layer{user(boolOf(false))}, triNo},
		{"local false is off", []layer{local(boolOf(false)), user(boolOf(true))}, triNo},
		{"managed false beats user true", []layer{managed(boolOf(false)), user(boolOf(true))}, triNo},
		{"wrong type", []layer{user(valueUnknown)}, triUnknown},
		{"wrong type beside a false", []layer{user(valueUnknown), local(boolOf(false))}, triNo},
		{"a shared project file is ignored", []layer{shared(boolOf(false)), user(valueNotFound)}, triYes},
		{"an unreadable local file", []layer{{s: claudecode.Settings{Scope: "project-local", State: facts.StateUnknown}, project: true, local: true}}, triUnknown},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := planReview(tt.ls); got != tt.want {
				t.Fatalf("planReview = %v, want %v", got, tt.want)
			}
		})
	}
}

// TestFR6B02AgentPresent checks that Claude Code counts as present when a launcher was found or an
// assessed home exists, and not when neither is true (spec FR-6B06).
func TestFR6B02AgentPresent(t *testing.T) {
	tests := []struct {
		name string
		c    claudecode.Collected
		want bool
	}{
		{"nothing", claudecode.Collected{}, false},
		{"launcher only", claudecode.Collected{Version: claudecode.VersionChoice{Launcher: "~/.local/bin/claude"}}, true},
		{"assessed home", claudecode.Collected{Listed: []facts.Home{{Path: "~/.claude", Assessed: true}}}, true},
		{"assessed home that is absent", claudecode.Collected{Listed: []facts.Home{{Path: "~/.claude", Assessed: true, Note: facts.HomeNotFound}}}, false},
		{"an unassessed home", claudecode.Collected{Listed: []facts.Home{{Path: "~/other", Note: facts.HomeNotSelected}}}, false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := agentPresent(tt.c); got != tt.want {
				t.Fatalf("agentPresent = %v, want %v", got, tt.want)
			}
		})
	}
}

package interpret

import (
	"testing"

	"github.com/volodymyrdovhan/abri/internal/agents/claudecode"
	"github.com/volodymyrdovhan/abri/internal/facts"
)

// modeLayers is a user settings layer with a default mode and the two keys of FR-6B02, and the
// managed layer that may hold denyInsteadOfPrompting.
type modeSetup struct {
	mode        string
	refused     claudecode.Value
	managedDeny claudecode.Value
	planReview  claudecode.Value
	autoOff     bool
}

func (m modeSetup) layers() []layer {
	u := present("u", "user")
	if m.mode != "" {
		u = withMode(u, m.mode)
	}
	u.DenyInsteadOfPrompting = m.refused
	u.AutoDuringPlan = m.planReview
	if m.autoOff {
		u.DisableAuto = claudecode.Value{State: facts.StatePresent, Text: "disable"}
	}
	ls := []layer{{s: u}}
	if m.managedDeny.State != "" {
		managed := present("m", "managed")
		managed.DenyInsteadOfPrompting = m.managedDeny
		ls = append([]layer{{s: managed, managed: true}}, ls...)
	}
	return ls
}

// TestFR6B02ModeTable asserts the possible results of the commands no allow rule grants for every
// cell of the spec's mode table, in both sessions, with denyInsteadOfPrompting and
// useAutoModeDuringPlan absent, set and unreadable (spec FR-6B02, SC-6B02).
func TestFR6B02ModeTable(t *testing.T) {
	absent := claudecode.Value{State: facts.StateNotFound}
	unreadable := claudecode.Value{State: facts.StateUnknown}
	yes, no := boolOf(true), boolOf(false)
	tests := []struct {
		name        string
		setup       modeSetup
		interactive string
		headless    string
	}{
		{"default", modeSetup{mode: modeDefault}, "asks", "denied"},
		{"acceptEdits", modeSetup{mode: modeAcceptEdits}, "asks", "denied"},
		{"plan", modeSetup{mode: modePlan}, "asks,reviewed", "reviewed,denied"},
		{"auto configured", modeSetup{mode: modeAuto}, "asks,reviewed", "reviewed,denied"},
		{"built-in start", modeSetup{}, "asks,reviewed", "denied"},
		{"dontAsk", modeSetup{mode: modeDontAsk}, "denied", "denied"},
		{"bypassPermissions", modeSetup{mode: modeBypass}, "allowed", "allowed"},
		{"auto turned off, built-in start", modeSetup{autoOff: true}, "asks", "denied"},
		{"auto turned off, plan", modeSetup{mode: modePlan, autoOff: true}, "asks", "denied"},

		{"default, prompts refused (user)", modeSetup{mode: modeDefault, refused: yes}, "denied", "denied"},
		{"default, prompts refused (managed)", modeSetup{mode: modeDefault, managedDeny: yes}, "denied", "denied"},
		{"default, refused false", modeSetup{mode: modeDefault, refused: no}, "asks", "denied"},
		{"default, refusal unreadable", modeSetup{mode: modeDefault, refused: unreadable}, "unknown", "denied"},
		{"plan, prompts refused", modeSetup{mode: modePlan, refused: yes}, "reviewed,denied", "reviewed,denied"},
		{"plan, refusal unreadable", modeSetup{mode: modePlan, refused: unreadable}, "reviewed,unknown", "reviewed,denied"},
		{"auto, prompts refused", modeSetup{mode: modeAuto, refused: yes}, "reviewed,denied", "reviewed,denied"},
		{"auto, refusal unreadable", modeSetup{mode: modeAuto, refused: unreadable}, "reviewed,unknown", "reviewed,denied"},
		{"dontAsk, refusal unreadable", modeSetup{mode: modeDontAsk, refused: unreadable}, "denied", "denied"},
		{"bypass, prompts refused", modeSetup{mode: modeBypass, refused: yes}, "allowed", "allowed"},

		{"plan, reviewer off", modeSetup{mode: modePlan, planReview: no}, "asks", "denied"},
		{"plan, reviewer key true", modeSetup{mode: modePlan, planReview: yes}, "asks,reviewed", "reviewed,denied"},
		{"plan, reviewer key unreadable", modeSetup{mode: modePlan, planReview: unreadable}, "unknown", "unknown"},
		{"plan, reviewer key absent", modeSetup{mode: modePlan, planReview: absent}, "asks,reviewed", "reviewed,denied"},
		{"default ignores the plan key", modeSetup{mode: modeDefault, planReview: no}, "asks", "denied"},
		{"auto ignores the plan key", modeSetup{mode: modeAuto, planReview: no}, "asks,reviewed", "reviewed,denied"},
		{"plan, reviewer off and prompts refused", modeSetup{mode: modePlan, planReview: no, refused: yes}, "denied", "denied"},

		{"a mode that is not one of the six", modeSetup{mode: "somethingNew"}, "unknown", "unknown"},
	}
	for _, tt := range tests {
		for _, c := range []struct {
			session facts.Session
			want    string
		}{{facts.SessionInteractive, tt.interactive}, {facts.SessionHeadless, tt.headless}} {
			t.Run(tt.name+"/"+string(c.session), func(t *testing.T) {
				in := newInterpreter("2.1.307")
				ls := tt.setup.layers()
				mode := in.resolveMode(ls, c.session)
				got := shellOf(in, ls, c.session, mode, nil).residual.String()
				if got != c.want {
					t.Fatalf("residual = %q, want %q", got, c.want)
				}
			})
		}
	}
}

// TestFR6B02ResidualShellRules checks how the shell rules shape the residual set: a bare deny, a
// bare ask, a bare allow and an allow rule that grants only some commands.
func TestFR6B02ResidualShellRules(t *testing.T) {
	list := func(items ...string) claudecode.List { return claudecode.List{State: facts.StatePresent, Items: items} }
	tests := []struct {
		name    string
		edit    func(*claudecode.Settings)
		session facts.Session
		want    string
		guard   string
	}{
		{"a narrow allow leaves the other commands to the prompt", func(s *claudecode.Settings) { s.Allow = list("Bash(git status)") }, facts.SessionInteractive, "asks,reviewed", standsPromptOrReviewer},
		{"a bare allow runs every command", func(s *claudecode.Settings) { s.Allow = list("Bash"); *s = withMode(*s, modeDefault) }, facts.SessionInteractive, "allowed", standsOpen},
		{"a bare deny", func(s *claudecode.Settings) { s.Deny = list("Bash"); *s = withMode(*s, modeDefault) }, facts.SessionInteractive, "denied", standsNone},
		{"a bare ask in default mode", func(s *claudecode.Settings) { s.Ask = list("Bash"); *s = withMode(*s, modeDefault) }, facts.SessionInteractive, "asks", standsPrompt},
		{"a bare ask in claude -p", func(s *claudecode.Settings) { s.Ask = list("Bash"); *s = withMode(*s, modeDefault) }, facts.SessionHeadless, "denied", standsNone},
		{"a bare ask when prompts are refused", func(s *claudecode.Settings) {
			s.Ask = list("Bash")
			s.DenyInsteadOfPrompting = boolOf(true)
			*s = withMode(*s, modeDefault)
		}, facts.SessionInteractive, "denied", standsNone},
		{"a narrow allow in default mode", func(s *claudecode.Settings) {
			s.Allow = list("Bash(git status)")
			*s = withMode(*s, modeDefault)
		}, facts.SessionInteractive, "asks", standsPrompt},
		{"an unreadable deny list", func(s *claudecode.Settings) { s.Deny = claudecode.List{State: facts.StateUnknown} }, facts.SessionInteractive, "unknown", standsUnknown},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			in := newInterpreter("2.1.307")
			s := present("u", "user")
			tt.edit(&s)
			ls := []layer{{s: s}}
			mode := in.resolveMode(ls, tt.session)
			got := shellOf(in, ls, tt.session, mode, nil)
			if got.residual.String() != tt.want || summarise(got.residual) != tt.guard {
				t.Fatalf("residual = %q (%s), want %q (%s)", got.residual, summarise(got.residual), tt.want, tt.guard)
			}
		})
	}
}

// TestFR6B02DecideUnchanged proves the legacy decision function still answers as it did, so the
// shipped rules keep their outcomes while the possible results sit beside it.
func TestFR6B02DecideUnchanged(t *testing.T) {
	narrow := []bashRule{{text: "Bash(git status)", breadth: breadthLimited}}
	broad := []bashRule{{text: "Bash(npm *)", breadth: breadthAny}}
	tests := []struct {
		name    string
		mode    string
		rules   []bashRule
		session facts.Session
		result  string
		breadth string
	}{
		{"auto without rules is reviewed", modeAuto, nil, facts.SessionInteractive, resultReviewed, breadthNone},
		{"auto drops a broad rule", modeAuto, broad, facts.SessionInteractive, resultReviewed, breadthNone},
		{"auto keeps a narrow rule", modeAuto, narrow, facts.SessionInteractive, resultAllowed, breadthLimited},
		{"plan without rules asks, in claude -p too", modePlan, nil, facts.SessionHeadless, resultAsks, breadthNone},
		{"plan with a rule is undecided", modePlan, narrow, facts.SessionInteractive, resultUnknown, breadthNone},
		{"default without rules asks", modeDefault, nil, facts.SessionInteractive, resultAsks, breadthNone},
		{"default in claude -p is denied", modeDefault, nil, facts.SessionHeadless, resultDenied, breadthNone},
		{"dontAsk is denied", modeDontAsk, nil, facts.SessionInteractive, resultDenied, breadthNone},
		{"default with a broad rule allows", modeDefault, broad, facts.SessionInteractive, resultAllowed, breadthAny},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := decide(tt.mode, tt.rules, tt.session)
			if got.result != tt.result || got.breadth != tt.breadth {
				t.Fatalf("decide = %s/%s, want %s/%s", got.result, got.breadth, tt.result, tt.breadth)
			}
		})
	}
}

// TestFR6B02ResultSetOrder checks the fixed order of a set, that unknown is a member that may sit
// beside known results, how a refusal acts on a set, and the guard summary order.
func TestFR6B02ResultSetOrder(t *testing.T) {
	if got := newSet(resultUnknown, resultDenied, resultAsks, resultAllowed, resultAsks).String(); got != "allowed,asks,denied,unknown" {
		t.Fatalf("order = %q", got)
	}
	if got := newSet(resultUnknown, resultReviewed).String(); got != "reviewed,unknown" {
		t.Fatalf("a set holds unknown beside a known result: %q", got)
	}
	both := newSet(resultAsks, resultReviewed)
	for _, tt := range []struct {
		refused tri
		want    string
	}{{triNo, "asks,reviewed"}, {triYes, "reviewed,denied"}, {triUnknown, "reviewed,unknown"}} {
		if got := both.refuse(tt.refused).String(); got != tt.want {
			t.Errorf("refuse(%v) = %q, want %q", tt.refused, got, tt.want)
		}
	}
	if got := newSet(resultReviewed).refuse(triYes).String(); got != "reviewed" {
		t.Errorf("a refusal leaves a set without prompts alone: %q", got)
	}
	for _, tt := range []struct {
		set  resultSet
		want string
	}{
		{newSet(resultAllowed, resultUnknown), standsOpen},
		{newSet(resultAsks, resultReviewed), standsPromptOrReviewer},
		{newSet(resultAsks, resultUnknown), standsPrompt},
		{newSet(resultReviewed, resultUnknown), standsReviewer},
		{newSet(resultUnknown), standsUnknown},
		{newSet(resultDenied, resultBlocked), standsNone},
		{nil, standsNone},
	} {
		if got := summarise(tt.set); got != tt.want {
			t.Errorf("summarise(%v) = %q, want %q", tt.set, got, tt.want)
		}
	}
}

// TestFR6B12DenyCount checks the count of deny rules across the layers that apply and when it is
// undecided.
func TestFR6B12DenyCount(t *testing.T) {
	deny := func(items ...string) layer {
		s := present("u", "user")
		s.Deny = claudecode.List{State: facts.StatePresent, Items: items}
		return layer{s: s}
	}
	unreadable := layer{s: claudecode.Settings{Scope: "user", State: facts.StateUnknown}}
	wrongType := present("u", "user")
	wrongType.Deny = claudecode.List{State: facts.StateUnknown}
	tests := []struct {
		name  string
		ls    []layer
		count int
		known bool
	}{
		{"none", []layer{{s: present("u", "user")}}, 0, true},
		{"a missing file", []layer{{s: notFound("u", "user")}}, 0, true},
		{"two layers", []layer{deny("Read(./.env)"), deny("Bash(rm *)", "WebFetch")}, 3, true},
		{"an unreadable file", []layer{unreadable, deny("Read(./.env)")}, 1, false},
		{"a deny value of the wrong type", []layer{{s: wrongType}}, 0, false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			n, known, _ := denyRules(tt.ls)
			if n != tt.count || known != tt.known {
				t.Fatalf("denyRules = %d, %v; want %d, %v", n, known, tt.count, tt.known)
			}
		})
	}
}

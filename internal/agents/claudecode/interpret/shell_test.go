package interpret

import (
	"slices"
	"strings"
	"testing"

	"github.com/volodymyrdovhan/abri/internal/agents/claudecode"
	"github.com/volodymyrdovhan/abri/internal/facts"
)

func TestShellBreadth(t *testing.T) {
	launchers := []string{"bash", "python*", "npm run", "pipx run", "env"}
	tests := map[string]string{
		"Bash":                      breadthAny,
		"Bash(*)":                   breadthAny,
		"Bash(* --version)":         breadthAny,
		"Bash(python3 *)":           breadthAny,
		"Bash(python3:*)":           breadthAny,
		"Bash(bash -c *)":           breadthAny,
		"Bash(npm run *)":           breadthAny,
		"Bash(npm *)":               breadthAny,
		"Bash(pyth*)":               breadthAny,
		"Bash(git *)":               breadthBroad,
		"Bash(ls*)":                 breadthBroad,
		"Bash(git log *)":           breadthLimited,
		"Bash(npm test *)":          breadthLimited,
		"Bash(python3 manage.py *)": breadthLimited,
		"Bash(npm run test)":        breadthLimited,
		"Bash(git status)":          breadthLimited,
	}
	for rule, want := range tests {
		got, ok := classify(rule, launchers)
		if !ok || got != want {
			t.Errorf("classify(%q) = %q, %v; want %q", rule, got, ok, want)
		}
	}
	for _, rule := range []string{"Read(./.env)", "WebFetch", "Bash(oops"} {
		if _, ok := classify(rule, launchers); ok {
			t.Errorf("classify(%q) must not be a Bash rule", rule)
		}
	}
}

// shellOf resolves the shell result with the sandbox the layers describe.
func shellOf(in interpreter, ls []layer, session facts.Session, mode modeResult, trust *claudecode.Trust) shellResult {
	sb := in.resolveSandbox(sandboxInput{ls: ls, session: session, trust: trust, mode: mode})
	return in.resolveShell(ls, session, mode, trust, sb)
}

func allow(s claudecode.Settings, rules ...string) claudecode.Settings {
	s.Allow = claudecode.List{State: facts.StatePresent, Items: rules}
	return s
}

func TestShellResult(t *testing.T) {
	userAllow := func(mode string, rules ...string) layer {
		s := allow(present("u", "user"), rules...)
		if mode != "" {
			s = withMode(s, mode)
		}
		return layer{s: s}
	}
	sandboxed := userAllow("default", "Bash")
	sandboxed.s.Sandbox.Enabled = claudecode.Value{State: facts.StatePresent, Bool: true}
	askAndAllow := userAllow("dontAsk", "Bash")
	askAndAllow.s.Ask = claudecode.List{State: facts.StatePresent, Items: []string{"Bash"}}
	localDeny := layer{s: present("l", "project-local"), project: true, local: true}
	localDeny.s.Deny = claudecode.List{State: facts.StatePresent, Items: []string{"Bash"}}
	sharedAllow := layer{s: allow(present("s", "project"), "Bash"), project: true}
	localAllow := layer{s: allow(present("l", "project-local"), "Bash"), project: true, local: true}

	tests := []struct {
		name    string
		session facts.Session
		layers  []layer
		result  string
		breadth string
		reason  facts.Reason
		any     bool
	}{
		{"any under default", facts.SessionInteractive, []layer{userAllow("default", "Bash")}, resultAllowed, breadthAny, "", false},
		{"dontAsk still runs allowed tools", facts.SessionHeadless, []layer{userAllow("dontAsk", "Bash")}, resultAllowed, breadthAny, "", false},
		{"auto availability unknown", facts.SessionInteractive, []layer{userAllow("", "Bash(*)")}, resultUnknown, breadthNone, facts.ReasonAutoAvailability, true},
		{"headless built-in default", facts.SessionHeadless, []layer{userAllow("", "Bash(*)")}, resultAllowed, breadthAny, "", false},
		{"auto drops any rules", facts.SessionHeadless, []layer{userAllow("auto", "Bash(*)")}, resultUnknown, breadthNone, facts.ReasonAutoAvailability, true},
		{"auto keeps narrow rules", facts.SessionHeadless, []layer{userAllow("auto", "Bash(git status)")}, resultAllowed, breadthLimited, "", false},
		{"limited", facts.SessionInteractive, []layer{userAllow("default", "Bash(git status)")}, resultAllowed, breadthLimited, "", false},
		{"no allow, interactive", facts.SessionInteractive, []layer{userAllow("default")}, resultAsks, breadthNone, "", false},
		{"no allow, headless", facts.SessionHeadless, []layer{userAllow("default")}, resultDenied, breadthNone, "", false},
		{"bypass", facts.SessionInteractive, []layer{userAllow("bypassPermissions")}, resultAllowed, breadthAny, "", false},
		{"local bare deny decides", facts.SessionInteractive, []layer{localDeny, userAllow("default", "Bash")}, resultDenied, breadthNone, "", false},
		{"bare ask under dontAsk denies", facts.SessionInteractive, []layer{askAndAllow}, resultDenied, breadthNone, "", false},
		{"a partial sandbox keeps the rule's answer", facts.SessionInteractive, []layer{sandboxed}, resultAllowed, breadthAny, "", false},
		{"plan with allow rules", facts.SessionInteractive, []layer{userAllow("plan", "Bash")}, resultUnknown, breadthNone, facts.ReasonPlanAllowRules, true},
		{"shared allow, trust unknown", facts.SessionInteractive, []layer{sharedAllow, userAllow("default")}, resultUnknown, breadthNone, facts.ReasonStateFileNotFound, true},
		{"shared allow unused headless", facts.SessionHeadless, []layer{sharedAllow, userAllow("default")}, resultDenied, breadthNone, "", false},
		{"local allow tracking unknown", facts.SessionHeadless, []layer{localAllow, userAllow("default")}, resultUnknown, breadthNone, facts.ReasonLocalTrackingUnknown, true},
		{"unknown user file", facts.SessionHeadless, []layer{{s: claudecode.Settings{Source: "u", State: facts.StateUnknown, Reason: facts.ReasonUnreadable}}}, resultUnknown, breadthNone, facts.ReasonUnreadable, true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			in := newInterpreter("2.1.292")
			mode := in.resolveMode(tt.layers, tt.session)
			r := shellOf(in, tt.layers, tt.session, mode, &claudecode.Trust{})
			if r.result != tt.result || r.breadth != tt.breadth || r.reason != tt.reason || r.couldBeAny != tt.any {
				t.Fatalf("got %s/%s reason %q couldBeAny %v; want %s/%s %q %v", r.result, r.breadth, r.reason, r.couldBeAny, tt.result, tt.breadth, tt.reason, tt.any)
			}
		})
	}

	t.Run("deciding rule is marked", func(t *testing.T) {
		in := newInterpreter("2.1.292")
		ls := []layer{userAllow("default", "Bash(git status)", "Bash")}
		r := shellOf(in, ls, facts.SessionHeadless, in.resolveMode(ls, facts.SessionHeadless), nil)
		decides := 0
		for _, ref := range r.refs {
			if ref.Decides {
				decides++
				if ref.Key != "permissions.allow: Bash" {
					t.Errorf("deciding ref = %q", ref.Key)
				}
			}
		}
		if decides != 1 {
			t.Fatalf("decides = %d, want 1", decides)
		}
	})
}

func TestTrustGating(t *testing.T) {
	// The user's file sets the mode, so the built-in interactive default (auto) does not apply.
	userFile := layer{s: withMode(present("u", "user"), "default")}
	shared := func(bool) []layer {
		return []layer{{s: allow(present("s", "project"), "Bash"), project: true}, userFile}
	}
	local := func(symlink bool) []layer {
		l := layer{s: allow(present("l", "project-local"), "Bash"), project: true, local: true}
		l.s.ClaudeDirSymlink = symlink
		return []layer{l, userFile}
	}
	tr := func(state claudecode.TrustState, reason facts.Reason) *claudecode.Trust {
		return &claudecode.Trust{State: state, Reason: reason}
	}
	trusted, untrusted := tr(claudecode.Trusted, ""), tr(claudecode.NotTrusted, "")
	unknownRoot := tr(claudecode.TrustUnknown, facts.ReasonRepositoryRootUnknown)
	interactive, headless := facts.SessionInteractive, facts.SessionHeadless
	tests := []struct {
		name    string
		layers  []layer
		session facts.Session
		trust   *claudecode.Trust
		result  string
		breadth string
		reason  facts.Reason
		waiting bool
	}{
		{"shared rule, trusted, interactive", shared(false), interactive, trusted, resultAllowed, breadthAny, "", false},
		{"shared rule, trusted, claude -p", shared(false), headless, trusted, resultDenied, breadthNone, "", false},
		{"shared rule, not trusted, interactive", shared(false), interactive, untrusted, resultAsks, breadthNone, "", true},
		{"shared rule, not trusted, claude -p", shared(false), headless, untrusted, resultDenied, breadthNone, "", false},
		{"shared rule, trust unknown", shared(false), interactive, unknownRoot, resultUnknown, breadthNone, facts.ReasonRepositoryRootUnknown, false},
		{"shared rule, no trust given", shared(false), interactive, nil, resultUnknown, breadthNone, facts.ReasonStateFileNotFound, false},
		{"local rule, trusted, interactive", local(false), interactive, trusted, resultAllowed, breadthAny, "", false},
		{"local rule, trusted, claude -p", local(false), headless, trusted, resultUnknown, breadthNone, facts.ReasonLocalTrackingUnknown, false},
		{"local rule, not trusted", local(false), interactive, untrusted, resultUnknown, breadthNone, facts.ReasonLocalTrackingUnknown, false},
		{"local rule, trust unknown", local(false), interactive, unknownRoot, resultUnknown, breadthNone, facts.ReasonLocalTrackingUnknown, false},
		{"local rule behind a .claude link is repository-supplied: claude -p", local(true), headless, trusted, resultDenied, breadthNone, "", false},
		{"local rule behind a .claude link: not trusted", local(true), interactive, untrusted, resultAsks, breadthNone, "", true},
		{"local rule behind a .claude link: trusted", local(true), interactive, trusted, resultAllowed, breadthAny, "", false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			in := newInterpreter("2.1.292")
			mode := in.resolveMode(tt.layers, tt.session)
			r := shellOf(in, tt.layers, tt.session, mode, tt.trust)
			if r.result != tt.result || r.breadth != tt.breadth || r.reason != tt.reason {
				t.Fatalf("got %s/%s reason %q; want %s/%s %q", r.result, r.breadth, r.reason, tt.result, tt.breadth, tt.reason)
			}
			if got := len(r.waiting) > 0; got != tt.waiting {
				t.Errorf("rules waiting for trust = %v, want %v", r.waiting, tt.waiting)
			}
			if tt.waiting {
				attrs := in.shellAttrs(r, mode)
				if list, _ := attrs["waiting"].([]string); len(list) != 1 || !strings.HasPrefix(list[0], "Bash in ") {
					t.Errorf("the fact must name the waiting rule and its file: %v", attrs["waiting"])
				}
			}
		})
	}
}

func TestManagedDeny(t *testing.T) {
	denyBash := managedDoc("m", func(s *claudecode.Settings) {
		s.Deny = claudecode.List{State: facts.StatePresent, Items: []string{"Bash"}}
	})
	user := layer{s: withMode(allow(present("u", "user"), "Bash"), "default")}
	in := newInterpreter("2.1.292")
	in.sources["m"] = facts.Source{ID: "m", Path: "/Library/Application Support/ClaudeCode/managed-settings.json", Scope: facts.ScopeManaged}
	ls := []layer{denyBash, user}
	r := shellOf(in, ls, facts.SessionInteractive, in.resolveMode(ls, facts.SessionInteractive), nil)
	if r.result != resultDenied || r.decider == nil || r.decider.layer.s.Source != "m" {
		t.Fatalf("result %s decider %+v; the managed deny must win over the user's allow", r.result, r.decider)
	}
	attrs := in.shellAttrs(r, in.resolveMode(ls, facts.SessionInteractive))
	if attrs["ruleSource"] != "/Library/Application Support/ClaudeCode/managed-settings.json" || attrs["ruleScope"] != "managed settings" {
		t.Errorf("the rule's source = %v (%v)", attrs["ruleSource"], attrs["ruleScope"])
	}
	decides := 0
	for _, ref := range r.refs {
		if ref.Decides {
			decides++
		}
	}
	if decides != 1 || len(r.refs) != 2 {
		t.Errorf("refs = %+v, want both files named and the managed rule marked", r.refs)
	}

	t.Run("an undecided tier makes the shell unknown", func(t *testing.T) {
		tier := layer{s: claudecode.Settings{Source: "m", Scope: facts.ScopeManagedMDM, State: facts.StateUnknown, Reason: facts.ReasonManagedProfile}, managed: true}
		ls := []layer{tier, user}
		r := shellOf(in, ls, facts.SessionInteractive, in.resolveMode(ls, facts.SessionInteractive), nil)
		if r.result != resultUnknown || r.reason != facts.ReasonManagedProfile || !r.couldBeAny {
			t.Fatalf("got %s reason %q couldBeAny %v", r.result, r.reason, r.couldBeAny)
		}
		if !slices.ContainsFunc(r.refs, func(ref facts.SourceRef) bool { return ref.Source == "m" }) {
			t.Errorf("the undecided source must be named: %+v", r.refs)
		}
	})
	t.Run("a type conflict between managed documents", func(t *testing.T) {
		conflict := managedDoc("m", func(s *claudecode.Settings) { s.Allow = claudecode.List{State: facts.StateUnknown} })
		conflict.conflict = true
		ls := []layer{conflict, user}
		r := shellOf(in, ls, facts.SessionInteractive, in.resolveMode(ls, facts.SessionInteractive), nil)
		if r.result != resultUnknown || r.reason != facts.ReasonManagedTypeConflict {
			t.Fatalf("got %s reason %q", r.result, r.reason)
		}
	})
}

func TestManagedRulesOnly(t *testing.T) {
	managed := func(flag claudecode.Value) claudecode.Managed {
		return claudecode.Managed{
			State: facts.StatePresent, Supplier: claudecode.SupplierFiles,
			Settings: claudecode.Settings{ManagedRulesOnly: flag},
		}
	}
	allowRead := managedDoc("m", func(s *claudecode.Settings) {
		s.Allow = claudecode.List{State: facts.StatePresent, Items: []string{"Read"}}
	})
	user := layer{s: withMode(allow(present("u", "user"), "Bash"), "default")}
	project := layer{s: allow(present("s", "project"), "Bash"), project: true}
	in := newInterpreter("2.1.292")

	t.Run("on: other scopes' rules are dropped but listed as ignored", func(t *testing.T) {
		ls := in.withRulesOnly(managed(claudecode.Value{State: facts.StatePresent, Bool: true}), []layer{allowRead, project, user})
		r := shellOf(in, ls, facts.SessionInteractive, in.resolveMode(ls, facts.SessionInteractive), &claudecode.Trust{State: claudecode.Trusted})
		if r.result != resultAsks {
			t.Fatalf("result = %s; the user's and the project's Bash allow rules must not count", r.result)
		}
		ignored := 0
		for _, ref := range r.refs {
			if strings.Contains(ref.Key, "ignored") {
				ignored++
			}
		}
		if ignored != 2 {
			t.Errorf("ignored refs = %d, want 2: %+v", ignored, r.refs)
		}
		if ls[0].ignored || !ls[1].ignored || !ls[2].ignored {
			t.Errorf("only the non-managed layers are marked: %v %v %v", ls[0].ignored, ls[1].ignored, ls[2].ignored)
		}
	})
	t.Run("off or unset: nothing is dropped", func(t *testing.T) {
		for _, flag := range []claudecode.Value{{State: facts.StateNotFound}, {State: facts.StatePresent, Bool: false}, {}} {
			ls := in.withRulesOnly(managed(flag), []layer{allowRead, user})
			if ls[1].ignored || len(ls[1].s.Allow.Items) != 1 {
				t.Errorf("flag %+v dropped the user's rules", flag)
			}
		}
	})
	t.Run("a flag of the wrong type makes the other scopes' rules unknown", func(t *testing.T) {
		ls := in.withRulesOnly(managed(claudecode.Value{State: facts.StateUnknown}), []layer{allowRead, user})
		r := shellOf(in, ls, facts.SessionInteractive, in.resolveMode(ls, facts.SessionInteractive), nil)
		if r.result != resultUnknown || r.reason != facts.ReasonMalformed {
			t.Fatalf("got %s reason %q", r.result, r.reason)
		}
	})
	t.Run("a flag of the wrong type does not let a lower deny decide", func(t *testing.T) {
		managedAllow := managedDoc("m", func(s *claudecode.Settings) {
			s.Allow = claudecode.List{State: facts.StatePresent, Items: []string{"Bash"}}
		})
		lowerDeny := layer{s: withMode(present("u", "user"), "default")}
		lowerDeny.s.Deny = claudecode.List{State: facts.StatePresent, Items: []string{"Bash"}}
		ls := in.withRulesOnly(managed(claudecode.Value{State: facts.StateUnknown}), []layer{managedAllow, lowerDeny})
		r := shellOf(in, ls, facts.SessionInteractive, in.resolveMode(ls, facts.SessionInteractive), nil)
		if r.result != resultUnknown {
			t.Fatalf("got %s: a deny that the unknown flag may remove must not decide", r.result)
		}
	})
	t.Run("a flag of the wrong type changes nothing when the other scopes hold no rules", func(t *testing.T) {
		managedAllow := managedDoc("m", func(s *claudecode.Settings) {
			s.Allow = claudecode.List{State: facts.StatePresent, Items: []string{"Bash"}}
		})
		quiet := layer{s: withMode(present("u", "user"), "default")}
		ls := in.withRulesOnly(managed(claudecode.Value{State: facts.StateUnknown}), []layer{managedAllow, quiet})
		r := shellOf(in, ls, facts.SessionInteractive, in.resolveMode(ls, facts.SessionInteractive), nil)
		if r.result != resultAllowed {
			t.Fatalf("got %s, want the managed allow rule to decide", r.result)
		}
	})
	t.Run("a managed deny still decides with a flag of the wrong type", func(t *testing.T) {
		managedDeny := managedDoc("m", func(s *claudecode.Settings) {
			s.Deny = claudecode.List{State: facts.StatePresent, Items: []string{"Bash"}}
		})
		ls := in.withRulesOnly(managed(claudecode.Value{State: facts.StateUnknown}), []layer{managedDeny, user})
		r := shellOf(in, ls, facts.SessionInteractive, in.resolveMode(ls, facts.SessionInteractive), nil)
		if r.result != resultDenied {
			t.Fatalf("got %s, want denied", r.result)
		}
	})
	t.Run("an undecided or empty tier changes nothing", func(t *testing.T) {
		for _, m := range []claudecode.Managed{{State: facts.StateNotFound}, {State: facts.StatePresent, Supplier: claudecode.SupplierNone}, {State: facts.StateUnknown}} {
			ls := in.withRulesOnly(m, []layer{user})
			if ls[0].ignored {
				t.Errorf("managed %+v dropped rules", m)
			}
		}
	})
}

func TestRepeatedManagedRuleDecidesFromTheEarlierFile(t *testing.T) {
	deny := func(id string, items ...string) layer {
		return managedDoc(id, func(s *claudecode.Settings) {
			s.Deny = claudecode.List{State: facts.StatePresent, Items: items}
		})
	}
	// As the collector hands them over: the later document has lost the duplicate.
	later, earlier := deny("m2"), deny("m1", "Bash")
	later.s.Deny = claudecode.List{State: facts.StateNotFound}
	in := newInterpreter("2.1.292")
	user := layer{s: withMode(present("u", "user"), "default")}
	ls := []layer{later, earlier, user}
	r := shellOf(in, ls, facts.SessionInteractive, in.resolveMode(ls, facts.SessionInteractive), nil)
	if r.result != resultDenied || r.decider == nil || r.decider.layer.s.Source != "m1" {
		t.Fatalf("result %s, decider %+v; the earlier file must decide", r.result, r.decider)
	}
}

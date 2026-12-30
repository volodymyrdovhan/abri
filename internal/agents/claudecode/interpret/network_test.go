package interpret

import (
	"slices"
	"testing"

	"github.com/volodymyrdovhan/abri/internal/agents/claudecode"
	"github.com/volodymyrdovhan/abri/internal/facts"
)

func netOf(session facts.Session, trust *claudecode.Trust, ls ...layer) networkResult {
	in := newInterpreter("2.1.292")
	mode := in.resolveMode(ls, session)
	sb := in.resolveSandbox(sandboxInput{ls: ls, session: session, trust: trust, mode: mode})
	shell := in.resolveShell(ls, session, mode, trust, sb)
	return in.resolveNetwork(ls, session, mode, trust, shell, sb)
}

func TestExtensionRoutes(t *testing.T) {
	ctx := facts.Context{ID: "ctx"}
	hook := facts.NewFact(facts.KindHook, ctx.ID, "hook", map[string]any{"type": "http", "applies": "yes", "host": "203.0.113.1", "hostIsIP": true, "event": "PreToolUse", "matcher": "Bash", "condition": ""}, facts.Evidence{State: facts.EvidenceConfigured})
	mcp := facts.NewFact(facts.KindMCPServer, ctx.ID, "server", map[string]any{"name": "remote", "transport": "http", "applies": "yes", "host": "203.0.113.2", "hostIsIP": true}, facts.Evidence{State: facts.EvidenceConfigured})
	tool := facts.NewFact(facts.KindHook, ctx.ID, "tool", map[string]any{"type": "mcp_tool", "applies": "yes", "server": "remote", "condition": ""}, facts.Evidence{State: facts.EvidenceConfigured})
	got := extensionRoutes(ctx, []facts.Fact{hook, mcp, tool})
	if len(got) != 3 || got[0].Attrs["state"] != "yes" || got[1].Attrs["kind"] != "mcp-endpoint" || got[2].Attrs["state"] != "unknown" {
		t.Fatalf("routes: %+v", got)
	}
	hook.Attrs["matcher"] = "unknown"
	if got := extensionRoutes(ctx, []facts.Fact{hook}); len(got) != 1 || got[0].Attrs["state"] != "unknown" {
		t.Fatalf("unknown matcher: %+v", got)
	}
	for _, transport := range []string{"stdio", "http"} {
		local := facts.NewFact(facts.KindMCPServer, ctx.ID, "local", map[string]any{"name": "remote", "transport": transport, "loopback": transport == "http", "applies": "yes"}, facts.Evidence{State: facts.EvidenceConfigured})
		if got := extensionRoutes(ctx, []facts.Fact{tool, local}); len(got) != 0 {
			t.Errorf("local %s route: %+v", transport, got)
		}
	}
}

func TestUnknownExtensionRouteReasons(t *testing.T) {
	ctx := facts.Context{ID: "ctx"}
	for _, tc := range []struct{ typ, host, parentReason, want string }{
		{"", "", string(facts.ReasonMalformed), string(facts.ReasonMalformed)},
		{"future", "", string(facts.ReasonUnsupported), string(facts.ReasonUnsupported)},
		{"http", "hooks.example", "", string(facts.ReasonHostnameUnresolved)},
		{"http", "hooks.example", string(facts.ReasonManagedProfile), string(facts.ReasonManagedProfile)},
	} {
		state := "unknown"
		if tc.parentReason == "" {
			state = "yes"
		}
		hook := facts.NewFact(facts.KindHook, ctx.ID, "hook", map[string]any{"type": tc.typ, "applies": state, "host": tc.host, "reason": tc.parentReason}, facts.Evidence{State: facts.EvidenceConfigured})
		got := extensionRoutes(ctx, []facts.Fact{hook})
		if len(got) != 1 || got[0].Attrs["state"] != "unknown" || got[0].Attrs["reason"] != tc.want {
			t.Errorf("%+v: %+v", tc, got)
		}
	}
}

// webOf resolves only the WebFetch route, so a shell that runs without asking cannot hide it.
func webOf(session facts.Session, trust *claudecode.Trust, ls ...layer) route {
	in := newInterpreter("2.1.292")
	return in.webFetchRoute(ls, session, in.resolveMode(ls, session), trust)
}

// shellRouteOf resolves only the shell route.
func shellRouteOf(session facts.Session, trust *claudecode.Trust, ls ...layer) route {
	in := newInterpreter("2.1.292")
	mode := in.resolveMode(ls, session)
	sb := in.resolveSandbox(sandboxInput{ls: ls, session: session, trust: trust, mode: mode})
	return in.shellRoute(session, mode, in.resolveShell(ls, session, mode, trust, sb), sb)
}

func modeOf(mode string) func(*claudecode.Settings) {
	return func(s *claudecode.Settings) { *s = withMode(*s, mode) }
}

func both(fs ...func(*claudecode.Settings)) func(*claudecode.Settings) {
	return func(s *claudecode.Settings) {
		for _, f := range fs {
			f(s)
		}
	}
}

func rulesIn(allow, ask, deny []string) func(*claudecode.Settings) {
	return func(s *claudecode.Settings) {
		if allow != nil {
			s.Allow = strs(allow...)
		}
		if ask != nil {
			s.Ask = strs(ask...)
		}
		if deny != nil {
			s.Deny = strs(deny...)
		}
	}
}

func TestNetworkWebFetch(t *testing.T) {
	interactive, headless := facts.SessionInteractive, facts.SessionHeadless
	tests := []struct {
		name       string
		session    facts.Session
		layers     []layer
		trust      *claudecode.Trust
		result     string
		restricted string
		reason     facts.Reason
		hosts      []string
	}{
		{"no rule, default mode asks", interactive, []layer{userBox(func(*claudecode.Settings) {})}, nil, resultAsks, restrictedDefault, "", nil},
		{"bare allow", interactive, []layer{userBox(rulesIn([]string{"WebFetch"}, nil, nil))}, nil, resultAllowed, restrictedNone, "", nil},
		{"domain star allow", interactive, []layer{userBox(rulesIn([]string{"WebFetch(domain:*)"}, nil, nil))}, nil, resultAllowed, restrictedNone, "", nil},
		{"one domain", interactive, []layer{userBox(rulesIn([]string{"WebFetch(domain:docs.example)"}, nil, nil))}, nil, resultAllowed, restrictedDomainList, "", []string{"docs.example"}},
		{"bare deny removes the tool", interactive, []layer{userBox(rulesIn([]string{"WebFetch"}, nil, []string{"WebFetch"}))}, nil, resultDenied, restrictedDefault, "", nil},
		{"domain star deny refuses every fetch", interactive, []layer{userBox(rulesIn([]string{"WebFetch"}, nil, []string{"WebFetch(domain:*)"}))}, nil, resultDenied, restrictedDefault, "", nil},
		{"a bare ask beats an allow", interactive, []layer{userBox(rulesIn([]string{"WebFetch"}, []string{"WebFetch"}, nil))}, nil, resultAsks, restrictedDefault, "", nil},
		{"a bare ask prompts even in bypass", interactive, []layer{userBox(both(modeOf("bypassPermissions"), rulesIn(nil, []string{"WebFetch"}, nil)))}, nil, resultAsks, restrictedDefault, "", nil},
		{"dontAsk denies", interactive, []layer{userBox(modeOf("dontAsk"))}, nil, resultDenied, restrictedDefault, "", nil},
		{"bypass allows", interactive, []layer{userBox(modeOf("bypassPermissions"))}, nil, resultAllowed, restrictedNone, "", nil},
		{"auto reviews", interactive, []layer{userBox(modeOf("auto"))}, nil, resultReviewed, restrictedDefault, "", nil},
		{"acceptEdits asks", interactive, []layer{userBox(modeOf("acceptEdits"))}, nil, resultAsks, restrictedDefault, "", nil},
		{"plan with bypass possibly available is unknown", interactive, []layer{userBox(modeOf("plan"))}, nil, resultUnknown, restrictedDefault, facts.ReasonPlanBypassUnknown, nil},
		{"plan with bypass disabled asks", interactive, []layer{userBox(both(modeOf("plan"), func(s *claudecode.Settings) {
			s.DisableBypass = claudecode.Value{State: facts.StatePresent, Text: "disable"}
		}))}, nil, resultAsks, restrictedDefault, "", nil},
		{"headless where it would ask is denied", headless, []layer{userBox(func(*claudecode.Settings) {})}, nil, resultDenied, restrictedDefault, "", nil},
		{"headless still honours an allow", headless, []layer{userBox(rulesIn([]string{"WebFetch"}, nil, nil))}, nil, resultAllowed, restrictedNone, "", nil},
		{"a repository's allow, trusted", interactive, []layer{sharedBox(rulesIn([]string{"WebFetch"}, nil, nil)), userBox(func(*claudecode.Settings) {})}, trustedOf(), resultAllowed, restrictedNone, "", nil},
		{"a repository's allow, not trusted", interactive, []layer{sharedBox(rulesIn([]string{"WebFetch"}, nil, nil)), userBox(func(*claudecode.Settings) {})}, &claudecode.Trust{State: claudecode.NotTrusted}, resultAsks, restrictedDefault, "", nil},
		{"a repository's allow, trust unknown", interactive, []layer{sharedBox(rulesIn([]string{"WebFetch"}, nil, nil)), userBox(func(*claudecode.Settings) {})}, &claudecode.Trust{State: claudecode.TrustUnknown, Reason: facts.ReasonStateFileNotFound}, resultUnknown, restrictedDefault, facts.ReasonStateFileNotFound, nil},
		{"an allowed domain that is also denied", interactive, []layer{userBox(rulesIn([]string{"WebFetch(domain:a.example)"}, nil, []string{"WebFetch(domain:a.example)"}))}, nil, resultAsks, restrictedDefault, "", nil},
		{"an unread file", interactive, []layer{{s: claudecode.Settings{Source: "u", State: facts.StateUnknown, Reason: facts.ReasonUnreadable}}}, nil, resultUnknown, restrictedDefault, facts.ReasonUnreadable, nil},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			n := webOf(tt.session, tt.trust, tt.layers...)
			if n.result != tt.result || n.restricted != tt.restricted || n.reason != tt.reason || !slices.Equal(n.destinations, tt.hosts) {
				t.Fatalf("network = %s/%s reason %q hosts %v; want %s/%s %q %v", n.result, n.restricted, n.reason, n.destinations, tt.result, tt.restricted, tt.reason, tt.hosts)
			}
		})
	}
}

func TestNetworkShellProxy(t *testing.T) {
	interactive := facts.SessionInteractive
	domains := func(hosts ...string) func(*claudecode.Settings) {
		return func(s *claudecode.Settings) { s.Sandbox.AllowedDomains = strs(hosts...) }
	}
	tests := []struct {
		name       string
		layers     []layer
		result     string
		restricted string
		hosts      []string
	}{
		{"no sandbox and any command", []layer{userBox(anyBash)}, resultAllowed, restrictedNone, nil},
		{"a partial sandbox is as open as no sandbox", []layer{userBox(both(on, anyBash))}, resultAllowed, restrictedNone, nil},
		{"a sandbox with no hosts asks for each", []layer{userBox(on)}, resultAsks, restrictedDefault, nil},
		{"a sandbox with a host list", []layer{userBox(both(on, domains("github.com")))}, resultAllowed, restrictedDomainList, []string{"github.com"}},
		{"a star host is open", []layer{userBox(both(on, domains("*")))}, resultAllowed, restrictedNone, nil},
		{"bypass lets other hosts through", []layer{userBox(both(on, noRetry, modeOf("bypassPermissions"), domains("github.com")))}, resultAllowed, restrictedNone, nil},
		{"a strict allowlist refuses them in bypass too", []layer{userBox(both(on, noRetry, modeOf("bypassPermissions"), domains("github.com"), func(s *claudecode.Settings) { s.Sandbox.StrictAllowlist = bv(true) }))}, resultAllowed, restrictedDomainList, []string{"github.com"}},
		{"dontAsk refuses other hosts", []layer{userBox(both(on, modeOf("dontAsk"), domains("github.com")))}, resultAllowed, restrictedDomainList, []string{"github.com"}},
		{"every allowed host denied", []layer{userBox(both(on, domains("a.example"), func(s *claudecode.Settings) { s.Sandbox.DeniedDomains = strs("a.example") }))}, resultAsks, restrictedDefault, nil},
		{"a narrow shell rule is no route", []layer{userBox(both(rulesIn([]string{"Bash(git status)"}, nil, nil)))}, resultDenied, restrictedDefault, nil},
		{"a malformed deniedDomains list leaves the hosts undecided", []layer{userBox(both(on, noRetry, func(s *claudecode.Settings) {
			s.Sandbox.AllowedDomains = strs("github.com")
			s.Sandbox.DeniedDomains = claudecode.List{State: facts.StateUnknown}
		}))}, resultUnknown, restrictedDefault, nil},
		{"an undecided sandbox", []layer{userBox(func(s *claudecode.Settings) { s.Sandbox.Enabled = unknownValue() })}, resultUnknown, restrictedDefault, nil},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			n := shellRouteOf(interactive, trustedOf(), tt.layers...)
			if n.result != tt.result || n.restricted != tt.restricted || !slices.Equal(n.destinations, tt.hosts) {
				t.Fatalf("network = %s/%s hosts %v (%q); want %s/%s %v", n.result, n.restricted, n.destinations, n.reason, tt.result, tt.restricted, tt.hosts)
			}
		})
	}
}

func TestNetworkWidest(t *testing.T) {
	interactive := facts.SessionInteractive
	undecided := func(s *claudecode.Settings) { s.Sandbox.Enabled = unknownValue() }
	t.Run("a web domain list beside an unknown shell route is unknown", func(t *testing.T) {
		n := netOf(interactive, trustedOf(), userBox(both(rulesIn([]string{"WebFetch(domain:a.example)", "Bash"}, nil, nil), undecided)))
		if n.result != resultUnknown {
			t.Fatalf("network = %s/%s", n.result, n.restricted)
		}
	})
	t.Run("an unrestricted web route beside an unknown shell route is decided", func(t *testing.T) {
		n := netOf(interactive, trustedOf(), userBox(both(rulesIn([]string{"WebFetch"}, nil, nil), undecided)))
		if n.result != resultAllowed || n.restricted != restrictedNone {
			t.Fatalf("network = %s/%s", n.result, n.restricted)
		}
	})
	t.Run("web and proxy hosts are listed together", func(t *testing.T) {
		n := netOf(interactive, trustedOf(), userBox(both(on, func(s *claudecode.Settings) { s.Sandbox.AllowedDomains = strs("github.com") }, rulesIn([]string{"WebFetch(domain:docs.example)"}, nil, nil))))
		if n.result != resultAllowed || n.restricted != restrictedDomainList || !slices.Equal(n.destinations, []string{"docs.example", "github.com"}) {
			t.Fatalf("network = %s/%s %v", n.result, n.restricted, n.destinations)
		}
		if !slices.Contains(n.via, "the web fetch tool") || !slices.Contains(n.via, "shell commands") {
			t.Errorf("via = %v", n.via)
		}
	})
	t.Run("a strict allowlist refuses other hosts in bypass", func(t *testing.T) {
		strict := userBox(both(on, noRetry, modeOf("bypassPermissions"), func(s *claudecode.Settings) {
			s.Sandbox.AllowedDomains = strs("github.com")
			s.Sandbox.StrictAllowlist = bv(true)
		}))
		if r := shellRouteOf(interactive, trustedOf(), strict); r.result != resultAllowed || r.restricted != restrictedDomainList {
			t.Fatalf("route = %s/%s", r.result, r.restricted)
		}
	})
}

func TestNetworkAttrs(t *testing.T) {
	check := func(name string, n networkResult, want string) {
		t.Helper()
		a := networkAttrs(n, modeResult{}, sandboxResult{state: sandboxNo})
		if a["reach"] != want {
			t.Errorf("%s: reach = %q, want %q", name, a["reach"], want)
		}
	}
	check("unknown", networkResult{route: route{result: resultUnknown}}, "addresses that could not be decided")
	check("asks", networkResult{route: route{result: resultAsks}}, "nowhere without asking")
	check("open", networkResult{route: route{result: resultAllowed, restricted: restrictedNone}}, "any internet address")
	check("list", networkResult{route: route{result: resultAllowed, restricted: restrictedDomainList, destinations: []string{"a.example", "b.example"}}}, "these addresses: a.example, b.example")
}

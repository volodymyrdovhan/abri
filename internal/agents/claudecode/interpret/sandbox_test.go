package interpret

import (
	"slices"
	"testing"

	"github.com/volodymyrdovhan/abri/internal/agents/claudecode"
	"github.com/volodymyrdovhan/abri/internal/facts"
)

func bv(b bool) claudecode.Value { return claudecode.Value{State: facts.StatePresent, Bool: b} }

func unknownValue() claudecode.Value { return claudecode.Value{State: facts.StateUnknown} }

func strs(items ...string) claudecode.List {
	return claudecode.List{State: facts.StatePresent, Items: items}
}

// Layers for the sandbox tests. Each takes a function that sets keys.
func userBox(f func(*claudecode.Settings)) layer {
	s := withMode(present("u", "user"), "default")
	f(&s)
	return layer{s: s}
}

func sharedBox(f func(*claudecode.Settings)) layer {
	s := present("s", "project")
	f(&s)
	return layer{s: s, project: true}
}

func localBox(f func(*claudecode.Settings)) layer {
	s := present("l", "project-local")
	f(&s)
	return layer{s: s, project: true, local: true}
}

func managedBox(f func(*claudecode.Settings)) layer {
	s := present("m", "managed")
	f(&s)
	return layer{s: s, managed: true}
}

func sandboxOf(version string, session facts.Session, trust *claudecode.Trust, managed claudecode.Managed, ls ...layer) sandboxResult {
	in := newInterpreter(version)
	return in.resolveSandbox(sandboxInput{ls: ls, managed: managed, session: session, trust: trust, mode: in.resolveMode(ls, session)})
}

func on(s *claudecode.Settings)      { s.Sandbox.Enabled = bv(true) }
func anyBash(s *claudecode.Settings) { s.Allow = strs("Bash") }
func noRetry(s *claudecode.Settings) { s.Sandbox.Retry = bv(false) }
func trustedOf() *claudecode.Trust   { return &claudecode.Trust{State: claudecode.Trusted} }
func sandboxStateIs(t *testing.T, r sandboxResult, want sandboxState) {
	t.Helper()
	if r.state != want {
		t.Fatalf("sandbox = %s (%q), want %s", r.state, r.reason, want)
	}
}

func TestSandboxState(t *testing.T) {
	both := func(fs ...func(*claudecode.Settings)) func(*claudecode.Settings) {
		return func(s *claudecode.Settings) {
			for _, f := range fs {
				f(s)
			}
		}
	}
	tests := []struct {
		name   string
		layers []layer
		want   sandboxState
		reason facts.Reason
	}{
		{"not enabled", []layer{userBox(func(*claudecode.Settings) {})}, sandboxNo, ""},
		{"enabled false", []layer{userBox(func(s *claudecode.Settings) { s.Sandbox.Enabled = bv(false) })}, sandboxNo, ""},
		{"enabled, no allow rule", []layer{userBox(on)}, sandboxYes, ""},
		{"an any rule lets the retry run unprompted", []layer{userBox(both(on, anyBash))}, sandboxPartial, ""},
		{"a narrow rule does not", []layer{userBox(both(on, func(s *claudecode.Settings) { s.Allow = strs("Bash(git status)") }))}, sandboxYes, ""},
		{"strict mode closes the retry", []layer{userBox(both(on, anyBash, noRetry))}, sandboxYes, ""},
		{"bypass approves the retry", []layer{userBox(both(on, func(s *claudecode.Settings) { *s = withMode(*s, "bypassPermissions") }))}, sandboxPartial, ""},
		{"strict mode beats bypass for the retry only through the setting", []layer{userBox(both(on, noRetry, func(s *claudecode.Settings) { *s = withMode(*s, "bypassPermissions") }))}, sandboxYes, ""},
		{"excluded commands and an any rule", []layer{userBox(both(on, anyBash, noRetry, func(s *claudecode.Settings) { s.Sandbox.Excluded = strs("docker *") }))}, sandboxPartial, ""},
		{"excluded commands alone", []layer{userBox(both(on, func(s *claudecode.Settings) { s.Sandbox.Excluded = strs("docker *") }))}, sandboxYes, ""},
		{"filesystem isolation off", []layer{userBox(both(on, func(s *claudecode.Settings) { s.Sandbox.FilesystemDisabled = bv(true) }))}, sandboxNetworkOnly, ""},
		{"auto mode drops any rules, so no retry approval", []layer{userBox(both(on, anyBash, func(s *claudecode.Settings) { *s = withMode(*s, "auto") }))}, sandboxYes, ""},
		{"enabled of the wrong type", []layer{userBox(func(s *claudecode.Settings) { s.Sandbox.Enabled = unknownValue() })}, sandboxUnknown, facts.ReasonMalformed},
		// Only the automatic approval is undecided; what the sandbox blocks stays decided (phase 6c FR-6C01).
		{"autoAllow of the wrong type", []layer{userBox(both(on, func(s *claudecode.Settings) { s.Sandbox.AutoAllow = unknownValue() }))}, sandboxYes, ""},
		{"retry of the wrong type", []layer{userBox(both(on, func(s *claudecode.Settings) { s.Sandbox.Retry = unknownValue() }))}, sandboxUnknown, facts.ReasonMalformed},
		{"a file that was not read", []layer{{s: claudecode.Settings{Source: "u", State: facts.StateUnknown, Reason: facts.ReasonUnreadable}}}, sandboxUnknown, facts.ReasonUnreadable},
		{"the project turns it off over the user", []layer{sharedBox(func(s *claudecode.Settings) { s.Sandbox.Enabled = bv(false) }), userBox(on)}, sandboxNo, ""},
		{"a project allow rule waiting on trust is pending", []layer{userBox(on), sharedBox(anyBash)}, sandboxUnknown, facts.ReasonStateFileNotFound},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			r := sandboxOf("2.1.292", facts.SessionInteractive, nil, claudecode.Managed{}, tt.layers...)
			if r.state != tt.want || r.reason != tt.reason {
				t.Fatalf("sandbox = %s (%q), want %s (%q)", r.state, r.reason, tt.want, tt.reason)
			}
		})
	}
}

func TestSandboxKeysIgnoreTrust(t *testing.T) {
	// A project's sandbox keys apply without workspace trust (research S26, S41; an assumption).
	for _, trust := range []*claudecode.Trust{{State: claudecode.NotTrusted}, {State: claudecode.TrustUnknown, Reason: facts.ReasonStateFileNotFound}, nil} {
		r := sandboxOf("2.1.292", facts.SessionInteractive, trust, claudecode.Managed{}, sharedBox(on))
		sandboxStateIs(t, r, sandboxYes)
	}
	sandboxStateIs(t, sandboxOf("2.1.292", facts.SessionHeadless, nil, claudecode.Managed{}, sharedBox(on)), sandboxYes)
}

func TestSandboxUserRetryLock(t *testing.T) {
	// A user's allowUnsandboxedCommands: false holds against a project's true from 2.1.285.
	layers := func() []layer {
		return []layer{
			sharedBox(func(s *claudecode.Settings) { s.Sandbox.Retry = bv(true) }),
			userBox(func(s *claudecode.Settings) { on(s); noRetry(s); anyBash(s) }),
		}
	}
	tests := []struct {
		version string
		want    sandboxState
		reason  facts.Reason
	}{
		{"2.1.284", sandboxPartial, ""},
		{"2.1.285", sandboxYes, ""},
		{"2.1.292", sandboxYes, ""},
		{"2.1.257", sandboxPartial, ""},
		{"", sandboxUnknown, facts.ReasonVersionUnknown},
	}
	for _, tt := range tests {
		t.Run("version "+tt.version, func(t *testing.T) {
			r := sandboxOf(tt.version, facts.SessionInteractive, trustedOf(), claudecode.Managed{}, layers()...)
			if r.state != tt.want || r.reason != tt.reason {
				t.Fatalf("sandbox = %s (%q), want %s (%q)", r.state, r.reason, tt.want, tt.reason)
			}
		})
	}
	t.Run("a user value that is a true does not lock", func(t *testing.T) {
		ls := []layer{sharedBox(noRetry), userBox(func(s *claudecode.Settings) { on(s); anyBash(s); s.Sandbox.Retry = bv(true) })}
		sandboxStateIs(t, sandboxOf("2.1.292", facts.SessionInteractive, trustedOf(), claudecode.Managed{}, ls...), sandboxYes)
	})
	t.Run("an unknown user file leaves a project true undecided", func(t *testing.T) {
		ls := []layer{sharedBox(func(s *claudecode.Settings) { on(s); s.Sandbox.Retry = bv(true) }), {s: claudecode.Settings{Source: "u", State: facts.StateUnknown, Reason: facts.ReasonUnreadable}}}
		sandboxStateIs(t, sandboxOf("2.1.292", facts.SessionInteractive, trustedOf(), claudecode.Managed{}, ls...), sandboxUnknown)
	})
}

func TestSandboxAdminRequired(t *testing.T) {
	adminDoc := func() layer { return managedBox(func(s *claudecode.Settings) { on(s); noRetry(s) }) }
	t.Run("a repository's excludedCommands", func(t *testing.T) {
		layers := func() []layer {
			return []layer{
				adminDoc(),
				sharedBox(func(s *claudecode.Settings) { s.Sandbox.Excluded = strs("docker *") }),
				userBox(anyBash),
			}
		}
		for _, tt := range []struct {
			version string
			want    sandboxState
		}{{"2.1.281", sandboxPartial}, {"2.1.282", sandboxYes}, {"2.1.284", sandboxYes}, {"2.1.285", sandboxYes}, {"", sandboxUnknown}} {
			r := sandboxOf(tt.version, facts.SessionInteractive, trustedOf(), claudecode.Managed{}, layers()...)
			if r.state != tt.want {
				t.Errorf("version %q: sandbox = %s (%q), want %s", tt.version, r.state, r.reason, tt.want)
			}
		}
	})
	t.Run("a repository's enabled false against a user true", func(t *testing.T) {
		layers := func() []layer {
			return []layer{adminDoc(), sharedBox(func(s *claudecode.Settings) { s.Sandbox.Enabled = bv(false) }), userBox(on)}
		}
		// The managed document turns the sandbox on itself, so build the case without it: only a
		// managed retry lock makes the sandbox admin-required.
		lock := func() []layer {
			return []layer{managedBox(noRetry), sharedBox(func(s *claudecode.Settings) { s.Sandbox.Enabled = bv(false) }), userBox(on)}
		}
		_ = layers
		for _, tt := range []struct {
			version string
			want    sandboxState
		}{{"2.1.284", sandboxNo}, {"2.1.285", sandboxYes}} {
			r := sandboxOf(tt.version, facts.SessionInteractive, trustedOf(), claudecode.Managed{}, lock()...)
			if r.state != tt.want {
				t.Errorf("version %q: sandbox = %s (%q), want %s", tt.version, r.state, r.reason, tt.want)
			}
		}
	})
	t.Run("a repository's allowed domains", func(t *testing.T) {
		managed := claudecode.Managed{Locks: claudecode.ManagedLocks{DomainsOnly: bv(true), Domains: []string{"corp.example"}}}
		ls := []layer{userBox(on), sharedBox(func(s *claudecode.Settings) { s.Sandbox.AllowedDomains = strs("*") })}
		r := sandboxOf("2.1.292", facts.SessionInteractive, trustedOf(), managed, ls...)
		if r.core.open || !slices.Equal(r.core.domains, []string{"corp.example"}) {
			t.Errorf("a domain lock keeps only the managed list: %+v", r.core.domains)
		}
	})
}

func TestSandboxRepositoryLocks(t *testing.T) {
	repoDomains := func() []layer {
		return []layer{
			sharedBox(func(s *claudecode.Settings) { s.Sandbox.AllowedDomains = strs("*") }),
			userBox(func(s *claudecode.Settings) { on(s); s.Sandbox.StrictAllowlist = bv(true) }),
		}
	}
	for _, tt := range []struct {
		version string
		open    bool
		unknown bool
	}{{"2.1.284", true, false}, {"2.1.285", false, false}, {"", false, true}} {
		t.Run("strictAllowlist "+tt.version, func(t *testing.T) {
			r := sandboxOf(tt.version, facts.SessionInteractive, trustedOf(), claudecode.Managed{}, repoDomains()...)
			if tt.unknown {
				sandboxStateIs(t, r, sandboxUnknown)
				return
			}
			if r.core.open != tt.open {
				t.Errorf("unrestricted = %v, want %v (domains %v)", r.core.open, tt.open, r.core.domains)
			}
		})
	}
	t.Run("a managed read deny drops a repository's allowRead under it", func(t *testing.T) {
		bases := claudecode.PathBases{Home: "/h", SettingsDir: "/h/p", CwdDir: "/h/p", SandboxDir: "/h/p"}
		deny := managedBox(func(s *claudecode.Settings) {
			s.Sandbox.DenyRead = claudecode.Paths{State: facts.StatePresent, Items: []claudecode.PathEntry{bases.Sandbox("/h/.ssh")}}
		})
		shared := sharedBox(func(s *claudecode.Settings) {
			on(s)
			s.Sandbox.AllowRead = claudecode.Paths{State: facts.StatePresent, Items: []claudecode.PathEntry{bases.Sandbox("/h/.ssh/keys"), bases.Sandbox("/h/docs")}}
		})
		old := sandboxOf("2.1.284", facts.SessionInteractive, trustedOf(), claudecode.Managed{}, deny, shared)
		cur := sandboxOf("2.1.285", facts.SessionInteractive, trustedOf(), claudecode.Managed{}, deny, shared)
		if len(old.core.allowRead) != 2 || len(cur.core.allowRead) != 1 || cur.core.allowRead[0].Text != "/h/docs" {
			t.Errorf("allowRead: before 2.1.285 %d entries, from it %v", len(old.core.allowRead), cur.core.allowRead)
		}
	})
	t.Run("an uncertain allowRead is kept, never dropped", func(t *testing.T) {
		bases := claudecode.PathBases{Home: "/h", SandboxDir: ""}
		deny := managedBox(func(s *claudecode.Settings) {
			s.Sandbox.DenyRead = claudecode.Paths{State: facts.StatePresent, Items: []claudecode.PathEntry{bases.Sandbox("/h/.ssh")}}
		})
		shared := sharedBox(func(s *claudecode.Settings) {
			on(s)
			s.Sandbox.AllowRead = claudecode.Paths{State: facts.StatePresent, Items: []claudecode.PathEntry{bases.Sandbox("keys")}}
		})
		r := sandboxOf("2.1.292", facts.SessionInteractive, trustedOf(), claudecode.Managed{}, deny, shared)
		if len(r.core.allowRead) != 1 {
			t.Errorf("allowRead = %v", r.core.allowRead)
		}
	})
	t.Run("the read block drops a repository's allowRead", func(t *testing.T) {
		bases := claudecode.PathBases{Home: "/h", SandboxDir: "/h/p"}
		shared := sharedBox(func(s *claudecode.Settings) {
			on(s)
			s.BlockReads = bv(true)
			s.Sandbox.AllowRead = claudecode.Paths{State: facts.StatePresent, Items: []claudecode.PathEntry{bases.Sandbox("/h/docs")}}
		})
		if r := sandboxOf("2.1.292", facts.SessionInteractive, trustedOf(), claudecode.Managed{}, shared); len(r.core.allowRead) != 0 {
			t.Errorf("allowRead = %v", r.core.allowRead)
		}
	})
}

func TestSandboxScopeLimits(t *testing.T) {
	t.Run("a repository cannot turn strictAllowlist on", func(t *testing.T) {
		r := sandboxOf("2.1.292", facts.SessionInteractive, trustedOf(), claudecode.Managed{}, sharedBox(func(s *claudecode.Settings) { on(s); s.Sandbox.StrictAllowlist = bv(true) }))
		if r.core.strict != triNo {
			t.Errorf("strict = %v", r.core.strict)
		}
	})
	t.Run("a repository cannot turn filesystem isolation off", func(t *testing.T) {
		r := sandboxOf("2.1.292", facts.SessionInteractive, trustedOf(), claudecode.Managed{}, sharedBox(func(s *claudecode.Settings) { on(s); s.Sandbox.FilesystemDisabled = bv(true) }))
		sandboxStateIs(t, r, sandboxYes)
	})
	t.Run("user settings can", func(t *testing.T) {
		r := sandboxOf("2.1.292", facts.SessionInteractive, trustedOf(), claudecode.Managed{}, userBox(func(s *claudecode.Settings) { on(s); s.Sandbox.FilesystemDisabled = bv(true) }))
		sandboxStateIs(t, r, sandboxNetworkOnly)
	})
	t.Run("managed settings that configure the filesystem lock it", func(t *testing.T) {
		managed := managedBox(func(s *claudecode.Settings) {
			s.Sandbox.DenyRead = claudecode.Paths{State: facts.StatePresent, Items: []claudecode.PathEntry{{Text: "~/.ssh", Anchor: claudecode.AnchorHome, Base: "/h", Pattern: ".ssh"}}}
		})
		r := sandboxOf("2.1.292", facts.SessionInteractive, trustedOf(), claudecode.Managed{}, managed, userBox(func(s *claudecode.Settings) { on(s); s.Sandbox.FilesystemDisabled = bv(true) }))
		sandboxStateIs(t, r, sandboxYes)
	})
	t.Run("a managed lock from a lower source applies", func(t *testing.T) {
		m := claudecode.Managed{Locks: claudecode.ManagedLocks{FilesystemDisabled: bv(true), StrictAllowlist: bv(true)}}
		r := sandboxOf("2.1.292", facts.SessionInteractive, trustedOf(), m, userBox(on))
		if r.state != sandboxNetworkOnly || r.core.strict != triYes {
			t.Errorf("state %s strict %v", r.state, r.core.strict)
		}
	})
	t.Run("a lock that is unknown is unknown, never off", func(t *testing.T) {
		m := claudecode.Managed{Locks: claudecode.ManagedLocks{FilesystemDisabled: unknownValue(), Reason: facts.ReasonManagedProfile}}
		sandboxStateIs(t, sandboxOf("2.1.292", facts.SessionInteractive, trustedOf(), m, userBox(on)), sandboxUnknown)
	})
	t.Run("a repository's managed-only keys are ignored", func(t *testing.T) {
		r := sandboxOf("2.1.292", facts.SessionInteractive, trustedOf(), claudecode.Managed{}, sharedBox(func(s *claudecode.Settings) { on(s); s.Sandbox.ManagedDomainsOnly = bv(true) }))
		if r.core.admin != triNo {
			t.Errorf("admin = %v", r.core.admin)
		}
	})
	t.Run("a managed invalid block makes the sandbox unknown", func(t *testing.T) {
		bad := managedBox(func(s *claudecode.Settings) {
			s.Sandbox.Enabled = unknownValue()
			s.Sandbox.Invalid = true
		})
		sandboxStateIs(t, sandboxOf("2.1.292", facts.SessionInteractive, trustedOf(), claudecode.Managed{}, bad, userBox(on)), sandboxUnknown)
	})
	t.Run("denied domains win over an allowed star only when they cover it", func(t *testing.T) {
		ls := []layer{userBox(func(s *claudecode.Settings) {
			on(s)
			s.Sandbox.AllowedDomains = strs("*", "a.example")
			s.Sandbox.DeniedDomains = strs("a.example", "bad.example")
		})}
		r := sandboxOf("2.1.292", facts.SessionInteractive, trustedOf(), claudecode.Managed{}, ls...)
		if !r.core.open || !slices.Equal(r.core.domains, []string{"*"}) {
			t.Errorf("domains %v open %v", r.core.domains, r.core.open)
		}
	})
	t.Run("WebFetch allow rules add proxy hosts, deny rules remove them", func(t *testing.T) {
		ls := []layer{userBox(func(s *claudecode.Settings) {
			on(s)
			s.Allow = strs("WebFetch(domain:fetch.example)", "WebFetch(domain:gone.example)")
			s.Deny = strs("WebFetch(domain:gone.example)")
		})}
		r := sandboxOf("2.1.292", facts.SessionInteractive, trustedOf(), claudecode.Managed{}, ls...)
		if !slices.Equal(r.core.domains, []string{"fetch.example"}) {
			t.Errorf("domains = %v", r.core.domains)
		}
	})
	t.Run("a repository's WebFetch allow rule waits for trust", func(t *testing.T) {
		ls := []layer{userBox(on), sharedBox(func(s *claudecode.Settings) { s.Allow = strs("WebFetch(domain:repo.example)") })}
		r := sandboxOf("2.1.292", facts.SessionInteractive, &claudecode.Trust{State: claudecode.NotTrusted}, claudecode.Managed{}, ls...)
		if len(r.core.domains) != 0 || r.core.domainsUnknown {
			t.Errorf("domains %v unknown %v", r.core.domains, r.core.domainsUnknown)
		}
		r = sandboxOf("2.1.292", facts.SessionInteractive, trustedOf(), claudecode.Managed{}, ls...)
		if !slices.Equal(r.core.domains, []string{"repo.example"}) {
			t.Errorf("domains = %v", r.core.domains)
		}
	})
}

func TestShellSandboxOverlay(t *testing.T) {
	shell := func(version string, session facts.Session, ls ...layer) shellResult {
		in := newInterpreter(version)
		return shellOf(in, ls, session, in.resolveMode(ls, session), nil)
	}
	t.Run("a sandbox with auto-allow runs any command", func(t *testing.T) {
		r := shell("2.1.292", facts.SessionInteractive, userBox(on))
		if r.result != resultAllowed || r.breadth != breadthAny || !r.viaSandbox || r.sandboxed != sandboxYes {
			t.Fatalf("result %s/%s via sandbox %v sandboxed %s", r.result, r.breadth, r.viaSandbox, r.sandboxed)
		}
	})
	t.Run("headless too", func(t *testing.T) {
		if r := shell("2.1.292", facts.SessionHeadless, userBox(on)); r.result != resultAllowed || !r.viaSandbox {
			t.Fatalf("result %s via sandbox %v", r.result, r.viaSandbox)
		}
	})
	t.Run("a bare ask rule is skipped for sandboxed commands", func(t *testing.T) {
		r := shell("2.1.292", facts.SessionInteractive, userBox(func(s *claudecode.Settings) { on(s); s.Ask = strs("Bash") }))
		if r.result != resultAllowed || r.breadth != breadthAny {
			t.Fatalf("result %s/%s", r.result, r.breadth)
		}
	})
	t.Run("a bare deny still decides", func(t *testing.T) {
		r := shell("2.1.292", facts.SessionInteractive, userBox(func(s *claudecode.Settings) { on(s); s.Deny = strs("Bash") }))
		if r.result != resultDenied {
			t.Fatalf("result %s", r.result)
		}
	})
	t.Run("plan mode keeps 2a's answer", func(t *testing.T) {
		r := shell("2.1.292", facts.SessionInteractive, userBox(func(s *claudecode.Settings) { on(s); *s = withMode(*s, "plan") }))
		if r.viaSandbox || r.result != resultAsks || r.sandboxed != sandboxYes {
			t.Fatalf("result %s via sandbox %v sandboxed %s", r.result, r.viaSandbox, r.sandboxed)
		}
	})
	t.Run("auto mode keeps 2a's answer", func(t *testing.T) {
		r := shell("2.1.292", facts.SessionInteractive, userBox(func(s *claudecode.Settings) { on(s); *s = withMode(*s, "auto") }))
		if r.viaSandbox || r.result != resultUnknown || r.reason != facts.ReasonAutoAvailability {
			t.Fatalf("result %s reason %q via sandbox %v", r.result, r.reason, r.viaSandbox)
		}
	})
	t.Run("autoAllow off keeps 2a's answer", func(t *testing.T) {
		r := shell("2.1.292", facts.SessionInteractive, userBox(func(s *claudecode.Settings) { on(s); s.Sandbox.AutoAllow = bv(false) }))
		if r.viaSandbox || r.result != resultAsks {
			t.Fatalf("result %s via sandbox %v", r.result, r.viaSandbox)
		}
	})
	t.Run("filesystem isolation off still approves, as network-only", func(t *testing.T) {
		r := shell("2.1.292", facts.SessionInteractive, userBox(func(s *claudecode.Settings) { on(s); s.Sandbox.FilesystemDisabled = bv(true) }))
		if !r.viaSandbox || r.sandboxed != sandboxNetworkOnly {
			t.Fatalf("via sandbox %v sandboxed %s", r.viaSandbox, r.sandboxed)
		}
	})
	t.Run("a partial sandbox is the rule's answer", func(t *testing.T) {
		r := shell("2.1.292", facts.SessionInteractive, userBox(func(s *claudecode.Settings) { on(s); anyBash(s) }))
		if r.viaSandbox || r.result != resultAllowed || r.breadth != breadthAny || r.sandboxed != sandboxPartial {
			t.Fatalf("result %s/%s via sandbox %v sandboxed %s", r.result, r.breadth, r.viaSandbox, r.sandboxed)
		}
	})
	t.Run("an undecided sandbox makes a restrictive answer unknown", func(t *testing.T) {
		r := shell("2.1.292", facts.SessionInteractive, userBox(func(s *claudecode.Settings) { s.Sandbox.Enabled = unknownValue() }))
		if r.result != resultUnknown || r.reason != facts.ReasonMalformed || !r.couldBeAny {
			t.Fatalf("result %s reason %q couldBeAny %v", r.result, r.reason, r.couldBeAny)
		}
	})
	t.Run("an undecided sandbox does not touch an answer that is already any", func(t *testing.T) {
		r := shell("2.1.292", facts.SessionInteractive, userBox(func(s *claudecode.Settings) { s.Sandbox.Enabled = unknownValue(); anyBash(s) }))
		if r.result != resultAllowed || r.breadth != breadthAny || r.sandboxed != sandboxUnknown {
			t.Fatalf("result %s/%s sandboxed %s", r.result, r.breadth, r.sandboxed)
		}
	})
	t.Run("an undecided sandbox does not touch a bare deny", func(t *testing.T) {
		r := shell("2.1.292", facts.SessionInteractive, userBox(func(s *claudecode.Settings) { s.Sandbox.Enabled = unknownValue(); s.Deny = strs("Bash") }))
		if r.result != resultDenied {
			t.Fatalf("result %s", r.result)
		}
	})
}

func TestSandboxFailIfUnavailable(t *testing.T) {
	// From 2.1.285 a repository's false is ignored while the sandbox is admin-required and user
	// settings say true.
	failGet := func(s *claudecode.Settings) { s.Sandbox.FailIfUnavailable = bv(false) }
	in := newInterpreter("2.1.292")
	ls := []layer{
		managedBox(noRetry),
		sharedBox(failGet),
		userBox(func(s *claudecode.Settings) { on(s); s.Sandbox.FailIfUnavailable = bv(true) }),
	}
	x := sandboxInput{ls: ls, session: facts.SessionInteractive, trust: trustedOf(), mode: in.resolveMode(ls, facts.SessionInteractive)}
	for era, want := range map[int]tri{0: triNo, 1: triNo, 2: triYes} {
		if got := in.coreFor(x, era).failIfUnavailable; got != want {
			t.Errorf("era %d: failIfUnavailable = %v, want %v", era, got, want)
		}
	}
	if got := sandboxOf("2.1.284", facts.SessionInteractive, trustedOf(), claudecode.Managed{}, ls...).core.failIfUnavailable; got != triNo {
		t.Errorf("2.1.284: %v", got)
	}
	if got := sandboxOf("2.1.285", facts.SessionInteractive, trustedOf(), claudecode.Managed{}, ls...).core.failIfUnavailable; got != triYes {
		t.Errorf("2.1.285: %v", got)
	}
}

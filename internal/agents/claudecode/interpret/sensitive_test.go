package interpret

import (
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/volodymyrdovhan/abri/internal/agents/claudecode"
	"github.com/volodymyrdovhan/abri/internal/facts"
)

func sshKey() claudecode.Sensitive {
	return claudecode.Sensitive{
		Category: "ssh", Label: "SSH private keys", Path: "~/.ssh/id_ed25519", Abs: "/h/.ssh/id_ed25519",
		State: facts.StatePresent, Readable: "yes", Source: "loc-ssh",
	}
}

func dotenv() claudecode.Sensitive {
	return claudecode.Sensitive{
		Category: "dotenv", Label: "environment files", Path: "~/p/.env", Abs: "/h/p/.env",
		State: facts.StatePresent, Readable: "yes", Source: "loc-env",
	}
}

func inputOf(project string, session facts.Session, trust *claudecode.Trust, locs []claudecode.Sensitive, managed claudecode.Managed, ls ...layer) sensitiveInput {
	in := newInterpreter("2.1.292")
	in.opt.FileReaders = []string{"cat", "head", "tail", "sed", "tee"}
	mode := in.resolveMode(ls, session)
	sb := in.resolveSandbox(sandboxInput{ls: ls, managed: managed, session: session, trust: trust, mode: mode})
	shell := in.resolveShell(ls, session, mode, trust, sb)
	fr := in.resolveFileRead(ls, session, mode, trust, shell, sb)
	return sensitiveInput{locations: locs, home: "/h", project: project, ls: ls, session: session, trust: trust, shell: shell, sb: sb, fr: fr, mode: mode}
}

func reachFor(loc claudecode.Sensitive, project string, ls ...layer) reachOf {
	in := newInterpreter("2.1.292")
	in.opt.FileReaders = []string{"cat", "head", "tail", "sed", "tee"}
	return in.reach(loc, inputOf(project, facts.SessionInteractive, trustedOf(), []claudecode.Sensitive{loc}, claudecode.Managed{}, ls...))
}

func TestSeparateSensitiveReachRoutes(t *testing.T) {
	loc := sshKey()
	x := inputOf("", facts.SessionInteractive, trustedOf(), []claudecode.Sensitive{loc}, claudecode.Managed{}, userBox(readRulesIn("Read(~/**)")))
	in := newInterpreter("2.1.292")
	cat := in.sensitiveFacts(x)[0]
	read, shell := in.sensitiveRouteReach(cat, x)
	if read.v != triYes || shell.v != triNo {
		t.Fatalf("read route %v, shell route %v", read.v, shell.v)
	}
}

func readDeny(s *claudecode.Settings, rules ...string) {
	s.Bases = reachBases
	s.Deny = strs(rules...)
}

func denyRead(entries ...string) func(*claudecode.Settings) {
	return func(s *claudecode.Settings) {
		s.Bases = reachBases
		p := claudecode.Paths{State: facts.StatePresent}
		for _, e := range entries {
			p.Items = append(p.Items, reachBases.Sandbox(e))
		}
		s.Sandbox.DenyRead = p
	}
}

func allowRead(entries ...string) func(*claudecode.Settings) {
	return func(s *claudecode.Settings) {
		s.Bases = reachBases
		p := claudecode.Paths{State: facts.StatePresent}
		for _, e := range entries {
			p.Items = append(p.Items, reachBases.Sandbox(e))
		}
		s.Sandbox.AllowRead = p
	}
}

func TestSensitiveReach(t *testing.T) {
	strict := both(on, noRetry)
	tests := []struct {
		name    string
		loc     claudecode.Sensitive
		project string
		layers  []layer
		want    tri
		route   string
	}{
		{"a shell of any breadth, no sandbox", sshKey(), "", []layer{userBox(anyBash)}, triYes, routeShell},
		{"a Read deny rule does not stop an unsandboxed shell", sshKey(), "", []layer{userBox(both(anyBash, func(s *claudecode.Settings) { readDeny(s, "Read(~/.ssh/**)") }))}, triYes, routeShell},
		{"a sandbox turns the Read deny rule into a read block", sshKey(), "", []layer{userBox(both(strict, anyBash, func(s *claudecode.Settings) { readDeny(s, "Read(~/.ssh/**)") }))}, triNo, ""},
		{"a sandbox without a read block reads credentials", sshKey(), "", []layer{userBox(strict)}, triYes, routeShell},
		{"denyRead blocks it", sshKey(), "", []layer{userBox(both(strict, denyRead("~/.ssh")))}, triNo, ""},
		{"a narrower allowRead reopens it", sshKey(), "", []layer{userBox(both(strict, denyRead("~/.ssh"), allowRead("~/.ssh/id_ed25519")))}, triYes, routeShell},
		{"a wildcard denyRead stays blocked inside allowRead", sshKey(), "", []layer{userBox(both(strict, denyRead("~/.ssh/*"), allowRead("~/.ssh/id_ed25519")))}, triNo, ""},
		{"a broader allowRead does not reopen it", sshKey(), "", []layer{userBox(both(strict, denyRead("~/.ssh"), allowRead("~/")))}, triNo, ""},
		{"filesystem isolation off voids denyRead", sshKey(), "", []layer{userBox(both(strict, denyRead("~/.ssh"), func(s *claudecode.Settings) { s.Sandbox.FilesystemDisabled = bv(true) }))}, triYes, routeShell},
		{"a credentials deny entry blocks it", sshKey(), "", []layer{userBox(both(strict, func(s *claudecode.Settings) {
			s.Bases = reachBases
			e := reachBases.Sandbox("~/.ssh")
			e.Mode = "deny"
			s.Sandbox.Credentials = claudecode.Paths{State: facts.StatePresent, Items: []claudecode.PathEntry{e}}
		}))}, triNo, ""},
		{"the read block covers the sandboxed shell", sshKey(), "/h/p", []layer{userBox(both(strict, blockOn))}, triNo, ""},
		{"the read block does not reach a project with a glob in its path", sshKey(), "/h/p[1]", []layer{userBox(both(strict, blockOn))}, triYes, routeShell},
		{"the read block is voided by filesystem.disabled", sshKey(), "/h/p", []layer{userBox(both(strict, blockOn, func(s *claudecode.Settings) { s.Sandbox.FilesystemDisabled = bv(true) }))}, triYes, routeShell},
		{"a partial sandbox under the read block is undecided", sshKey(), "/h/p", []layer{userBox(both(on, anyBash, blockOn))}, triUnknown, routeShell},
		{"the file tools read everything in bypass", sshKey(), "", []layer{userBox(modeOf("bypassPermissions"))}, triYes, routeFileTools},
		{"auto mode depends on whether it is available", sshKey(), "", []layer{userBox(modeOf("auto"))}, triUnknown, routeFileTools},
		{"default mode reaches nothing outside the project", sshKey(), "", []layer{userBox(func(*claudecode.Settings) {})}, triNo, ""},
		{"the home directory as an additional directory", sshKey(), "", []layer{userBox(dirsIn("~"))}, triYes, routeFileTools},
		{"a Read allow rule for the home directory", sshKey(), "", []layer{userBox(readRulesIn("Read(~/**)"))}, triYes, routeFileTools},
		{"a Read allow rule for the key itself", sshKey(), "", []layer{userBox(readRulesIn("Read(~/.ssh/id_*)"))}, triYes, routeFileTools},
		{"a Read deny rule beats the grant", sshKey(), "", []layer{userBox(both(readRulesIn("Read(~/**)"), func(s *claudecode.Settings) { s.Deny = strs("Read(~/.ssh/**)") }))}, triNo, ""},
		{"an uncertain Read allow rule is undecided", sshKey(), "", []layer{userBox(readRulesIn("Read(~/.ss[h/**)"))}, triUnknown, routeFileTools},
		{"an uncertain Read deny rule clears nothing", sshKey(), "", []layer{userBox(both(readRulesIn("Read(~/**)"), func(s *claudecode.Settings) { s.Deny = strs("Read(!~/.ssh/id_ed25519)") }))}, triYes, routeFileTools},
		{"a cat rule reads it", sshKey(), "", []layer{userBox(rulesIn([]string{"Bash(cat *)"}, nil, nil))}, triYes, routeFileReader},
		{"a Read deny rule covers cat", sshKey(), "", []layer{userBox(both(rulesIn([]string{"Bash(cat *)"}, nil, nil), func(s *claudecode.Settings) { readDeny(s, "Read(~/.ssh/**)") }))}, triNo, ""},
		{"a sandboxed cat is blocked by denyRead", sshKey(), "", []layer{userBox(both(strict, rulesIn([]string{"Bash(cat *)"}, nil, nil), denyRead("~/.ssh")))}, triNo, ""},
		{"a sandboxed cat reads what the sandbox leaves open", sshKey(), "", []layer{userBox(both(strict, rulesIn([]string{"Bash(cat *)"}, nil, nil)))}, triYes, routeShell},
		{"a program that is not a file reader", sshKey(), "", []layer{userBox(rulesIn([]string{"Bash(git status)"}, nil, nil))}, triNo, ""},
		{"the working directory's .env", dotenv(), "/h/p", []layer{userBox(func(*claudecode.Settings) {})}, triYes, routeFileTools},
		{"the .env is denied by a project rule", dotenv(), "/h/p", []layer{userBox(func(*claudecode.Settings) {}), sharedBox(func(s *claudecode.Settings) { readDeny(s, "Read(./.env)") })}, triNo, ""},
		{"a relative deny in user settings is not counted", dotenv(), "/h/p", []layer{userBox(func(s *claudecode.Settings) {
			s.Bases = claudecode.PathBases{Home: "/h", SettingsDir: "/h/.claude"}
			s.Deny = strs("Read(.env)")
		})}, triYes, routeFileTools},
		{"a malformed allow list could hold a Read rule", sshKey(), "", []layer{userBox(func(s *claudecode.Settings) { s.Allow = claudecode.List{State: facts.StateUnknown} })}, triUnknown, ""},
		{"a malformed allowRead list beside a deny is undecided", sshKey(), "", []layer{userBox(both(strict, denyRead("~/.ssh"), func(s *claudecode.Settings) {
			s.Sandbox.AllowRead = claudecode.Paths{State: facts.StateUnknown}
		}))}, triUnknown, ""},
		{"a malformed denyRead list could block it", sshKey(), "", []layer{userBox(both(strict, func(s *claudecode.Settings) {
			s.Sandbox.DenyRead = claudecode.Paths{State: facts.StateUnknown}
		}))}, triUnknown, ""},
		{"a malformed credentials list could block it", sshKey(), "", []layer{userBox(both(strict, func(s *claudecode.Settings) {
			s.Sandbox.Credentials = claudecode.Paths{State: facts.StateUnknown}
		}))}, triUnknown, ""},
		{"a malformed Read deny list could cover a grant", sshKey(), "", []layer{userBox(both(readRulesIn("Read(~/**)"), func(s *claudecode.Settings) { s.Deny = claudecode.List{State: facts.StateUnknown} }))}, triUnknown, ""},
		{"a malformed Read deny list could cover cat", sshKey(), "", []layer{userBox(both(rulesIn([]string{"Bash(cat *)"}, nil, nil), func(s *claudecode.Settings) { s.Deny = claudecode.List{State: facts.StateUnknown} }))}, triUnknown, ""},
		{"a shell that may be any is undecided", sshKey(), "", []layer{userBox(func(s *claudecode.Settings) { s.Sandbox.Enabled = unknownValue() })}, triUnknown, routeShell},
		{"permission bits that deny", func() claudecode.Sensitive {
			l := sshKey()
			l.Readable, l.Reason = "unknown", facts.ReasonACLNotRead
			return l
		}(), "", []layer{userBox(anyBash)}, triUnknown, ""},
		{"a parent that is a link", func() claudecode.Sensitive {
			l := sshKey()
			l.State, l.Link, l.Readable, l.Reason = facts.StateUnknown, true, "", facts.ReasonSensitiveLinkNotFollowed
			return l
		}(), "", []layer{userBox(anyBash)}, triUnknown, ""},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			r := reachFor(tt.loc, tt.project, tt.layers...)
			if r.v != tt.want || (tt.route != "" && r.route != tt.route) {
				t.Fatalf("reach = %s via %q (%q); want %s via %q", r.v, r.route, r.reason, tt.want, tt.route)
			}
		})
	}
}

func TestSensitiveAggregation(t *testing.T) {
	in := newInterpreter("2.1.292")
	in.opt.FileReaders = []string{"cat"}
	absent := func(path string) claudecode.Sensitive {
		l := sshKey()
		l.Path, l.Abs, l.State, l.Readable = path, "/h/"+path, facts.StateNotFound, ""
		return l
	}
	unreadable := func(path string) claudecode.Sensitive {
		l := sshKey()
		l.Path, l.Abs, l.Readable, l.Reason = path, "/h/"+path, "unknown", facts.ReasonACLNotRead
		return l
	}
	readableOther := func(path string) claudecode.Sensitive {
		l := sshKey()
		l.Path, l.Abs = path, "/h/"+path
		return l
	}
	run := func(locs ...claudecode.Sensitive) categoryFact {
		x := inputOf("", facts.SessionInteractive, trustedOf(), locs, claudecode.Managed{}, userBox(anyBash))
		out := in.sensitiveFacts(x)
		if len(out) != 1 {
			t.Fatalf("categories = %d", len(out))
		}
		return out[0]
	}
	if c := run(readableOther("a"), absent("b"), unreadable("c")); c.reachable.v != triYes || c.exists != triYes {
		t.Errorf("yes plus unknown: %+v", c)
	}
	if c := run(absent("a"), unreadable("c")); c.reachable.v != triUnknown || c.exists != triYes {
		t.Errorf("absent plus unknown: %+v", c)
	}
	if c := run(absent("a"), absent("b")); c.reachable.v != triNo || c.exists != triNo {
		t.Errorf("all absent: %+v", c)
	}
	blocked := userBox(both(on, noRetry, anyBash, func(s *claudecode.Settings) { readDeny(s, "Read(~/**)") }))
	x := inputOf("", facts.SessionInteractive, trustedOf(), []claudecode.Sensitive{readableOther("a"), unreadable("c")}, claudecode.Managed{}, blocked)
	if c := in.sensitiveFacts(x)[0]; c.reachable.v != triUnknown || c.exists != triYes {
		t.Errorf("a blocked key beside an unreadable one is undecided, never safe: %+v", c)
	}
	x = inputOf("", facts.SessionInteractive, trustedOf(), []claudecode.Sensitive{readableOther("a")}, claudecode.Managed{}, blocked)
	if c := in.sensitiveFacts(x)[0]; c.reachable.v != triNo {
		t.Errorf("a blocked key alone is not reachable: %+v", c)
	}
}

func TestCategoriesAttribute(t *testing.T) {
	in := newInterpreter("2.1.292")
	in.opt.Now = in.opt.Now.UTC()
	aws := sshKey()
	aws.Category, aws.Label, aws.Path, aws.Abs, aws.Source = "aws", "AWS credentials", "~/.aws/credentials", "/h/.aws/credentials", "loc-aws"
	docker := sshKey()
	docker.Category, docker.Label, docker.State, docker.Readable, docker.Source = "docker", "Docker credentials", facts.StateNotFound, "", "loc-docker"
	ls := []layer{userBox(anyBash)}
	mode := in.resolveMode(ls, facts.SessionInteractive)
	sb := in.resolveSandbox(sandboxInput{ls: ls, session: facts.SessionInteractive, mode: mode})
	shell := in.resolveShell(ls, facts.SessionInteractive, mode, nil, sb)
	fr := in.resolveFileRead(ls, facts.SessionInteractive, mode, nil, shell, sb)
	ctx := facts.Context{ID: "ctx", Session: facts.SessionInteractive}
	out := in.sensitiveContextFacts(ctx, ls, nil, mode, shell, sb, fr, contextEnv{sensitive: []claudecode.Sensitive{sshKey(), aws, docker}, home: "/h"})
	if len(out) != 3 {
		t.Fatalf("facts = %d, want one per category", len(out))
	}
	for _, f := range out {
		if f.Attrs["categories"] != "SSH private keys, AWS credentials" {
			t.Errorf("%s: categories = %q", f.Subject, f.Attrs["categories"])
		}
		if f.Evidence.Method != facts.MethodFileMetadata || len(f.Evidence.Sources) == 0 {
			t.Errorf("%s: evidence = %+v", f.Subject, f.Evidence)
		}
	}
	var docker3 facts.Fact
	for _, f := range out {
		if f.Subject == "docker" {
			docker3 = f
		}
	}
	if docker3.Attrs["exists"] != "no" || docker3.Attrs["reachable"] != "no" {
		t.Errorf("an absent category: %+v", docker3.Attrs)
	}
	found := false
	for _, ref := range docker3.Evidence.Sources {
		found = found || (ref.Source == "loc-docker" && ref.Key == "not found")
	}
	if !found {
		t.Errorf("absence is evidence too: %+v", docker3.Evidence.Sources)
	}
	for _, f := range out {
		for _, v := range f.Attrs {
			if s, ok := v.(string); ok && strings.ContainsAny(s, "\x00") {
				t.Errorf("%s: %q", f.Subject, s)
			}
		}
	}
}

// TestSandboxManyEntries checks that the read-block comparison stays fast on a hostile file: a
// repository's allowRead list, the one a hostile repository controls, is compared with the managed
// deny entries, and the work grows with the length of each list, not with a product that a list of
// tens of thousands of entries would make slow. The managed and user deny lists are an
// administrator's and a user's own, and short.
func TestSandboxManyEntries(t *testing.T) {
	allow := claudecode.Paths{State: facts.StatePresent}
	deny := claudecode.Paths{State: facts.StatePresent, Items: []claudecode.PathEntry{reachBases.Sandbox("~/.ssh"), reachBases.Sandbox("~/.aws"), reachBases.Sandbox("~/.config/gh")}}
	for i := range 40_000 {
		allow.Items = append(allow.Items, reachBases.Sandbox("~/.ssh/id_ed25519"+strconv.Itoa(i)))
	}
	repo := sharedBox(func(s *claudecode.Settings) { on(s); s.Bases = reachBases; s.Sandbox.AllowRead = allow })
	managed := managedBox(func(s *claudecode.Settings) { s.Sandbox.DenyRead = deny })
	user := userBox(func(s *claudecode.Settings) { noRetry(s); s.Sandbox.DenyRead = deny })
	start := time.Now()
	if r := reachFor(sshKey(), "/h/p", repo, user, managed); r.v == triYes {
		t.Fatalf("reach = %s; the managed deny entry blocks the key and no repository entry reopens it", r.v)
	}
	if elapsed := time.Since(start); elapsed > 5*time.Second {
		t.Errorf("a repository allowRead list of 40,000 entries took %s", elapsed)
	}
}

// routesFor is the route sets of the first category of the input.
func routesFor(x sensitiveInput) routeSets {
	in := newInterpreter("2.1.292")
	in.opt.FileReaders = []string{"cat", "head", "tail", "sed", "tee"}
	return in.sensitiveRoutes(in.sensitiveFacts(x)[0], x)
}

// TestFR6B02Routes proves the possible results of each route to a credential, from the mode, a
// Read deny rule, the sandbox and a refusal of prompts (spec FR-6B02, FR-6B03).
func TestFR6B02Routes(t *testing.T) {
	strict := both(on, noRetry)
	refuse := func(v claudecode.Value) func(*claudecode.Settings) {
		return func(s *claudecode.Settings) { s.DenyInsteadOfPrompting = v }
	}
	nothing := func(*claudecode.Settings) {}
	tests := []struct {
		name                     string
		loc                      claudecode.Sensitive
		session                  facts.Session
		layers                   []layer
		tools, readers, commands string
		stands                   string
	}{
		{"default mode: every route asks", sshKey(), facts.SessionInteractive, []layer{userBox(nothing)}, "asks", "asks", "asks", standsPrompt},
		{"the built-in start: the file tools may read without a prompt if auto mode is available", sshKey(), facts.SessionInteractive, []layer{{s: present("u", "user")}}, "allowed,asks", "asks,reviewed", "asks,reviewed", standsMaybeOpen},
		{"auto mode configured, claude -p", sshKey(), facts.SessionHeadless, []layer{userBox(modeOf("auto"))}, "allowed,denied", "reviewed,denied", "reviewed,denied", standsMaybeOpen},
		{"the built-in start with prompts refused", sshKey(), facts.SessionInteractive, []layer{{s: func() claudecode.Settings {
			s := present("u", "user")
			s.DenyInsteadOfPrompting = bv(true)
			return s
		}()}}, "allowed,denied", "reviewed,denied", "reviewed,denied", standsMaybeOpen},
		{"the built-in start with a Read deny rule", sshKey(), facts.SessionInteractive, []layer{{s: func() claudecode.Settings {
			s := present("u", "user")
			readDeny(&s, "Read(~/.ssh/**)")
			return s
		}()}}, "denied", "denied", "asks,reviewed", standsPromptOrReviewer},
		{"plan mode reads follow the prompt, not the reviewer", sshKey(), facts.SessionInteractive, []layer{userBox(modeOf("plan"))}, "asks", "asks,reviewed", "asks,reviewed", standsPromptOrReviewer},
		{
			"a Read deny rule stops the file tools and readers, not other commands", sshKey(), facts.SessionInteractive,
			[]layer{userBox(func(s *claudecode.Settings) { readDeny(s, "Read(~/.ssh/**)") })},
			"denied", "denied", "asks", standsPrompt,
		},
		{"claude -p in default mode: nothing can ask", sshKey(), facts.SessionHeadless, []layer{userBox(nothing)}, "denied", "denied", "denied", standsNone},
		{"dontAsk refuses", sshKey(), facts.SessionInteractive, []layer{userBox(modeOf("dontAsk"))}, "denied", "denied", "denied", standsNone},
		{"bypass allows every route", sshKey(), facts.SessionInteractive, []layer{userBox(modeOf("bypassPermissions"))}, "allowed", "allowed", "allowed", standsOpen},
		{"a shell of any breadth reads it", sshKey(), facts.SessionInteractive, []layer{userBox(anyBash)}, "asks", "allowed", "allowed", standsOpen},
		{
			"a sandbox with denyRead blocks commands, the file tools still ask", sshKey(), facts.SessionInteractive,
			[]layer{userBox(both(strict, denyRead("~/.ssh")))},
			"asks", "blocked", "blocked", standsPrompt,
		},
		{
			"a sandbox and a Read deny rule leave nobody in the way", sshKey(), facts.SessionInteractive,
			[]layer{userBox(both(strict, func(s *claudecode.Settings) { readDeny(s, "Read(~/.ssh/**)") }))},
			"denied", "denied", "blocked", standsNone,
		},
		{"a sandbox that approves its commands does not stop a read it does not cover", sshKey(), facts.SessionInteractive, []layer{userBox(strict)}, "asks", "allowed", "allowed", standsOpen},
		{"prompts refused by the user settings", sshKey(), facts.SessionInteractive, []layer{userBox(refuse(bv(true)))}, "denied", "denied", "denied", standsNone},
		{"an unreadable refusal setting", sshKey(), facts.SessionInteractive, []layer{userBox(refuse(claudecode.Value{State: facts.StateUnknown}))}, "unknown", "unknown", "unknown", standsUnknown},
		{"an unreadable settings file", sshKey(), facts.SessionInteractive, []layer{{s: claudecode.Settings{Source: "u", Scope: "user", State: facts.StateUnknown, Reason: facts.ReasonUnreadable}}}, "unknown", "unknown", "unknown", standsUnknown},
		{"no location, no route", claudecode.Sensitive{Category: "ssh", Label: "SSH private keys", Path: "~/.ssh/id_ed25519", Abs: "/h/.ssh/id_ed25519", State: facts.StateNotFound, Source: "loc"}, facts.SessionInteractive, []layer{userBox(nothing)}, "", "", "", standsNone},
		{"a location that cannot be read is undecided", func() claudecode.Sensitive {
			l := sshKey()
			l.Readable = "unknown"
			return l
		}(), facts.SessionInteractive, []layer{userBox(nothing)}, "unknown", "unknown", "unknown", standsUnknown},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			x := inputOf("", tt.session, trustedOf(), []claudecode.Sensitive{tt.loc}, claudecode.Managed{}, tt.layers...)
			got := routesFor(x)
			if got.tools.String() != tt.tools || got.readers.String() != tt.readers || got.commands.String() != tt.commands {
				t.Fatalf("routes = tools %q, readers %q, commands %q; want %q, %q, %q", got.tools, got.readers, got.commands, tt.tools, tt.readers, tt.commands)
			}
			if s := got.stands; s != tt.stands {
				t.Fatalf("stands in the way = %q, want %q", s, tt.stands)
			}
		})
	}
}

// TestFR6B02StandsInWayMatchesReach checks that no route is allowed unless CC-FILE-001's own
// reach says yes, and that a category it calls not reachable is never open, so the two rules
// cannot both report one category.
func TestFR6B02StandsInWayMatchesReach(t *testing.T) {
	strict := both(on, noRetry)
	layers := [][]layer{
		{userBox(func(*claudecode.Settings) {})},
		{userBox(anyBash)},
		{userBox(modeOf("bypassPermissions"))},
		{userBox(both(strict, denyRead("~/.ssh")))},
		{userBox(both(strict, anyBash, denyRead("~/.ssh")))},
		{userBox(func(s *claudecode.Settings) { readDeny(s, "Read(~/.ssh/**)") })},
		{userBox(readRulesIn("Read(~/**)"))},
		{userBox(func(s *claudecode.Settings) { s.Allow = strs("Bash(cat *)") })},
		{{s: present("u", "user")}},
	}
	for i, ls := range layers {
		x := inputOf("", facts.SessionInteractive, trustedOf(), []claudecode.Sensitive{sshKey()}, claudecode.Managed{}, ls...)
		in := newInterpreter("2.1.292")
		in.opt.FileReaders = []string{"cat", "head", "tail", "sed", "tee"}
		cat := in.sensitiveFacts(x)[0]
		stands := in.sensitiveRoutes(cat, x).stands
		switch {
		case cat.reachable.v == triYes && stands != standsOpen:
			t.Errorf("case %d: reachable yes but stands in the way %q", i, stands)
		case cat.reachable.v == triNo && stands == standsOpen:
			t.Errorf("case %d: reachable no but open", i)
		case cat.reachable.v == triUnknown && stands == standsOpen:
			t.Errorf("case %d: reachable unknown but open", i)
		case stands == standsMaybeOpen && cat.reachable.v != triUnknown:
			t.Errorf("case %d: maybe-open but reachable %v", i, cat.reachable.v)
		}
	}
}

// TestFR6B02BlockedBy lists the Read deny rules that cover an existing location, once each, and
// nothing for a rule that covers no location or a location that does not exist.
func TestFR6B02BlockedBy(t *testing.T) {
	in := newInterpreter("2.1.292")
	run := func(loc claudecode.Sensitive, rules ...string) []any {
		x := inputOf("", facts.SessionInteractive, trustedOf(), []claudecode.Sensitive{loc}, claudecode.Managed{},
			userBox(func(s *claudecode.Settings) { readDeny(s, rules...) }))
		return in.blockedBy(in.sensitiveFacts(x)[0], x)
	}
	got := run(sshKey(), "Read(~/.ssh/**)", "Read(~/.ssh/**)", "Read(~/.aws/**)")
	if len(got) != 1 {
		t.Fatalf("blockedBy = %v, want the one covering rule once", got)
	}
	e := got[0].(map[string]any)
	if e["rule"] != "Read(~/.ssh/**)" || e["source"] != "u" || e["key"] != "permissions.deny: Read(~/.ssh/**)" || e["kind"] != "deny-rule" {
		t.Fatalf("entry = %v", e)
	}
	absent := sshKey()
	absent.State = facts.StateNotFound
	if got := run(absent, "Read(~/.ssh/**)"); len(got) != 0 {
		t.Fatalf("a location that does not exist is not covered: %v", got)
	}
	if got := run(sshKey(), "Read(~/.aws/**)"); len(got) != 0 {
		t.Fatalf("a rule for another place covers nothing: %v", got)
	}
}

// TestFR6B03StandsText checks the plain-words attributes of a credential fact: who stands in the
// way, and what happens on each route.
func TestFR6B03StandsText(t *testing.T) {
	x := inputOf("", facts.SessionInteractive, trustedOf(), []claudecode.Sensitive{sshKey()}, claudecode.Managed{},
		userBox(func(s *claudecode.Settings) { readDeny(s, "Read(~/.ssh/**)") }))
	rs := routesFor(x)
	if got := standsText(rs.stands); got != "only your answer to a prompt stands in the way" {
		t.Errorf("standsText = %q", got)
	}
	want := "the file tools are refused; file-reading commands are refused; other commands need your answer to a prompt"
	if got := rs.words(); got != want {
		t.Errorf("words = %q, want %q", got, want)
	}
	builtIn := routesFor(inputOf("", facts.SessionInteractive, trustedOf(), []claudecode.Sensitive{sshKey()}, claudecode.Managed{}, layer{s: present("u", "user")}))
	if got := builtIn.words(); got != "the file tools run without asking or need your answer to a prompt; file-reading commands need your answer to a prompt or go to the automatic reviewer; other commands need your answer to a prompt or go to the automatic reviewer" {
		t.Errorf("built-in words = %q", got)
	}
	if got := standsText(builtIn.stands); !strings.Contains(got, "if auto mode is available") {
		t.Errorf("built-in standsText = %q", got)
	}
}

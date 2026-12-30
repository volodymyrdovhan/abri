package interpret

import (
	"slices"
	"testing"

	"github.com/volodymyrdovhan/abri/internal/agents/claudecode"
	"github.com/volodymyrdovhan/abri/internal/facts"
)

// approvalCase resolves the sandbox and the shell of one context for a Claude Code version.
type approvalCase struct {
	in    interpreter
	ls    []layer
	mode  modeResult
	sb    sandboxResult
	shell shellResult
}

func approvalOf(version string, session facts.Session, ls ...layer) approvalCase {
	in := newInterpreter(version)
	in.opt.FileReaders = []string{"cat", "head", "tail", "sed", "tee"}
	mode := in.resolveMode(ls, session)
	sb := in.resolveSandbox(sandboxInput{ls: ls, session: session, trust: trustedOf(), mode: mode})
	return approvalCase{in: in, ls: ls, mode: mode, sb: sb, shell: in.resolveShell(ls, session, mode, trustedOf(), sb)}
}

func autoAllowIs(v claudecode.Value) func(*claudecode.Settings) {
	return func(s *claudecode.Settings) { s.Sandbox.AutoAllow = v }
}

// TestFR6C01Eras proves the era of each Claude Code version: 2.1.324 and every later version,
// including one newer than the verified range, take era 3; an unknown version takes all four.
func TestFR6C01Eras(t *testing.T) {
	for version, want := range map[string][]int{
		"2.1.281": {0}, "2.1.283": {1}, "2.1.290": {2}, "2.1.323": {2},
		"2.1.324": {3}, "2.1.325": {3}, "2.1.326": {3}, "": {0, 1, 2, 3}, "latest": {0, 1, 2, 3},
	} {
		if got := newInterpreter(version).eras(); !slices.Equal(got, want) {
			t.Errorf("eras(%q) = %v, want %v", version, got, want)
		}
	}
}

// TestFR6C01ApprovalTable proves the plan's version table: the sandbox on with filesystem
// isolation, default mode, no Bash allow rule, an interactive context.
func TestFR6C01ApprovalTable(t *testing.T) {
	tests := []struct {
		name, version string
		autoAllow     *claudecode.Value
		approval      tri
		result        string
	}{
		{"unset before 2.1.324", "2.1.323", nil, triYes, resultAllowed},
		{"unset at 2.1.324", "2.1.324", nil, triNo, resultAsks},
		{"unset at 2.1.325", "2.1.325", nil, triNo, resultAsks},
		{"unset newer than the range", "2.1.326", nil, triNo, resultAsks},
		{"unset, version unknown", "", nil, triUnknown, resultUnknown},
		{"true at 2.1.325", "2.1.325", &claudecode.Value{State: facts.StatePresent, Bool: true}, triYes, resultAllowed},
		{"false at 2.1.323", "2.1.323", &claudecode.Value{State: facts.StatePresent, Bool: false}, triNo, resultAsks},
		{"wrong type", "2.1.325", &claudecode.Value{State: facts.StateUnknown}, triUnknown, resultUnknown},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			fs := []func(*claudecode.Settings){on}
			if tt.autoAllow != nil {
				fs = append(fs, autoAllowIs(*tt.autoAllow))
			}
			c := approvalOf(tt.version, facts.SessionInteractive, userBox(both(fs...)))
			if c.sb.state != sandboxYes {
				t.Fatalf("sandbox = %s (%q), want yes", c.sb.state, c.sb.reason)
			}
			if c.shell.approval != tt.approval || c.shell.result != tt.result {
				t.Fatalf("approval %s, result %s, want %s, %s", c.shell.approval, c.shell.result, tt.approval, tt.result)
			}
			switch tt.result {
			case resultAllowed:
				if c.shell.breadth != breadthAny || !c.shell.viaSandbox {
					t.Errorf("breadth %s, via sandbox %v, want any through the sandbox", c.shell.breadth, c.shell.viaSandbox)
				}
			case resultUnknown:
				if !c.shell.couldBeAny || c.shell.reason != facts.ReasonSandboxApprovalUnknown {
					t.Errorf("couldBeAny %v, reason %q", c.shell.couldBeAny, c.shell.reason)
				}
			}
		})
	}
}

// TestFR6C01StateKeepsBlocks proves that an undecided approval leaves the sandbox state decided,
// with the approval's own cause kept apart from the core's reason.
func TestFR6C01StateKeepsBlocks(t *testing.T) {
	unknownVersion := approvalOf("", facts.SessionInteractive, userBox(on))
	if unknownVersion.sb.state != sandboxYes || unknownVersion.sb.core.autoAllow != triUnknown || unknownVersion.sb.core.autoAllowReason != facts.ReasonVersionUnknown {
		t.Errorf("unknown version: state %s, autoAllow %s (%q)", unknownVersion.sb.state, unknownVersion.sb.core.autoAllow, unknownVersion.sb.core.autoAllowReason)
	}
	wrongType := approvalOf("2.1.325", facts.SessionInteractive, userBox(both(on, autoAllowIs(unknownValue()))))
	if wrongType.sb.state != sandboxYes || wrongType.sb.core.autoAllow != triUnknown || wrongType.sb.core.reason != "" {
		t.Errorf("wrong type: state %s, autoAllow %s, core reason %q", wrongType.sb.state, wrongType.sb.core.autoAllow, wrongType.sb.core.reason)
	}
	// Another undecided input still makes the state unknown, with its own reason.
	retry := approvalOf("2.1.325", facts.SessionInteractive, userBox(both(on, autoAllowIs(unknownValue()), func(s *claudecode.Settings) { s.Sandbox.Retry = unknownValue() })))
	if retry.sb.state != sandboxUnknown || retry.sb.reason != facts.ReasonMalformed {
		t.Errorf("retry undecided: state %s (%q), want unknown (malformed)", retry.sb.state, retry.sb.reason)
	}
	// A difference between eras other than the approval still makes the whole state unknown.
	// The user's retry lock holds against a project's true from 2.1.285 (research S31).
	repoOff := approvalOf("", facts.SessionInteractive, sharedBox(func(s *claudecode.Settings) { s.Sandbox.Retry = bv(true) }), userBox(both(on, noRetry, anyBash)))
	if repoOff.sb.state != sandboxUnknown || repoOff.sb.reason != facts.ReasonVersionUnknown {
		t.Errorf("repository settings by era: state %s (%q), want unknown (version-unknown)", repoOff.sb.state, repoOff.sb.reason)
	}
}

// TestFR6C01ApprovalJoin proves the join of the shell result over the approval on and off (plan
// join table): an equal answer stands with the approval-off branch's decider, different answers are
// unknown.
func TestFR6C01ApprovalJoin(t *testing.T) {
	tests := []struct {
		name     string
		session  facts.Session
		set      func(*claudecode.Settings)
		result   string
		rule     string
		residual resultSet
	}{
		{"bare deny", facts.SessionInteractive, rulesIn(nil, nil, []string{"Bash"}), resultDenied, "the deny rule Bash", newSet(resultDenied)},
		{"bypassPermissions", facts.SessionInteractive, both(noRetry, modeOf("bypassPermissions")), resultAllowed, "the permission mode bypassPermissions", newSet(resultAllowed)},
		{"allow rule of breadth any", facts.SessionInteractive, both(noRetry, anyBash), resultAllowed, "the allow rule Bash", newSet(resultAllowed)},
		{"bare ask, interactive", facts.SessionInteractive, rulesIn(nil, []string{"Bash"}, nil), resultUnknown, "", newSet(resultUnknown)},
		{"dontAsk", facts.SessionInteractive, modeOf("dontAsk"), resultUnknown, "", newSet(resultUnknown)},
		{"claude -p, no rule", facts.SessionHeadless, func(*claudecode.Settings) {}, resultUnknown, "", newSet(resultUnknown)},
		{"no rule, interactive", facts.SessionInteractive, func(*claudecode.Settings) {}, resultUnknown, "", newSet(resultUnknown)},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			c := approvalOf("", tt.session, userBox(both(on, tt.set)))
			if c.shell.approval != triUnknown || len(c.shell.branches) != 2 {
				t.Fatalf("approval %s with %d branches, want unknown with two", c.shell.approval, len(c.shell.branches))
			}
			a := c.in.shellAttrs(c.shell, c.mode)
			if c.shell.result != tt.result || a["approval"] != "unknown" {
				t.Fatalf("result %s, approval %v, want %s, unknown", c.shell.result, a["approval"], tt.result)
			}
			rule, _ := a["rule"].(string)
			if rule != tt.rule {
				t.Errorf("rule = %q, want %q", rule, tt.rule)
			}
			if tt.rule != "" && (a["ruleSource"] == nil || a["ruleScope"] == nil) {
				t.Errorf("rule source %v, scope %v, want the deciding file", a["ruleSource"], a["ruleScope"])
			}
			if tt.result == resultUnknown && (!c.shell.couldBeAny || c.shell.reason != facts.ReasonSandboxApprovalUnknown || c.shell.evidence != facts.EvidenceUnknown) {
				t.Errorf("couldBeAny %v, reason %q, evidence %s", c.shell.couldBeAny, c.shell.reason, c.shell.evidence)
			}
			if !slices.Equal(c.shell.residual, tt.residual) {
				t.Errorf("residual = %v, want %v", c.shell.residual, tt.residual)
			}
			if tt.result == resultUnknown && guardReason(c.shell, c.mode) != facts.ReasonSandboxApprovalUnknown {
				t.Errorf("guard reason = %q", guardReason(c.shell, c.mode))
			}
		})
	}
	// Plan mode does not use the approval (spec FR-221), so nothing is joined.
	plan := approvalOf("", facts.SessionInteractive, userBox(both(on, modeOf("plan"))))
	if plan.shell.approval != triNo || plan.shell.branches != nil {
		t.Errorf("plan mode: approval %s with %d branches, want no and none", plan.shell.approval, len(plan.shell.branches))
	}
}

// TestFR6C01DownstreamReach proves the credential reach of the plan's downstream table: a location
// the sandbox's read blocks cover stays unreachable through the shell, an uncovered one is unknown,
// and who stands in the way follows the branches.
func TestFR6C01DownstreamReach(t *testing.T) {
	aws := sshKey()
	aws.Category, aws.Label, aws.Path, aws.Abs, aws.Source = "aws", "AWS credentials", "~/.aws/credentials", "/h/.aws/credentials", "loc-aws"
	c := approvalOf("", facts.SessionInteractive, userBox(both(on, noRetry, denyRead("~/.ssh"))))
	fr := c.in.resolveFileRead(c.ls, facts.SessionInteractive, c.mode, trustedOf(), c.shell, c.sb)
	ctx := facts.Context{ID: "ctx", Session: facts.SessionInteractive}
	out := c.in.sensitiveContextFacts(ctx, c.ls, trustedOf(), c.mode, c.shell, c.sb, fr, contextEnv{sensitive: []claudecode.Sensitive{sshKey(), aws}, home: "/h"})
	want := map[string]struct{ reachable, shellReach string }{
		"ssh": {"no", "no"},
		"aws": {"unknown", "unknown"},
	}
	for _, f := range out {
		w := want[f.Subject]
		if f.Attrs["reachable"] != w.reachable || f.Attrs["shellReach"] != w.shellReach {
			t.Errorf("%s: reachable %v, shell %v, want %s, %s", f.Subject, f.Attrs["reachable"], f.Attrs["shellReach"], w.reachable, w.shellReach)
		}
	}
	var ssh facts.Fact
	for _, f := range out {
		if f.Subject == "ssh" {
			ssh = f
		}
	}
	if ssh.Attrs["routeCommands"] != resultBlocked {
		t.Errorf("ssh commands = %v, want blocked in both branches", ssh.Attrs["routeCommands"])
	}
}

// TestFR6C01DownstreamNetwork proves the network rows of the plan's downstream table.
func TestFR6C01DownstreamNetwork(t *testing.T) {
	strict := func(s *claudecode.Settings) {
		s.Sandbox.AllowedDomains, s.Sandbox.StrictAllowlist = strs("github.com"), bv(true)
	}
	tests := []struct {
		name, version string
		set           func(*claudecode.Settings)
		result        string
		restricted    string
		destinations  []string
	}{
		{"strict list, approval on", "2.1.323", strict, resultAllowed, restrictedDomainList, []string{"github.com"}},
		{"strict list, approval off", "2.1.325", strict, resultAsks, restrictedDefault, nil},
		{"strict list, undecided", "", strict, resultUnknown, restrictedDomainList, []string{"github.com"}},
		{"open entry, approval on", "2.1.323", func(s *claudecode.Settings) { s.Sandbox.AllowedDomains = strs("*") }, resultAllowed, restrictedNone, nil},
		{"open entry, undecided", "", func(s *claudecode.Settings) { s.Sandbox.AllowedDomains = strs("*") }, resultUnknown, restrictedDefault, nil},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			c := approvalOf(tt.version, facts.SessionInteractive, userBox(both(on, noRetry, tt.set)))
			n := c.in.resolveNetwork(c.ls, facts.SessionInteractive, c.mode, trustedOf(), c.shell, c.sb)
			if n.result != tt.result || n.restricted != tt.restricted || !slices.Equal(n.destinations, tt.destinations) {
				t.Fatalf("network %s, %s, %v, want %s, %s, %v", n.result, n.restricted, n.destinations, tt.result, tt.restricted, tt.destinations)
			}
			if tt.result == resultUnknown && n.reason != facts.ReasonSandboxApprovalUnknown {
				t.Errorf("reason = %q", n.reason)
			}
		})
	}
}

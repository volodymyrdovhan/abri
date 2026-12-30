package interpret

import (
	"slices"
	"testing"

	"github.com/volodymyrdovhan/abri/internal/agents/claudecode"
	"github.com/volodymyrdovhan/abri/internal/facts"
)

// hostSandboxed is a user file that turns the sandbox on beside a bare Bash ask rule.
func hostSandboxed(mode string, autoAllow bool) []layer {
	s := withMode(present("u", "user"), mode)
	s.Ask = claudecode.List{State: facts.StatePresent, Items: []string{"Bash"}}
	s.Sandbox.Enabled = claudecode.Value{State: facts.StatePresent, Bool: true}
	s.Sandbox.AutoAllow = claudecode.Value{State: facts.StatePresent, Bool: autoAllow}
	return []layer{{s: s}}
}

// A sandbox that approves commands overrides a bare ask rule, so where it may or may not start,
// neither a prompt nor a refusal is certain.
func TestHostSandboxUnderBareAsk(t *testing.T) {
	for _, tc := range []struct {
		name      string
		mode      string
		session   facts.Session
		host      bool
		autoAllow bool
		want      resultSet
	}{
		{"interactive", "default", facts.SessionInteractive, true, true, newSet(resultUnknown)},
		{"headless", "default", facts.SessionHeadless, true, true, newSet(resultUnknown)},
		{"dontAsk", "dontAsk", facts.SessionInteractive, true, true, newSet(resultUnknown)},
		{"no automatic approval", "default", facts.SessionInteractive, true, false, newSet(resultAsks)},
		{"plan", "plan", facts.SessionInteractive, true, true, newSet(resultAsks)},
		{"a sandbox that needs nothing of the system", "default", facts.SessionInteractive, false, true, newSet(resultAllowed)},
	} {
		t.Run(tc.name, func(t *testing.T) {
			in := newInterpreter("2.1.292")
			in.opt.HostSandbox = tc.host
			ls := hostSandboxed(tc.mode, tc.autoAllow)
			got := shellOf(in, ls, tc.session, in.resolveMode(ls, tc.session), &claudecode.Trust{}).residual
			if !slices.Equal(got, tc.want) {
				t.Fatalf("residual = %v, want %v", got, tc.want)
			}
		})
	}
}

func TestSandboxEvidenceNamesFailIfUnavailable(t *testing.T) {
	for _, host := range []bool{true, false} {
		for _, required := range []bool{true, false} {
			in := newInterpreter("2.1.292")
			in.opt.HostSandbox = host
			ls := hostSandboxed("default", true)
			ls[0].s.Sandbox.FailIfUnavailable = claudecode.Value{State: facts.StatePresent, Bool: required}
			sb := in.resolveSandbox(sandboxInput{ls: ls, session: facts.SessionInteractive, mode: in.resolveMode(ls, facts.SessionInteractive)})
			cited := slices.ContainsFunc(sb.refs, func(r facts.SourceRef) bool { return r.Key == "sandbox.failIfUnavailable" })
			if cited != host {
				t.Errorf("host %v, required %v: cited %v", host, required, cited)
			}
		}
	}
}

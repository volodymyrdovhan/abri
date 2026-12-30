package interpret

import (
	"testing"

	"github.com/volodymyrdovhan/abri/internal/agents/claudecode"
	"github.com/volodymyrdovhan/abri/internal/facts"
)

func TestHookTrustAndPendingPolicy(t *testing.T) {
	in := interpreter{}
	ctx := facts.Context{ID: "project", Session: facts.SessionInteractive}
	settings := claudecode.Settings{Source: "project-source", Hooks: claudecode.HookSource{State: facts.StatePresent, Items: []claudecode.Hook{{Event: "PreToolUse", Type: "command", Command: "true", Source: "project-source", State: facts.StatePresent}}}}
	ls := []layer{{s: settings, project: true}}
	untrusted := claudecode.Trust{State: claudecode.NotTrusted}
	got := in.hookFacts(ctx, ls, &untrusted, claudecode.Managed{})
	if len(got) != 1 || got[0].Attrs["applies"] != "no" {
		t.Fatalf("untrusted interactive hook: %+v", got)
	}
	ctx.Session = facts.SessionHeadless
	got = in.hookFacts(ctx, ls, &untrusted, claudecode.Managed{})
	if len(got) != 1 || got[0].Attrs["applies"] != "yes" {
		t.Fatalf("headless hook: %+v", got)
	}
}

func TestMatcherDoesNotDisableHookApplicability(t *testing.T) {
	for _, event := range []string{"SessionStart", "PreToolUse", "PreCompact"} {
		hook := claudecode.Hook{Event: event, Type: "command", Command: "true", Matcher: "unknown"}
		if got, reason := hookShape(hook); got != "yes" {
			t.Errorf("%s matcher: %s (%s)", event, got, reason)
		}
	}
}

func TestHookDisablePrecedence(t *testing.T) {
	layers := []layer{
		{s: claudecode.Settings{State: facts.StatePresent, Source: "project", DisableHooks: claudecode.Value{State: facts.StatePresent, Bool: false}}, project: true},
		{s: claudecode.Settings{State: facts.StatePresent, Source: "user", DisableHooks: claudecode.Value{State: facts.StatePresent, Bool: true}}},
	}
	if got, _, _ := hookDisabled(layers, false); got != "no" {
		t.Fatalf("project false should override user true: %s", got)
	}
	if got, _, _ := hookDisabled(layers, true); got != "no" {
		t.Fatalf("non-managed settings cannot disable managed hook: %s", got)
	}
	layers[0].s.DisableHooks.State = facts.StateUnknown
	if got, _, _ := hookDisabled(layers, false); got != "unknown" {
		t.Fatalf("malformed disable policy: %s", got)
	}
}

func TestHookPolicy(t *testing.T) {
	in := newInterpreter("2.1.292")
	hook := claudecode.Hook{Type: "http", Event: "PreToolUse", Endpoint: claudecode.Endpoint{State: facts.StatePresent, Scheme: "https", Host: "hooks.example"}}
	user := layer{s: claudecode.Settings{State: facts.StatePresent, Source: "user"}}
	if got, _, _ := in.hookPolicy(hook, user, []layer{user}, claudecode.Managed{}); got != "yes" {
		t.Fatalf("no allowlist: %s", got)
	}
	user.s.HTTPHookURLs = claudecode.PolicyList{State: facts.StatePresent}
	if got, _, _ := in.hookPolicy(hook, user, []layer{user}, claudecode.Managed{}); got != "no" {
		t.Fatalf("empty allowlist: %s", got)
	}
	user.s.HTTPHookURLs.Items = []claudecode.PolicyPattern{{Kind: "url", State: facts.StatePresent, Endpoint: hook.Endpoint, PathClass: "specific"}}
	if got, _, _ := in.hookPolicy(hook, user, []layer{user}, claudecode.Managed{}); got != "unknown" {
		t.Fatalf("discarded path: %s", got)
	}
	user.s.HTTPHookURLs.Items[0].PathClass = "any"
	if got, _, _ := in.hookPolicy(hook, user, []layer{user}, claudecode.Managed{}); got != "yes" {
		t.Fatalf("match-all path: %s", got)
	}
	hook.Event, hook.Condition = "SessionStart", "conditional"
	if got, _ := hookShape(hook); got != "no" {
		t.Fatalf("unsupported condition: %s", got)
	}
	managed := claudecode.Managed{MCPAdminDocuments: []claudecode.Settings{{Source: "admin", Scope: facts.ScopeManaged, PolicyKeys: map[string]claudecode.Kind{"allowManagedHooksOnly": claudecode.KindBool}, ManagedHooksOnly: claudecode.Value{State: facts.StatePresent, Bool: true}}}}
	hook.Event, hook.Condition = "PreToolUse", ""
	if got, _, _ := in.hookPolicy(hook, user, []layer{user}, managed); got != "no" {
		t.Fatalf("managed-only lock: %s", got)
	}
}

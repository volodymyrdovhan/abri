package interpret

import (
	"testing"

	"github.com/volodymyrdovhan/abri/internal/agents/claudecode"
	"github.com/volodymyrdovhan/abri/internal/facts"
)

func TestProjectMCPApproval(t *testing.T) {
	ctx := facts.Context{Session: facts.SessionHeadless}
	state := claudecode.ProjectMCPState{State: facts.StatePresent}
	if got, _, _ := projectServerApproval("server", ctx, state, nil, nil); got != "yes" {
		t.Fatalf("headless approval = %q", got)
	}
	state.Disabled = claudecode.List{State: facts.StatePresent, Items: []string{"server"}}
	if got, _, _ := projectServerApproval("server", ctx, state, nil, nil); got != "no" {
		t.Fatalf("explicit rejection = %q", got)
	}
	state.State, state.Reason = facts.StateUnknown, facts.ReasonTrustKeyAmbiguous
	if got, reason, _ := projectServerApproval("server", ctx, state, nil, nil); got != "unknown" || reason != facts.ReasonTrustKeyAmbiguous {
		t.Fatalf("ambiguous approval = %q (%s)", got, reason)
	}
	state = claudecode.ProjectMCPState{State: facts.StatePresent}
	shared := layer{project: true, s: claudecode.Settings{Source: "shared", MCPDisabled: claudecode.List{State: facts.StatePresent, Items: []string{"server"}}}}
	if got, _, refs := projectServerApproval("server", ctx, state, []layer{shared}, &claudecode.Trust{State: claudecode.NotTrusted}); got != "no" || len(refs) != 1 {
		t.Fatalf("project rejection applies headlessly: %q, %+v", got, refs)
	}
	ctx.Session, ctx.Project = facts.SessionInteractive, "/work/project"
	shared.s.MCPDisabled = claudecode.List{State: facts.StateNotFound}
	shared.s.MCPAllowAll = claudecode.Value{State: facts.StatePresent, Bool: true}
	parent := claudecode.Trust{State: claudecode.Trusted, Key: "/work"}
	if got, _, _ := projectServerApproval("server", ctx, state, []layer{shared}, &parent); got != "no" {
		t.Fatalf("a trusted parent does not approve project settings: %q", got)
	}
}

func TestProjectApprovalEvidenceKeys(t *testing.T) {
	ctx := facts.Context{Session: facts.SessionInteractive}
	state := claudecode.ProjectMCPState{State: facts.StatePresent, Source: "state", Key: "projects./selected", Enabled: claudecode.List{State: facts.StatePresent, Items: []string{"server"}}}
	_, _, refs := projectServerApproval("server", ctx, state, nil, nil)
	if len(refs) != 1 || refs[0].Key != "projects./selected.enabledMcpjsonServers" {
		t.Fatalf("project evidence: %+v", refs)
	}
	if got := trustEvidenceKey(&claudecode.Trust{Key: "~/selected", StateKey: "/selected"}); got != "projects./selected.hasTrustDialogAccepted" {
		t.Fatalf("trust evidence key: %q", got)
	}
	if got := trustEvidenceKey(&claudecode.Trust{Key: "~/selected"}); got != "projects" {
		t.Fatalf("unmatched trust evidence key: %q", got)
	}
}

func TestManagedMCPCrossSourceLock(t *testing.T) {
	user := layer{s: claudecode.Settings{State: facts.StatePresent, Source: "user", MCPAllowed: claudecode.PolicyList{State: facts.StatePresent, Items: []claudecode.PolicyPattern{{Kind: "name", Name: "user", State: facts.StatePresent}}}}}
	remote := claudecode.Settings{Source: "remote", Scope: facts.ScopeManagedRemote, MCPAllowed: claudecode.PolicyList{State: facts.StatePresent, Items: []claudecode.PolicyPattern{{Kind: "name", Name: "remote", State: facts.StatePresent}}}}
	files := claudecode.Settings{Source: "files", Scope: facts.ScopeManaged, MCPManagedOnly: claudecode.Value{State: facts.StatePresent, Bool: true}, MCPAllowed: claudecode.PolicyList{State: facts.StatePresent, Items: []claudecode.PolicyPattern{{Kind: "name", Name: "files", State: facts.StatePresent}}}}
	m := claudecode.Managed{MCPAdminDocuments: []claudecode.Settings{remote, files}}
	policy := newInterpreter("2.1.273").resolveMCPPolicy(m, []layer{user})
	server := claudecode.MCPServer{Name: "remote", Transport: "stdio"}
	if got, _ := policy.decision(server, false); got != "yes" {
		t.Fatalf("highest allowlist: %s", got)
	}
	server.Name = "user"
	if got, _ := policy.decision(server, false); got != "no" {
		t.Fatalf("lower scope must not broaden locked list: %s", got)
	}
	if got, reason := newInterpreter("2.1.272").resolveMCPPolicy(m, nil).decision(server, false); got != "unknown" || reason != facts.ReasonUnsupported {
		t.Fatalf("old cross-source policy: %s (%s)", got, reason)
	}
	m.MCPAdminReason = facts.ReasonManagedProfile
	if got, reason := newInterpreter("2.1.273").resolveMCPPolicy(m, nil).decision(server, false); got != "unknown" || reason != facts.ReasonManagedProfile {
		t.Fatalf("uninterpreted profile: %s (%s)", got, reason)
	}
}

func TestManagedMCPServerSelection(t *testing.T) {
	server := func(name string) claudecode.MCPServer { return claudecode.MCPServer{Name: name} }
	remote := claudecode.Settings{Scope: facts.ScopeManagedRemote, Source: "remote", PolicyKeys: map[string]claudecode.Kind{"managedMcpServers": claudecode.KindObject}, MCPServers: claudecode.MCPSource{State: facts.StatePresent, Servers: []claudecode.MCPServer{server("one")}}}
	files := claudecode.Settings{Scope: facts.ScopeManaged, Source: "files", PolicyKeys: map[string]claudecode.Kind{"managedMcpServers": claudecode.KindObject}, MCPServers: claudecode.MCPSource{State: facts.StatePresent, Servers: []claudecode.MCPServer{server("two")}}}
	m := claudecode.Managed{MCPAdminDocuments: []claudecode.Settings{remote, files}}
	in := newInterpreter("2.1.292")
	if got := in.managedMCPServers(m); len(got.Servers) != 1 || got.Servers[0].Name != "one" {
		t.Fatalf("first wins: %+v", got)
	}
	m.MCPAdminDocuments[0].ManagedBehaviour = claudecode.Value{State: facts.StatePresent, Text: "merge"}
	if got := in.managedMCPServers(m); len(got.Servers) != 2 {
		t.Fatalf("merge: %+v", got)
	}
	if got := newInterpreter("2.1.258").managedMCPServers(m); got.State != facts.StateUnknown || got.Reason != facts.ReasonVersionOutsideRange {
		t.Fatalf("older version: %+v", got)
	}
	m.MCPAdminDocuments = []claudecode.Settings{{Scope: facts.ScopeManaged, PolicyKeys: map[string]claudecode.Kind{"permissions": claudecode.KindObject}, MCPServers: claudecode.MCPSource{State: facts.StateNotFound}}}
	for _, version := range []string{"", "2.1.258"} {
		if got := newInterpreter(version).managedMCPServers(m); got.State != facts.StateNotFound {
			t.Errorf("absent server key at %q: %+v", version, got)
		}
	}
	m.MCPAdminDocuments[0].MCPServers = claudecode.MCPSource{State: facts.StateUnknown, Reason: facts.ReasonMalformed, Source: "malformed-managed"}
	if got := newInterpreter("").managedMCPServers(m); got.State != facts.StateUnknown || got.Reason != facts.ReasonMalformed || got.Source != "malformed-managed" || got.Key != "managedMcpServers" {
		t.Fatalf("malformed server key: %+v", got)
	}
}

func TestManagedMergeSkipsControlOnlyDocuments(t *testing.T) {
	docs := []claudecode.Settings{
		{PolicyKeys: map[string]claudecode.Kind{"wslInheritsWindowsSettings": claudecode.KindObject}},
		{ManagedBehaviour: claudecode.Value{State: facts.StatePresent, Text: "merge"}},
		{PolicyKeys: map[string]claudecode.Kind{"permissions": claudecode.KindObject}},
	}
	if !managedMerge(docs) || len(managedHookDocuments(claudecode.Managed{MCPAdminDocuments: docs})) != len(docs) {
		t.Fatal("merge mode after a control-only document was not applied")
	}
}

func TestMCPWholeEntryPrecedence(t *testing.T) {
	makeServer := func(scope, subject, applies string) facts.Fact {
		return facts.NewFact(facts.KindMCPServer, "ctx", subject, map[string]any{"name": "same", "scope": scope, "applies": applies}, facts.Evidence{State: facts.EvidenceConfigured, Sources: []facts.SourceRef{{Source: subject}}})
	}
	got := resolveMCPPrecedence([]facts.Fact{makeServer(facts.ScopeUser, "user", "yes"), makeServer(facts.ScopeProject, "project", "yes")})
	if got[0].Attrs["applies"] != "no" || got[1].Attrs["applies"] != "yes" {
		t.Fatalf("precedence: %+v", got)
	}
	got = resolveMCPPrecedence([]facts.Fact{makeServer(facts.ScopeUser, "user", "yes"), makeServer(facts.ScopeProject, "project", "unknown")})
	if got[0].Attrs["applies"] != "unknown" || got[0].Evidence.State != facts.EvidenceUnknown {
		t.Fatalf("unknown higher source: %+v", got)
	}
}

func TestManagedFileAllowlistVersionBoundary(t *testing.T) {
	server := claudecode.MCPServer{Name: "fixed", Scope: facts.ScopeManaged, Source: "managed-file", Transport: "stdio", State: facts.StatePresent, ExpansionInEnv: true}
	source := claudecode.MCPSource{Source: "managed-file", Scope: facts.ScopeManaged, State: facts.StatePresent, Servers: []claudecode.MCPServer{server}}
	managed := claudecode.Managed{MCP: source}
	allow := layer{s: claudecode.Settings{State: facts.StatePresent, Source: "user", MCPAllowed: claudecode.PolicyList{State: facts.StatePresent}}}
	for _, tc := range []struct{ version, want string }{{"2.1.258", "no"}, {"2.1.304", "no"}, {"2.1.305", "yes"}, {"", "unknown"}} {
		in := newInterpreter(tc.version)
		got := in.mcpSourceFacts(facts.Context{ID: "ctx"}, source, claudecode.ProjectMCPState{}, []layer{allow}, nil, managed)
		if len(got) != 1 || got[0].Attrs["applies"] != tc.want {
			t.Errorf("%s: %+v, want %s", tc.version, got, tc.want)
		}
	}
}

func TestPlainMCPHTTP(t *testing.T) {
	server := claudecode.MCPServer{State: facts.StatePresent, Transport: "http", Endpoint: claudecode.Endpoint{State: facts.StatePresent, Scheme: "http", Host: "example.test"}}
	if got := plainMCPHTTP(server, "yes"); got != "yes" {
		t.Fatal(got)
	}
	if got := plainMCPHTTP(server, "unknown"); got != "unknown" {
		t.Fatal(got)
	}
	server.Endpoint.Loopback = true
	if got := plainMCPHTTP(server, "yes"); got != "no" {
		t.Fatal(got)
	}
	server.Endpoint.Loopback = false
	server.Endpoint.Scheme = "https"
	if got := plainMCPHTTP(server, "yes"); got != "no" {
		t.Fatal(got)
	}
}

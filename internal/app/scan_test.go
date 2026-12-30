package app

import (
	"context"
	"errors"
	"log/slog"
	"slices"
	"testing"
	"time"

	"github.com/volodymyrdovhan/abri/internal/facts"
	"github.com/volodymyrdovhan/abri/internal/rulepack"
	"github.com/volodymyrdovhan/abri/internal/rules"
	rulefiles "github.com/volodymyrdovhan/abri/rules"
)

func shippedEngine(t *testing.T) *rules.Engine {
	t.Helper()
	pack, err := rulepack.Loader{FS: rulefiles.Files}.Load()
	if err != nil {
		t.Fatal(err)
	}
	e, err := rules.Compile(pack)
	if err != nil {
		t.Fatal(err)
	}
	return e
}

func TestVerifiedRange(t *testing.T) {
	e := shippedEngine(t)
	for version, want := range map[string]string{
		"": "unknown", "latest": "unknown", "2.1": "older", "2.1.256": "older", "2.1.257": "in-range",
		"2.1.292": "in-range", "2.1.307": "in-range", "2.1.319": "in-range", "2.1.324": "in-range", "2.1.325": "in-range",
		"2.1.326": "newer", "3.0.0": "newer",
	} {
		if got := verified(e, facts.AgentClaudeCode, version); got != want {
			t.Errorf("verified(%q) = %s, want %s", version, got, want)
		}
	}
}

// versionAgent is an agent that reports a version and an agent.version fact.
type versionAgent struct {
	res facts.AgentResult
	got facts.ScanRequest
}

func (*versionAgent) Name() string { return "claude-code" }

func (a *versionAgent) Scan(_ context.Context, req facts.ScanRequest) (facts.AgentResult, error) {
	a.got = req
	return a.res, nil
}

type fakeRules struct{ pack rules.PackDefinition }

func (f fakeRules) Load() (rules.PackDefinition, error) { return f.pack, nil }

type fakePlatform struct{}

func (fakePlatform) Info(context.Context) (facts.Platform, error) {
	return facts.Platform{OS: "macos", Version: "test"}, nil
}

func TestVersionFromAgent(t *testing.T) {
	pack, err := rulepack.Loader{FS: rulefiles.Files}.Load()
	if err != nil {
		t.Fatal(err)
	}
	launcher := facts.Launcher{Path: "~/.local/bin/claude", Kind: facts.LauncherNative, Version: "2.1.400", Source: "link-target", Evidence: facts.EvidenceInferred, State: facts.StatePresent}
	agent := &versionAgent{res: facts.AgentResult{
		Version: "2.1.400", VersionSource: "link-target", Launchers: []facts.Launcher{launcher},
		Contexts: []facts.Context{{ID: "ctx", Agent: "claude-code"}},
		Facts: []facts.Fact{facts.NewFact(facts.KindAgentVersion, "ctx", "claude-code",
			map[string]any{"version": "2.1.400"}, facts.Evidence{State: facts.EvidenceInferred})},
	}}
	scanner := Scanner{
		Rules: fakeRules{pack}, Platform: fakePlatform{}, Agents: []Agent{agent}, Version: "test",
		Now: func() time.Time { return time.Date(2026, 10, 27, 0, 0, 0, 0, time.UTC) }, Log: slog.New(slog.DiscardHandler),
	}
	scan, err := scanner.Scan(context.Background(), Request{Env: map[string]string{"PATH": "/x"}})
	if err != nil {
		t.Fatal(err)
	}
	if agent.got.Env["PATH"] != "/x" {
		t.Errorf("the agent did not receive the search path: %v", agent.got.Env)
	}
	if len(scan.Agents) != 1 {
		t.Fatalf("agents = %+v", scan.Agents)
	}
	a := scan.Agents[0]
	if a.Version != "2.1.400" || a.Verified != "newer" || a.VersionSource != "link-target" || len(a.Launchers) != 1 || a.State != facts.StatePresent {
		t.Errorf("agent = %+v", a)
	}
	if got := scan.Facts[0].Attrs["verified"]; got != "newer" {
		t.Errorf("the version fact's verified = %v, want newer", got)
	}

	t.Run("an unknown version is reported with its reason", func(t *testing.T) {
		agent.res.Version, agent.res.VersionSource, agent.res.VersionReason, agent.res.Launchers = "", "", facts.ReasonNoLauncherFound, nil
		agent.res.Facts = []facts.Fact{facts.NewFact(facts.KindAgentVersion, "ctx", "claude-code", map[string]any{"version": "unknown"}, facts.Evidence{State: facts.EvidenceUnknown})}
		scan, err := scanner.Scan(context.Background(), Request{})
		if err != nil {
			t.Fatal(err)
		}
		a := scan.Agents[0]
		if a.Version != "unknown" || a.Verified != "unknown" || a.VersionReason != facts.ReasonNoLauncherFound {
			t.Errorf("agent = %+v", a)
		}
		if scan.Facts[0].Attrs["verified"] != "unknown" {
			t.Errorf("verified = %v", scan.Facts[0].Attrs["verified"])
		}
	})
}

// identityAgent reports a scan result with identities under a scheme.
func identityAgent(name string, scheme int, names string, ids facts.Identities) *versionAgent {
	return &versionAgent{res: facts.AgentResult{
		Contexts:   []facts.Context{{ID: "ctx-" + name, Agent: name}},
		Identities: ids, IdentityScheme: scheme, NameList: names,
	}}
}

func TestRunReturnsIdentitiesBesideTheScan(t *testing.T) {
	pack, err := rulepack.Loader{FS: rulefiles.Files}.Load()
	if err != nil {
		t.Fatal(err)
	}
	first := facts.Identities{"a": facts.NewIdentity(facts.ContentIdentityObserved, "", "HASHA", "")}
	other := facts.Identities{"b": facts.NewIdentity(facts.ContentIdentityObserved, "", "HASHB", "")}
	same := facts.Identities{"c": facts.NewIdentity(facts.ContentIdentityObserved, "", "HASHC", "")}
	scanner := Scanner{
		Rules: fakeRules{pack}, Platform: fakePlatform{}, Version: "test",
		Agents: []Agent{identityAgent("one", 1, "n1", first), identityAgent("two", 2, "n1", other), identityAgent("three", 1, "n1", same)},
		Now:    func() time.Time { return time.Date(2026, 11, 4, 0, 0, 0, 0, time.UTC) }, Log: slog.New(slog.DiscardHandler),
	}
	out, err := scanner.Run(context.Background(), Request{})
	if err != nil {
		t.Fatal(err)
	}
	if out.Scheme != 1 || out.NameList != "n1" || len(out.Identities) != 2 || out.Identities["a"].ContentHash() != "HASHA" || out.Identities["c"].ContentHash() != "HASHC" {
		t.Errorf("identities = %v scheme %d names %q", out.Identities, out.Scheme, out.NameList)
	}
	if _, left := out.Identities["b"]; left {
		t.Error("identities computed under another scheme must be left out")
	}
	plain, err := scanner.Scan(context.Background(), Request{})
	if err != nil || len(plain.Agents) != 3 {
		t.Fatalf("Scan must still return the scan: %v %d", err, len(plain.Agents))
	}
	if again, _ := scanner.Run(context.Background(), Request{}); again.Scan.Agents[0].Name != plain.Agents[0].Name {
		t.Error("Scan and Run must give the same scan")
	}
}

// scopeAgent is an agent that reports its scope with its scan and counts how often it is asked
// to scan and to resolve its scope.
type scopeAgent struct {
	scanErr       error
	scans, scopes int
}

func (*scopeAgent) Name() string { return "claude-code" }

func (a *scopeAgent) Scan(context.Context, facts.ScanRequest) (facts.AgentResult, error) {
	a.scans++
	return facts.AgentResult{Scope: facts.AgentScope{Homes: []string{"/h"}, Projects: []string{"/p"}}}, a.scanErr
}

func (a *scopeAgent) Scope(facts.ScanRequest) ([]string, []string, error) {
	a.scopes++
	return []string{"/h"}, []string{"/p"}, nil
}

// TestScopeIsResolvedOnce (spec FR-613): a scan takes its scope from the agent's scan and never asks
// the agent to resolve it again; `diff`, which does not scan, asks once; a scan that failed is
// partial and names no scope.
func TestScopeIsResolvedOnce(t *testing.T) {
	pack, err := rulepack.Loader{FS: rulefiles.Files}.Load()
	if err != nil {
		t.Fatal(err)
	}
	scanner := func(a Agent) Scanner {
		return Scanner{
			Rules: fakeRules{pack}, Platform: fakePlatform{}, Agents: []Agent{a}, Version: "test",
			Now: func() time.Time { return time.Date(2026, 10, 27, 0, 0, 0, 0, time.UTC) }, Log: slog.New(slog.DiscardHandler),
		}
	}

	agent := &scopeAgent{}
	out, err := scanner(agent).Run(context.Background(), Request{})
	if err != nil || out.Scan.Partial {
		t.Fatalf("partial = %v, err = %v", out.Scan.Partial, err)
	}
	if agent.scans != 1 || agent.scopes != 0 {
		t.Errorf("Run called Scan %d and Scope %d times, want 1 and 0", agent.scans, agent.scopes)
	}
	if !slices.Equal(out.Homes, []string{"/h"}) || !slices.Equal(out.Projects, []string{"/p"}) {
		t.Errorf("selection = %v %v, want the scan's own scope", out.Homes, out.Projects)
	}

	agent = &scopeAgent{}
	sel, err := scanner(agent).Scope(Request{})
	if err != nil || agent.scopes != 1 || agent.scans != 0 || !slices.Equal(sel.Homes, []string{"/h"}) {
		t.Errorf("Scope: %v, Scope called %d and Scan %d times, homes %v", err, agent.scopes, agent.scans, sel.Homes)
	}

	agent = &scopeAgent{scanErr: errors.New("no location table row")}
	out, err = scanner(agent).Run(context.Background(), Request{})
	if err != nil || !out.Scan.Partial || len(out.Homes) != 0 || agent.scopes != 0 {
		t.Errorf("a failed scan: partial = %v, homes %v, Scope called %d times, err = %v", out.Scan.Partial, out.Homes, agent.scopes, err)
	}
}

package report

import (
	"bytes"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/volodymyrdovhan/abri/internal/facts"
)

func sampleScan() facts.Scan {
	ctx := facts.Context{ID: "c1", Session: facts.SessionHeadless}
	return facts.Scan{
		Tool:       facts.Tool{Name: "abri", Version: "dev"},
		RulePack:   facts.RulePack{Version: "0.1.0", RuleCount: 2},
		ScannedAt:  time.Date(2026, 10, 26, 12, 0, 0, 0, time.UTC),
		Platform:   facts.Platform{OS: "macos", Version: "26.0"},
		Agents:     []facts.Agent{{Name: "claude-code", Version: "unknown", State: facts.StatePresent}},
		Scope:      facts.Scope{ConfigHomes: []facts.Home{{Path: "~/.claude-personal", Assessed: true}, {Path: "~/.claude", Note: facts.HomeNotSelected}}},
		Contexts:   []facts.Context{ctx},
		Configured: true,
		Findings: []facts.Finding{
			{
				Rule: facts.RuleRef{ID: "CC-EXEC-001", Version: 1}, Title: "Claude Code may run arbitrary commands without asking",
				Context: "c1", Outcome: facts.OutcomeFinding, Severity: facts.SeverityHigh, Evidence: facts.EvidenceInferred,
				Consequence: "ai-permissions", Explain: facts.Explain{Simple: "Simple text."},
				Sources:     []facts.FindingSource{{Path: "~/.claude-personal/settings.json", Key: "permissions.allow: Bash", Decides: true}},
				Limitations: []string{"A finding limitation."},
			},
			{
				Rule: facts.RuleRef{ID: "CC-MODE-001", Version: 1}, Context: "c1", Outcome: facts.OutcomeUnknown,
				Reason: facts.ReasonManagedProfile, Severity: facts.SeverityHigh, Consequence: "ai-permissions",
			},
		},
		Limitations: []string{"A scan limitation."},
	}
}

func TestTerminalLayout(t *testing.T) {
	var out bytes.Buffer
	if err := (Terminal{}).Render(&out, sampleScan()); err != nil {
		t.Fatal(err)
	}
	want := `Abri dev, rule pack 0.1.0, scanned 2026-10-26 12:00:00 UTC
macOS 26.0; Claude Code version unknown

Configuration homes
  assessed      ~/.claude-personal
  not assessed  ~/.claude (not selected, not read)
Projects: none named

What the AI may do without asking
  HIGH (evidence: inferred)  Claude Code may run arbitrary commands without asking
    In: your account, claude -p runs
    Rule: CC-EXEC-001 v1
    Guide: https://abriscan.com/checks/cc-exec-001/
    From: ~/.claude-personal/settings.json, permissions.allow: Bash (decides)
    Simple text.

Could not decide
  CC-MODE-001 v1, your account, claude -p runs: a managed configuration profile is present, and Abri does not read it
    About this check: https://abriscan.com/checks/cc-mode-001/

Limitations
  - A scan limitation.
  - A finding limitation.
`
	if got := out.String(); got != want {
		t.Fatalf("terminal output:\n%s\nwant:\n%s", got, want)
	}

	none := sampleScan()
	none.Findings, none.Configured = nil, false
	out.Reset()
	_ = Terminal{}.Render(&out, none)
	if !strings.Contains(out.String(), "No Claude Code configuration found.") {
		t.Fatalf("unconfigured scan:\n%s", out.String())
	}
}

func TestColourRules(t *testing.T) {
	var plain, coloured bytes.Buffer
	_ = Terminal{}.Render(&plain, sampleScan())
	_ = Terminal{Colour: true}.Render(&coloured, sampleScan())
	if strings.Contains(plain.String(), "\x1b") {
		t.Fatal("colour off must emit no escape sequence")
	}
	if !strings.Contains(coloured.String(), "\x1b[31mHIGH\x1b[0m") {
		t.Fatal("colour on must colour the severity word")
	}
}

func TestHostileStringsAreEscaped(t *testing.T) {
	s := sampleScan()
	s.Findings[0].Sources[0].Key = "permissions.allow: Bash(\x1b]0;pwned\x07)"
	s.Scope.Projects = []string{"~/evil\u202eproject"}
	var out bytes.Buffer
	_ = Terminal{}.Render(&out, s)
	for _, r := range out.String() {
		if r != '\n' && hidden(r) {
			t.Fatalf("raw hidden character %U in output", r)
		}
	}
}

func TestExtensionInventoryEscapesNames(t *testing.T) {
	s := sampleScan()
	s.Facts = []facts.Fact{facts.NewFact(facts.KindMCPServer, "c1", "subject", map[string]any{"name": "bad\x1bname", "applies": "unknown", "source": "file\x1bpath"}, facts.Evidence{})}
	var out bytes.Buffer
	if err := (Terminal{}).Render(&out, s); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(out.String(), "MCP servers and hooks") || strings.Contains(out.String(), "\x1b") || !strings.Contains(out.String(), "unknown") {
		t.Fatalf("inventory: %s", out.String())
	}
}

func TestExtensionRouteInventory(t *testing.T) {
	s := sampleScan()
	s.Facts = []facts.Fact{facts.NewFact(facts.KindExtensionRoute, "c1", "route", map[string]any{"kind": "http-hook", "state": "unknown", "host": "host\x1bname"}, facts.Evidence{})}
	var out bytes.Buffer
	if err := (Terminal{}).Render(&out, s); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(out.String(), "Extension outbound routes") || strings.Contains(out.String(), "\x1b") {
		t.Fatalf("route inventory: %s", out.String())
	}
}

// coverageScan is a scan of one assessed home with one project, the facts a 2a scan produces and a
// second launcher.
func coverageScan() facts.Scan {
	s := sampleScan()
	s.Findings = nil
	s.Scope.ConfigHomes = []facts.Home{
		{Path: "~/.claude", Assessed: true, Managed: &facts.ManagedPolicy{State: facts.StateNotFound, Supplier: "none", Sources: []string{}, Lower: []string{}}},
		{Path: "~/.claude-work", Note: facts.HomeNotSelected},
		{Path: "~/.claude-another", Note: facts.HomeNamedInSettings},
	}
	s.Scope.Projects = []string{"~/p/app"}
	s.Agents = []facts.Agent{{
		Name: "claude-code", Version: "2.1.292", Verified: "in-range", State: facts.StatePresent, VersionSource: "link-target",
		Launchers: []facts.Launcher{
			{Path: "~/.local/bin/claude", Kind: facts.LauncherNative, Version: "2.1.292", State: facts.StatePresent},
			{Path: "/usr/local/bin/claude", Kind: facts.LauncherUnmapped, Version: "unknown", State: facts.StateUnknown, Reason: facts.ReasonLauncherUnmapped},
		},
	}}
	s.Contexts = []facts.Context{
		{ID: "u", ConfigHome: "~/.claude", Session: facts.SessionInteractive},
		{ID: "p", ConfigHome: "~/.claude", Project: "~/p/app", Session: facts.SessionInteractive, Trusted: "true"},
		{ID: "ph", ConfigHome: "~/.claude", Project: "~/p/app", Session: facts.SessionHeadless, Trusted: "false"},
	}
	s.Facts = []facts.Fact{
		{Kind: facts.KindAgentVersion, Context: "u", Attrs: map[string]any{"updates": []any{
			map[string]any{"path": "~/.local/bin/claude", "mode": "automatic", "channel": "stable"},
			map[string]any{"path": "/usr/local/bin/claude", "mode": "unknown", "reason": "launcher-unmapped"},
		}}},
		{Kind: facts.KindProjectUnassessed, Context: "u", Attrs: map[string]any{"path": "/z/last", "state": "unassessed"}},
		{Kind: facts.KindProjectUnassessed, Context: "u", Attrs: map[string]any{"path": "/a/first", "state": "unassessed"}},
	}
	return s
}

func TestHeaderVersion(t *testing.T) {
	var out bytes.Buffer
	_ = Terminal{}.Render(&out, coverageScan())
	got := out.String()
	for _, want := range []string{
		"macOS 26.0; Claude Code version 2.1.292, inside the range Abri has checked\n",
		"  found from the link target of ~/.local/bin/claude (inferred)\n",
		"  also on the search path: /usr/local/bin/claude (version not read)\n",
		"                managed settings: none found\n",
		"                updates: ~/.local/bin/claude: updates itself, channel stable\n",
		"                updates: /usr/local/bin/claude: not known (the claude program is not in an install layout Abri reads)\n",
	} {
		if !strings.Contains(got, want) {
			t.Errorf("output lacks %q:\n%s", want, got)
		}
	}
	for verified, want := range map[string]string{"newer": ", newer than the range Abri has checked", "older": ", older than the range Abri has checked"} {
		s := coverageScan()
		s.Agents[0].Verified = verified
		out.Reset()
		_ = Terminal{}.Render(&out, s)
		if !strings.Contains(out.String(), "version 2.1.292"+want+"\n") {
			t.Errorf("%s: header = %s", verified, out.String())
		}
	}
	s := coverageScan()
	s.Agents[0] = facts.Agent{Name: "claude-code", Version: "unknown", Verified: "unknown", State: facts.StatePresent, VersionReason: facts.ReasonNoLauncherFound}
	out.Reset()
	_ = Terminal{}.Render(&out, s)
	if !strings.Contains(out.String(), "Claude Code version unknown\n  version not read: no claude program was found on the search path\n") {
		t.Errorf("unknown version:\n%s", out.String())
	}
}

func TestTrustLines(t *testing.T) {
	var out bytes.Buffer
	_ = Terminal{}.Render(&out, coverageScan())
	if !strings.Contains(out.String(), "  ~/p/app (workspace trust: trusted)\n") {
		t.Errorf("trusted project:\n%s", out.String())
	}
	cases := map[string]struct {
		trusted string
		reason  facts.Reason
		want    string
	}{
		"not trusted": {"false", "", "not trusted"},
		"unknown":     {"unknown", facts.ReasonRepositoryRootUnknown, "unknown (the folder's git repository root could not be decided"},
	}
	for name, tt := range cases {
		s := coverageScan()
		s.Contexts[1].Trusted, s.Contexts[1].TrustReason = tt.trusted, tt.reason
		out.Reset()
		_ = Terminal{}.Render(&out, s)
		if !strings.Contains(out.String(), "(workspace trust: "+tt.want) {
			t.Errorf("%s:\n%s", name, out.String())
		}
	}
	t.Run("homes that disagree are named", func(t *testing.T) {
		s := coverageScan()
		s.Contexts = append(s.Contexts, facts.Context{ID: "p2", ConfigHome: "~/.claude-work", Project: "~/p/app", Session: facts.SessionInteractive, Trusted: "false"})
		out.Reset()
		_ = Terminal{}.Render(&out, s)
		if !strings.Contains(out.String(), "(workspace trust: trusted in ~/.claude; not trusted in ~/.claude-work)") {
			t.Errorf("output:\n%s", out.String())
		}
	})
}

func TestUnassessedList(t *testing.T) {
	var out bytes.Buffer
	_ = Terminal{}.Render(&out, coverageScan())
	got := out.String()
	list := "\nProjects Claude Code has used that were not named (not assessed, not read)\n  /a/first\n  /z/last\n"
	if !strings.Contains(got, list) {
		t.Errorf("the unassessed projects must be listed in path order:\n%s", got)
	}
	if homes := "  not assessed  ~/.claude-another (named in settings, not read)\n  not assessed  ~/.claude-work (not selected, not read)\n"; !strings.Contains(got, homes) {
		t.Errorf("unassessed homes must be listed in path order:\n%s", got)
	}

	s := coverageScan()
	s.Facts = []facts.Fact{{Kind: facts.KindProjectUnassessed, Context: "u", Attrs: map[string]any{"path": "", "state": "unknown", "reason": "malformed"}}}
	out.Reset()
	_ = Terminal{}.Render(&out, s)
	if !strings.Contains(out.String(), "  could not be listed: a configuration file or field is malformed\n") {
		t.Errorf("an unreadable state file is one entry, never an empty list:\n%s", out.String())
	}

	s = coverageScan()
	s.Facts = nil
	out.Reset()
	_ = Terminal{}.Render(&out, s)
	if strings.Contains(out.String(), "were not named") {
		t.Errorf("nothing to list, nothing added:\n%s", out.String())
	}

	t.Run("several homes are labelled", func(t *testing.T) {
		s := coverageScan()
		s.Contexts = append(s.Contexts, facts.Context{ID: "w", ConfigHome: "~/.claude-work", Session: facts.SessionInteractive})
		s.Facts = append(s.Facts, facts.Fact{Kind: facts.KindProjectUnassessed, Context: "w", Attrs: map[string]any{"path": "/b/other", "state": "unassessed"}})
		out.Reset()
		_ = Terminal{}.Render(&out, s)
		if !strings.Contains(out.String(), "  in ~/.claude\n    /a/first\n    /z/last\n  in ~/.claude-work\n    /b/other\n") {
			t.Errorf("output:\n%s", out.String())
		}
	})
}

func TestCoverageFindingsHaveNoSession(t *testing.T) {
	s := coverageScan()
	s.Findings = []facts.Finding{{
		Rule: facts.RuleRef{ID: "CC-VER-001", Version: 1}, Title: "Claude Code is a version Abri has not checked", Category: "coverage",
		Context: "u", Outcome: facts.OutcomeFinding, Severity: facts.SeverityInfo, Evidence: facts.EvidenceInferred,
		Consequence: "ai-permissions", Explain: facts.Explain{Simple: "Simple."},
	}}
	var out bytes.Buffer
	_ = Terminal{}.Render(&out, s)
	// The boundaries block names the sessions it applies to; the finding itself does not.
	findings, _, _ := strings.Cut(out.String(), "Boundaries found")
	if !strings.Contains(findings, "    In: configuration home ~/.claude\n") || strings.Contains(findings, "interactive sessions") {
		t.Errorf("a coverage finding is about the home, not a session:\n%s", out.String())
	}
}

func TestManagedText(t *testing.T) {
	tests := map[string]struct {
		m    facts.ManagedPolicy
		want string
	}{
		"none found": {facts.ManagedPolicy{State: facts.StateNotFound, Supplier: "none"}, "none found"},
		"files":      {facts.ManagedPolicy{State: facts.StatePresent, Supplier: "files", Sources: []string{"/m/managed-settings.json", "/m/managed-settings.d/10.json"}}, "/m/managed-settings.json, /m/managed-settings.d/10.json"},
		"cache and lower": {
			facts.ManagedPolicy{State: facts.StatePresent, Supplier: "cache", Sources: []string{"~/.claude/remote-settings.json"}, Lower: []string{"/m/managed-settings.json"}},
			"server-managed settings (~/.claude/remote-settings.json); lower sources: /m/managed-settings.json",
		},
		"empty": {facts.ManagedPolicy{State: facts.StatePresent, Supplier: "none", Sources: []string{"/m/managed-settings.json"}}, "found, but it sets no policy (/m/managed-settings.json)"},
		"unknown": {
			facts.ManagedPolicy{State: facts.StateUnknown, Reason: facts.ReasonManagedProfile, Supplier: "none", Sources: []string{"com.anthropic.claudecode"}},
			"could not be decided: a managed configuration profile is present, and Abri does not read it (com.anthropic.claudecode)",
		},
	}
	for name, tt := range tests {
		if got := managedText(&tt.m); got != tt.want {
			t.Errorf("%s: %q, want %q", name, got, tt.want)
		}
	}
}

func TestNewStringsAreEscaped(t *testing.T) {
	s := coverageScan()
	s.Scope.ConfigHomes[0].Managed = &facts.ManagedPolicy{State: facts.StatePresent, Supplier: "files", Sources: []string{"/m/\x1b[31m.json"}}
	s.Facts[1].Attrs["path"] = "/evil/\u202eproject\x1b]0;x\x07"
	s.Agents[0].Launchers[1].Path = "/bin/\x1b[2Jclaude"
	s.Contexts[1].TrustReason, s.Contexts[1].Trusted = "", "unknown"
	var out bytes.Buffer
	_ = Terminal{}.Render(&out, s)
	for _, r := range out.String() {
		if r != '\n' && hidden(r) {
			t.Fatalf("raw hidden character %U in output:\n%s", r, out.String())
		}
	}
}

func TestCoverageFindingsDoNotReplaceTheSummary(t *testing.T) {
	coverage := facts.Finding{
		Rule: facts.RuleRef{ID: "CC-SCOPE-001", Version: 1}, Title: "Some projects were not assessed", Category: "coverage",
		Context: "u", Outcome: facts.OutcomeFinding, Severity: facts.SeverityInfo, Evidence: facts.EvidenceUnknown,
		Consequence: "ai-permissions", Explain: facts.Explain{Simple: "Simple."},
	}
	for name, tt := range map[string]struct {
		configured bool
		want       string
	}{
		"unconfigured": {false, "No Claude Code configuration found.\n\nWhat the AI may do without asking\n  INFO"},
		"configured":   {true, "No findings.\n\nWhat the AI may do without asking\n  INFO"},
	} {
		s := coverageScan()
		s.Configured, s.Findings = tt.configured, []facts.Finding{coverage}
		var out bytes.Buffer
		_ = Terminal{}.Render(&out, s)
		if !strings.Contains(out.String(), tt.want) {
			t.Errorf("%s:\n%s", name, out.String())
		}
	}
	s := coverageScan()
	s.Findings = []facts.Finding{coverage, sampleScan().Findings[0]}
	var out bytes.Buffer
	_ = Terminal{}.Render(&out, s)
	if strings.Contains(out.String(), "No findings.") {
		t.Errorf("a substantive finding is listed with the others:\n%s", out.String())
	}
}

func TestWaitingRules(t *testing.T) {
	s := coverageScan()
	s.Contexts[1].Trusted = "false"
	s.Facts = append(s.Facts,
		facts.Fact{Kind: facts.KindCapabilityShell, Context: "p", Attrs: map[string]any{"waiting": []string{"Bash in ~/p/app/.claude/settings.json"}}},
		facts.Fact{Kind: facts.KindCapabilityShell, Context: "ph", Attrs: map[string]any{"waiting": []string{"Bash in headless-ignored"}}},
	)
	var out bytes.Buffer
	_ = Terminal{}.Render(&out, s)
	want := "  ~/p/app (workspace trust: not trusted)\n    waiting for trust: allow rule Bash in ~/p/app/.claude/settings.json (does not apply until you trust the folder)\n"
	if !strings.Contains(out.String(), want) || strings.Contains(out.String(), "headless-ignored") {
		t.Errorf("only the interactive context's waiting rules are listed:\n%s", out.String())
	}
}

func sensitiveScan() facts.Scan {
	s := sampleScan()
	s.Sources = []facts.Source{
		{ID: "a", Path: "~/.ssh/id_ed25519", Scope: facts.ScopeUser, Role: facts.RoleSensitive, State: facts.StatePresent},
		{ID: "b", Path: "~/.aws/credentials", Scope: facts.ScopeUser, Role: facts.RoleSensitive, State: facts.StatePresent, Reason: facts.ReasonACLNotRead},
		{ID: "c", Path: "~/.ssh/id_rsa", Scope: facts.ScopeUser, Role: facts.RoleSensitive, State: facts.StatePresent, Reason: facts.ReasonSensitiveLinkNotFollowed},
		{ID: "d", Path: "~/.kube/config", Scope: facts.ScopeUser, Role: facts.RoleSensitive, State: facts.StateNotFound},
		{ID: "e", Path: "~/.docker/config.json", Scope: facts.ScopeUser, Role: facts.RoleSensitive, State: facts.StateUnknown, Reason: facts.ReasonUnreadable},
		{ID: "f", Path: "~/.claude/settings.json", Scope: facts.ScopeUser, Role: facts.RoleSettings, State: facts.StatePresent},
	}
	return s
}

func TestRenderSensitiveLines(t *testing.T) {
	var out bytes.Buffer
	if err := (Terminal{}).Render(&out, sensitiveScan()); err != nil {
		t.Fatal(err)
	}
	got := out.String()
	want := `Credential locations (only whether each exists and who may read it; nothing is opened)
  found    ~/.aws/credentials (the file permissions do not allow this user, and Abri does not read access control lists, which could still allow access)
  unknown  ~/.docker/config.json (a settings file cannot be read)
  found    ~/.ssh/id_ed25519 (you can read it)
  link     ~/.ssh/id_rsa (the path leads through a symbolic link, which Abri does not follow)
  not found: 1 of 5 locations checked
`
	if !strings.Contains(got, want) {
		t.Errorf("credential block missing or changed:\n%s", got)
	}
	if strings.Contains(got, "kube") || strings.Contains(got, "settings.json\n  not found") {
		t.Errorf("an absent location must not be listed:\n%s", got)
	}
}

func TestRenderSensitiveLinesEscapesPaths(t *testing.T) {
	s := sensitiveScan()
	s.Sources = []facts.Source{{ID: "a", Path: "~/.ssh/\x1b[31mid\u202e", Scope: facts.ScopeUser, Role: facts.RoleSensitive, State: facts.StatePresent}}
	var out bytes.Buffer
	if err := (Terminal{}).Render(&out, s); err != nil {
		t.Fatal(err)
	}
	if strings.ContainsAny(out.String(), "\x1b\u202e") {
		t.Errorf("raw control characters reached the terminal: %q", out.String())
	}
}

func TestRenderAbsentLocationsAreNotFindingSources(t *testing.T) {
	s := sampleScan()
	s.Findings[0].Sources = append(s.Findings[0].Sources, facts.FindingSource{Path: "~/.kube/config", Key: "not found", Scope: facts.ScopeUser})
	var out bytes.Buffer
	if err := (Terminal{}).Render(&out, s); err != nil {
		t.Fatal(err)
	}
	if strings.Contains(out.String(), ".kube") {
		t.Errorf("an absent location was listed as a source:\n%s", out.String())
	}
}

func TestRenderWaitingDirectories(t *testing.T) {
	s := sampleScan()
	s.Scope.Projects = []string{"~/p"}
	s.Contexts = append(s.Contexts, facts.Context{ID: "p1", Project: "~/p", Session: facts.SessionInteractive, Trusted: "false"})
	s.Facts = []facts.Fact{{
		Kind: facts.KindDirectoryAdditional, Context: "p1",
		Attrs: map[string]any{"path": "~", "source": "~/p/.claude/settings.json", "applies": "waiting-for-trust"},
	}}
	var out bytes.Buffer
	if err := (Terminal{}).Render(&out, s); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(out.String(), "    waiting for trust: additional folder ~ in ~/p/.claude/settings.json (does not apply until you trust the folder)") {
		t.Errorf("missing waiting line:\n%s", out.String())
	}
}

func TestReasonTexts(t *testing.T) {
	for _, r := range []facts.Reason{
		facts.ReasonUnresolvableDirectory, facts.ReasonSensitiveLinkNotFollowed, facts.ReasonACLNotRead,
		facts.ReasonRetryUnderReadBlock, facts.ReasonPlanBypassUnknown, facts.ReasonHostnameUnresolved,
	} {
		if text := reason(r); text == string(r) {
			t.Errorf("reason %q has no plain-words text", r)
		}
	}
}

func pluginFact(kind, ctx, subject string, attrs map[string]any) facts.Fact {
	return facts.NewFact(kind, ctx, subject, attrs, facts.Evidence{Sources: []facts.SourceRef{{Source: "rec", Key: "plugins.x[0] #0"}}})
}

func TestFR3B10TerminalInventory(t *testing.T) {
	s := sampleScan()
	s.Sources = []facts.Source{{ID: "rec", Path: "~/.claude/plugins/installed_plugins.json"}}
	s.Contexts = []facts.Context{
		{ID: "c1", ConfigHome: "~/.claude", Session: facts.SessionInteractive},
		{ID: "c2", ConfigHome: "~/.claude", Session: facts.SessionHeadless},
		{ID: "c3", ConfigHome: "~/.claude", Project: "~/p", Session: facts.SessionInteractive},
	}
	enabled := map[string]any{"name": "bad\x1bname", "marketplace": "m", "scope": "user", "applies": "yes", "enabled": "yes", "installed": "recorded", "components": []any{"skill review", "agent \x1bx"}}
	varies := map[string]any{"name": "other", "marketplace": "m", "scope": "user", "applies": "yes", "enabled": "yes", "installed": "recorded"}
	unknown := map[string]any{"name": "other", "marketplace": "m", "scope": "user", "applies": "unknown", "enabled": "yes", "installed": "recorded", "reason": string(facts.ReasonPluginPolicyUnproven)}
	s.Facts = []facts.Fact{
		pluginFact(facts.KindPlugin, "c1", "plugin:0:a", enabled),
		pluginFact(facts.KindPlugin, "c2", "plugin:0:a", enabled),
		pluginFact(facts.KindPlugin, "c3", "plugin:0:a", enabled),
		pluginFact(facts.KindPlugin, "c1", "plugin:1:b", varies),
		pluginFact(facts.KindPlugin, "c3", "plugin:1:b", unknown),
		pluginFact(facts.KindMarketplace, "c1", "marketplace:0:m", map[string]any{"name": "m\x1b", "kind": "github", "repo": "o/r", "autoUpdate": "on", "state": "present"}),
		pluginFact(facts.KindMarketplace, "c2", "marketplace:0:m", map[string]any{"name": "m\x1b", "kind": "github", "repo": "o/r", "autoUpdate": "on", "state": "present"}),
	}
	var out bytes.Buffer
	if err := (Terminal{}).Render(&out, s); err != nil {
		t.Fatal(err)
	}
	text := out.String()
	for _, want := range []string{
		"Plugins and marketplaces\n",
		"  plugin bad\\x1bname from m (user): enabled\n",
		"    From: ~/.claude/plugins/installed_plugins.json, plugins.x[0] #0\n",
		"  marketplace m\\x1b (github o/r): automatic updates on\n",
		"  plugin other from m (user): varies by context: enabled in ",
		"unknown (a managed marketplace or plugin policy may apply",
	} {
		if !strings.Contains(text, want) {
			t.Errorf("missing %q in:\n%s", want, text)
		}
	}
	if n := strings.Count(text, "plugin bad"); n != 1 {
		t.Errorf("a record appears once however many contexts it is in, got %d", n)
	}
	if n := strings.Count(text, "marketplace m"); n != 1 {
		t.Errorf("a marketplace appears once, got %d", n)
	}
	if strings.ContainsRune(text, 0x1b) {
		t.Error("a raw escape reached the terminal")
	}
	hostile := s
	hostile.Contexts = append(slices.Clone(s.Contexts[:2]), facts.Context{ID: "c3", ConfigHome: "~/.claude", Project: "~/p\x1b]0;x\x07", Session: facts.SessionInteractive})
	var hostileOut bytes.Buffer
	if err := (Terminal{}).Render(&hostileOut, hostile); err != nil {
		t.Fatal(err)
	}
	if strings.ContainsAny(hostileOut.String(), "\x1b\x07") || !strings.Contains(hostileOut.String(), "varies by context") {
		t.Errorf("a hostile project path must be escaped where contexts differ:\n%s", hostileOut.String())
	}
	if strings.Contains(text, "skill review") {
		t.Error("declared components belong behind --versions")
	}

	versionOf := func(ctx, component, name, state, version string) facts.Fact {
		return facts.NewFact(facts.KindComponentVersion, ctx, "version:"+component+":"+name, map[string]any{
			"component": component, "name": name, "plugin": "bad\x1bname@m", "position": 0, "state": state, "version": version,
			"source": "manifest", "conflict": false, "reason": string(facts.ReasonVersionNotRecorded),
		}, facts.Evidence{})
	}
	plugin := enabled
	plugin["plugin"], plugin["position"] = "bad\x1bname@m", 0
	s.Facts = []facts.Fact{
		pluginFact(facts.KindPlugin, "c1", "plugin:0:a", plugin),
		versionOf("c1", "skill", "review", "unknown", ""),
		versionOf("c1", "agent", "\x1bx", "configured", "2.0"),
	}
	s.Facts[0].Attrs["position"] = 0
	var detailed bytes.Buffer
	if err := (Terminal{Versions: true}).Render(&detailed, s); err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"    skill review: version unknown (no version is recorded for this)\n", "    agent \\x1bx: version 2.0 (configured, manifest)\n"} {
		if !strings.Contains(detailed.String(), want) {
			t.Errorf("--versions is missing %q in:\n%s", want, detailed.String())
		}
	}
	if strings.ContainsRune(detailed.String(), 0x1b) {
		t.Error("a raw escape reached the component detail")
	}
}

func TestVersionText(t *testing.T) {
	fact := func(attrs map[string]any) facts.Fact {
		return facts.NewFact(facts.KindComponentVersion, "c", "s", attrs, facts.Evidence{})
	}
	tests := []struct {
		name  string
		attrs map[string]any
		want  string
	}{
		{"configured", map[string]any{"state": "configured", "version": "1.0", "source": "manifest"}, "version 1.0 (configured, manifest)"},
		{"inferred", map[string]any{"state": "inferred", "version": "1.0", "source": "installation record"}, "version 1.0 (inferred, installation record)"},
		{"withheld", map[string]any{"state": "withheld", "version": "must-not-show"}, "version withheld (identity)"},
		{"not computed", map[string]any{"state": "not-computed"}, "version not computed"},
		{"unknown", map[string]any{"state": "unknown", "reason": string(facts.ReasonStoreLayoutUnverified)}, "version unknown (the package runner's store is not opened, so the installed version is not known)"},
		{"conflict names every source", map[string]any{"state": "configured", "version": "1", "source": "manifest", "conflict": true, "sources": []any{
			map[string]any{"source": "manifest", "version": "1"}, map[string]any{"source": "installation record", "version": ""},
		}}, "version 1 (configured, manifest); sources disagree: manifest 1, installation record withheld"},
	}
	for _, tt := range tests {
		if got := versionText(fact(tt.attrs)); got != tt.want {
			t.Errorf("%s: %q, want %q", tt.name, got, tt.want)
		}
	}
}

func instrFact(ctx, subject string, attrs map[string]any) facts.Fact {
	return facts.NewFact(facts.KindInstruction, ctx, subject, attrs, facts.Evidence{Sources: []facts.SourceRef{{Source: "f", Key: "k"}}})
}

func TestFR3C13Terminal(t *testing.T) {
	s := sampleScan()
	s.Sources = []facts.Source{{ID: "f", Path: "~/p/CLAUDE.md"}}
	s.Contexts = []facts.Context{
		{ID: "c1", ConfigHome: "~/.claude", Session: facts.SessionInteractive},
		{ID: "c2", ConfigHome: "~/.claude", Project: "~/p", Session: facts.SessionInteractive},
	}
	file := func(kind, origin, path, phase, applies, because string) map[string]any {
		return map[string]any{"kind": kind, "origin": origin, "path": path, "phase": phase, "applies": applies, "because": because, "read": "present"}
	}
	agents := file("instruction", "project", "~/p/AGENTS.md", "startup", "no", "claude-md-present")
	s.Facts = []facts.Fact{
		instrFact("c2", "project:f:CLAUDE.md", file("instruction", "project", "~/p/CLAUDE.md", "startup", "yes", "")),
		instrFact("c2", "project:f:AGENTS.md", agents),
		instrFact("c1", "managed-inline:g", file("instruction", "managed-inline", "claudeMd", "startup", "yes", "")),
		instrFact("c1", "user:h:a", file("rule", "user", "~/.claude/rules/\x1b[31mevil\u202e.md", "on-demand", "conditional", "path-scoped")),
		instrFact("c1", "user:h:s", file("skill", "user", "~/.claude/skills/s/SKILL.md", "invocation", "conditional", "invoked")),
		instrFact("c2", "above:CLAUDE.md", map[string]any{"kind": "instruction", "origin": "above-root", "path": "~/CLAUDE.md", "phase": "startup", "applies": "yes", "read": "present"}),
		instrFact("c2", "project:u", map[string]any{"kind": "instruction", "origin": "project", "path": "~/p/.claude/CLAUDE.md", "phase": "startup", "applies": "unknown", "because": "may-be-excluded", "reason": "may-be-excluded", "read": "unknown", "readReason": "protected-target"}),
		instrFact("c2", "project:alias", map[string]any{"kind": "instruction", "origin": "project", "path": "~/p/alias.md", "phase": "startup", "applies": "yes", "alias": true, "read": "present"}),
		instrFact("c1", "plugin:0:s", map[string]any{"kind": "skill", "origin": "plugin", "pluginName": "tool", "path": "~/.claude/plugins/x/SKILL.md", "phase": "invocation", "applies": "no", "because": "plugin-disabled", "read": "present"}),
		// The same file seen in two contexts is one line.
		instrFact("c1", "user:h:s", file("skill", "user", "~/.claude/skills/s/SKILL.md", "invocation", "conditional", "invoked")),
		// A context that differs says where.
		instrFact("c1", "user:v", file("rule", "user", "~/.claude/rules/v.md", "startup", "yes", "")),
		instrFact("c2", "user:v", file("rule", "user", "~/.claude/rules/v.md", "startup", "unknown", "may-be-excluded")),
	}
	var out bytes.Buffer
	if err := (Terminal{Versions: true}).Render(&out, s); err != nil {
		t.Fatal(err)
	}
	text := out.String()
	_, section, found := strings.Cut(text, "Instruction files")
	if !found {
		t.Fatalf("no instruction section:\n%s", text)
	}
	section, _, _ = strings.Cut(section, "\n\n")
	for _, line := range []string{
		"project instruction file ~/p/CLAUDE.md: loaded at startup",
		"project instruction file ~/p/AGENTS.md: not loaded (a CLAUDE.md file is present, so AGENTS.md is not read)",
		"managed settings instruction file claudeMd (in the managed settings): loaded at startup",
		"user skill ~/.claude/skills/s/SKILL.md: loaded when Claude or you invoke it",
		"above the repository instruction file ~/CLAUDE.md: loaded at startup; only its name was checked, not its content",
		"project instruction file ~/p/.claude/CLAUDE.md: unknown (a claudeMdExcludes pattern could exclude it, and Abri does not match the patterns); content not read (the target is a credential or environment file, which Abri never opens)",
		"project instruction file ~/p/alias.md: loaded at startup; another name for a file listed here",
		"plugin tool skill ~/.claude/plugins/x/SKILL.md: not loaded (its plugin is not enabled)",
		"Not assessed: auto memory and agent memory;",
	} {
		if !strings.Contains(section, line) {
			t.Errorf("missing %q in\n%s", line, section)
		}
	}
	if strings.Count(section, "~/.claude/skills/s/SKILL.md") != 1 {
		t.Errorf("a file in two contexts is not one line:\n%s", section)
	}
	if !strings.Contains(section, "rules/v.md: varies by context: loaded at startup in") {
		t.Errorf("a file that differs by context is not said to:\n%s", section)
	}
	if strings.ContainsAny(text, "\x1b\u202e") {
		t.Errorf("a raw control reached the output:\n%q", text)
	}
	if !strings.Contains(section, `\x1b`) && !strings.Contains(section, `\u001b`) && !strings.Contains(section, "U+001B") {
		t.Errorf("the escaped control is not shown in escaped form:\n%s", section)
	}
}

func TestInstructionSectionAbsentWithoutFiles(t *testing.T) {
	var out bytes.Buffer
	if err := (Terminal{}).Render(&out, sampleScan()); err != nil {
		t.Fatal(err)
	}
	if strings.Contains(out.String(), "Instruction files") {
		t.Fatal("a section with nothing in it")
	}
}

// TestFR408InstructionSummary checks the default instruction section: counts per origin and kind,
// a line only for a file that needs attention, imports as counts and the hint (spec FR-408).
func TestFR408InstructionSummary(t *testing.T) {
	s := sampleScan()
	s.Sources = []facts.Source{{ID: "src-flag", Path: "~/p/FLAGGED.md"}}
	s.Contexts = []facts.Context{{ID: "c2", ConfigHome: "~/.claude", Project: "~/p", Session: facts.SessionInteractive}}
	file := func(kind, origin, path string, extra map[string]any) map[string]any {
		m := map[string]any{"kind": kind, "origin": origin, "path": path, "phase": "startup", "applies": "yes", "read": "present"}
		for k, v := range extra {
			m[k] = v
		}
		return m
	}
	for i := 0; i < 200; i++ {
		s.Facts = append(s.Facts, instrFact("c2", "project:f"+strconv.Itoa(i)+":CLAUDE.md", file("instruction", "project", "~/p/dir"+strconv.Itoa(i)+"/CLAUDE.md", map[string]any{"sourceId": "f" + strconv.Itoa(i)})))
	}
	s.Facts = append(s.Facts,
		instrFact("c2", "project:src-flag:FLAGGED.md", file("instruction", "project", "~/p/FLAGGED.md", map[string]any{"sourceId": "src-flag"})),
		instrFact("c2", "project:src-hid:HIDDEN.md", file("instruction", "project", "~/p/HIDDEN.md", map[string]any{"sourceId": "src-hid"})),
		instrFact("c2", "project:src-unread:UNREAD.md", file("instruction", "project", "~/p/UNREAD.md", map[string]any{"sourceId": "src-unread", "read": "unknown", "readReason": "unreadable"})),
		instrFact("c2", "user:skill", file("skill", "user", "~/.claude/skills/s/SKILL.md", map[string]any{"sourceId": "skill"})),
		instrFact("c2", "project:imp", file("instruction", "project", "~/p/imported.md", map[string]any{"sourceId": "imp", "imported": true})),
		facts.Fact{
			Kind: facts.KindInstructionHidden, Context: "c2", Subject: "hidden:project:src-hid", Attrs: map[string]any{"hidden": "yes"},
			Evidence: facts.Evidence{Sources: []facts.SourceRef{{Source: "src-hid"}}},
		},
		facts.Fact{Kind: facts.KindInstructionImport, Context: "c2", Subject: "import:1", Attrs: map[string]any{"importerSource": "f0", "status": "inside", "external": true, "ordinal": 1, "hop": 1}},
		facts.Fact{Kind: facts.KindInstructionImport, Context: "c2", Subject: "import:2", Attrs: map[string]any{"importerSource": "f0", "status": "unknown", "reason": "unreadable", "ordinal": 2, "hop": 1}},
	)
	s.Findings = []facts.Finding{{
		Rule: facts.RuleRef{ID: "CC-INSTR-001", Version: 1}, Context: "c2", Outcome: facts.OutcomeFinding, Severity: facts.SeverityHigh, Consequence: "extensions",
		Sources: []facts.FindingSource{{Path: "~/p/FLAGGED.md", Key: "CLAUDE.md"}},
	}}

	var out bytes.Buffer
	if err := (Terminal{}).Render(&out, s); err != nil {
		t.Fatal(err)
	}
	_, section, _ := strings.Cut(out.String(), "Instruction files")
	section, _, _ = strings.Cut(section, "\n\n")
	lines := strings.Split(strings.TrimSpace(section), "\n")
	for _, want := range []string{
		"  project: 203 instruction files",
		"  user: 1 skill",
		"  project instruction file ~/p/FLAGGED.md: loaded at startup",
		"  project instruction file ~/p/HIDDEN.md: loaded at startup",
		"  project instruction file ~/p/UNREAD.md: loaded at startup; content not read (",
		"  2 imports, 1 outside the project, 1 not decided",
		"  Run with --versions to list every file and import.",
	} {
		if !strings.Contains(section, want) {
			t.Errorf("missing %q in\n%s", want, section)
		}
	}
	if strings.Contains(section, "dir17/CLAUDE.md") || strings.Contains(section, "imported.md") {
		t.Errorf("an ordinary file or an import has its own line:\n%s", section)
	}
	if len(lines) > 15 {
		t.Errorf("the summary of 200+ files is %d lines, want at most 15", len(lines))
	}

	full := &bytes.Buffer{}
	if err := (Terminal{Versions: true}).Render(full, s); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(full.String(), "dir17/CLAUDE.md") || strings.Contains(full.String(), "Run with --versions") {
		t.Error("--versions must list every file and drop the hint")
	}
}

// TestFR409VersionLines checks that the default terminal report gives the version of the install,
// each plugin, each marketplace and each MCP server on its own line, with where the version came from
// and how sure Abri is (spec FR-409, FR-040).
func TestFR409VersionLines(t *testing.T) {
	s := sampleScan()
	s.Sources = []facts.Source{{ID: "rec", Path: "~/.claude/plugins/installed_plugins.json"}}
	s.Contexts = []facts.Context{{ID: "c1", ConfigHome: "~/.claude", Session: facts.SessionInteractive}}
	s.Agents[0].Version, s.Agents[0].Verified = "2.1.300", "in-range"
	version := func(subject string, attrs map[string]any) facts.Fact {
		attrs["contentIdentity"] = "none"
		return facts.NewFact(facts.KindComponentVersion, "c1", subject, attrs, facts.Evidence{})
	}
	s.Facts = []facts.Fact{
		pluginFact(facts.KindPlugin, "c1", "plugin:0:a", map[string]any{"name": "tool", "marketplace": "m", "scope": "user", "applies": "yes", "enabled": "yes", "installed": "recorded"}),
		version("version:plugin:0:a", map[string]any{"component": "plugin", "name": "tool", "state": "configured", "version": "1.2.3", "source": "manifest"}),
		pluginFact(facts.KindMarketplace, "c1", "marketplace:0:m", map[string]any{"name": "m", "kind": "github", "repo": "o/r", "autoUpdate": "on", "state": "present"}),
		version("version:marketplace:0:m", map[string]any{"component": "marketplace", "name": "m", "state": "unknown", "version": "", "source": "marketplace record", "reason": string(facts.ReasonVersionNotRecorded)}),
		facts.NewFact(facts.KindMCPServer, "c1", "srv", map[string]any{"name": "srv", "applies": "yes", "source": "~/.mcp.json"}, facts.Evidence{}),
		version("version:server:srv", map[string]any{"component": "mcp-server", "name": "srv", "state": "configured", "version": "pkg@2.0.0", "source": "launch command", "installedReason": string(facts.ReasonStoreLayoutUnverified)}),
	}
	var out bytes.Buffer
	if err := (Terminal{}).Render(&out, s); err != nil {
		t.Fatal(err)
	}
	text := out.String()
	for _, want := range []string{
		"Claude Code version 2.1.300, inside the range Abri has checked",
		"plugin tool from m (user): enabled; version 1.2.3 (configured, manifest)",
		"marketplace m (github o/r): automatic updates on; version unknown (no version is recorded for this)",
		"MCP server srv: yes, your account, interactive sessions; version pkg@2.0.0 (configured, launch command); installed version unknown (",
	} {
		if !strings.Contains(text, want) {
			t.Errorf("missing %q in:\n%s", want, text)
		}
	}
}

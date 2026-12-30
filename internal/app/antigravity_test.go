package app_test

import (
	"bytes"
	"encoding/json"
	"regexp"
	"slices"
	"strings"
	"testing"

	"github.com/volodymyrdovhan/abri/internal/facts"
	"github.com/volodymyrdovhan/abri/internal/report"
)

const (
	geminiSettings = "user/.gemini/antigravity-cli/settings.json"
	// heldRules is a project file that may hold rules, in a form Abri does not read.
	heldRules = `{"permissionGrants": {"allow": ["command(git)"]}}`
)

// reportsOf is a scan in every report format.
func reportsOf(t *testing.T, scan facts.Scan) map[string]string {
	t.Helper()
	data, err := json.Marshal(scan)
	if err != nil {
		t.Fatal(err)
	}
	var terminal bytes.Buffer
	if err := (report.Terminal{Versions: true}).Render(&terminal, scan); err != nil {
		t.Fatal(err)
	}
	page, err := report.HTML(scan)
	if err != nil {
		t.Fatal(err)
	}
	return map[string]string{"json": string(data), "terminal": terminal.String(), "html": string(page)}
}

func TestAntigravitySecretsStayOut(t *testing.T) {
	scan := scanAgents(t, map[string]string{
		geminiSettings: `{"statusLine": {"command": "x --token CANARY"}, "sandboxProxy": {"http": {"password": "CANARY"}},
			"permissions": {"allow": ["command(curl -H CANARY)", "command(sshpass CANARYLETTERS)", "command(regex:CANARY)", "read_url(https://u:CANARY@example.com/CANARY)"]}}`,
		"user/.gemini/config/mcp_config.json": `{"mcpServers": {"a": {"command": "x", "args": ["--token", "CANARY"], "env": {"API_TOKEN": "CANARY"}},
			"b": {"serverUrl": "https://u:CANARY@example.com/x?key=CANARY", "headers": {"Authorization": "CANARY"}, "oauth": {"clientSecret": "CANARY"}}}}`,
		"user/.gemini/GEMINI.md":                                "CANARY",
		"user/.gemini/antigravity/mcp_oauth_tokens.json":        "CANARY",
		"user/.gemini/antigravity-cli/brain/1/transcript.jsonl": "CANARY",
		"user/.gemini/config/projects/default-cli-project.json": `{"allow": ["command(CANARY)"]}`,
		"user/work/README.md":                                   "x",
	}, facts.AgentAntigravity)
	for name, out := range reportsOf(t, scan) {
		if strings.Contains(out, "CANARY") {
			t.Errorf("the %s report holds a canary", name)
		}
	}
}

// Text from an Antigravity file is escaped, and the same files give the same output.
func TestAntigravityHostileAndDeterministic(t *testing.T) {
	files := map[string]string{
		geminiSettings: `{"trustedWorkspaces": ["/p/\u001b[31m<script>"], "agentMode": "\u001b[2J", "statusLine": {"command": "a\u001b[31mb"},
			"permissions": {"deny": ["command(x\u001b[31m)", "read_file(/\u202e<script>)", "mcp(a\u0007/b)"]}}`,
		"user/.gemini/config/mcp_config.json":       `{"mcpServers": {"x\u001b]0;y\u0007": {"command": "c\u202ed"}}}`,
		"user/.gemini/config/hooks.json":            `{"g\u001b[2J": {"Stop": [{"command": "z\u202e"}]}}`,
		"user/.gemini/config/plugins/p/plugin.json": `{"name": "..\u001b<script>", "version": "\u001b"}`,
		"user/work/README.md":                       "x",
	}
	mask := regexp.MustCompile(`[0-9a-f]{12,}|TestAntigravity[^/"]*/[0-9]+`)
	first := reportsOf(t, scanAgents(t, files, facts.AgentAntigravity))
	for _, name := range []string{"terminal", "html"} {
		if strings.ContainsAny(first[name], "\x1b\x07\xe2\x80\xae") {
			t.Errorf("inspected text reached the %s report unescaped", name)
		}
	}
	if strings.Contains(first["html"], "<script>)") || strings.Contains(first["html"], "[31m<script>") {
		t.Error("markup reached the HTML report")
	}
	second := reportsOf(t, scanAgents(t, files, facts.AgentAntigravity))
	if mask.ReplaceAllString(first["terminal"], "x") != mask.ReplaceAllString(second["terminal"], "x") {
		t.Error("two scans of the same files differ")
	}
}

func TestAntigravityBoundaries(t *testing.T) {
	block := func(files map[string]string) string {
		files["user/work/README.md"] = "x"
		_, out, _ := strings.Cut(reportsOf(t, scanAgents(t, files, facts.AgentAntigravity))["terminal"], "Boundaries found")
		return out
	}
	for name, tt := range map[string]struct {
		files map[string]string
		want  []string
	}{
		"sandbox and rule": {
			map[string]string{geminiSettings: `{"agentMode": "", "enableTerminalSandbox": true, "permissions": {"deny": ["command(sudo)"]}}`},
			[]string{"Sandbox, as configured\n", "Permission rule denies command for sudo\n"},
		},
		"strict": {
			map[string]string{geminiSettings: `{"toolPermission": "strict"}`},
			[]string{"Strict tool permission: Antigravity asks before every action\n"},
		},
		"strict beside rules elsewhere": {
			map[string]string{geminiSettings: `{"toolPermission": "strict"}`, "user/.gemini/config/projects/default-cli-project.json": heldRules},
			[]string{"Strict tool permission: Antigravity asks before every action (not decided)"},
		},
		"strict beside another project's file": {
			map[string]string{geminiSettings: `{"toolPermission": "strict"}`, "user/.gemini/config/projects/mine.json": heldRules},
			[]string{"Strict tool permission: Antigravity asks before every action (not decided)", "A permission rule that Abri could not read may allow more."},
		},
		"strict beside a hook that may approve": {
			map[string]string{geminiSettings: `{"toolPermission": "strict"}`, "user/.gemini/config/hooks.json": `{"g": {"PreToolUse": [{"matcher": "*", "hooks": [{"command": "x"}]}]}}`},
			[]string{"Strict tool permission: Antigravity asks before every action (not decided)", "A PreToolUse hook can approve an action without asking you."},
		},
		"strict beside another hook": {
			map[string]string{geminiSettings: `{"toolPermission": "strict"}`, "user/.gemini/config/hooks.json": `{"g": {"Stop": [{"command": "x"}]}}`},
			[]string{"Strict tool permission: Antigravity asks before every action\n"},
		},
		"auto mode may turn it on": {map[string]string{geminiSettings: `{}`}, []string{"Whether the sandbox is on could not be decided (not decided)"}},
		"rules elsewhere": {
			map[string]string{geminiSettings: `{"agentMode": ""}`, "user/.gemini/config/projects/default-cli-project.json": heldRules},
			[]string{"Permission rules in another file could not be read (not decided)"},
		},
	} {
		out := block(tt.files)
		for _, want := range tt.want {
			if !strings.Contains(out, want) {
				t.Errorf("%s: missing %q in:\n%s", name, want, out)
			}
		}
	}
	if out := block(map[string]string{geminiSettings: `{"toolPermission": "always-proceed"}`}); strings.Contains(out, "as configured") || strings.Contains(out, "Strict") {
		t.Errorf("a boundary where there is none:\n%s", out)
	}
}

// A write rule is a finding of its own, however narrow the settings are beside it.
func TestAntigravityWriteRule(t *testing.T) {
	for name, tt := range map[string]struct {
		settings string
		want     facts.Outcome
	}{
		"a folder above the home": {`{"agentMode": "", "permissions": {"allow": ["write_file(/Users)"]}}`, facts.OutcomeFinding},
		"every edit":              {`{"agentMode": "accept-edits"}`, facts.OutcomeFinding},
		"mode open":               {`{}`, facts.OutcomeUnknown},
		"asked":                   {`{"agentMode": "", "permissions": {"allow": ["write_file(/Users)"], "ask": ["write_file(*)"]}}`, ""},
		"strict":                  {`{"toolPermission": "strict", "permissions": {"allow": ["write_file(/Users)"]}}`, ""},
	} {
		scan := scanAgents(t, map[string]string{geminiSettings: tt.settings, "user/work/README.md": "x"}, facts.AgentAntigravity)
		got := facts.Outcome("")
		for _, f := range scan.Findings {
			if f.Rule.ID == "AG-EDIT-001" {
				got = f.Outcome
			}
		}
		if got != tt.want {
			t.Errorf("%s: %q, want %q", name, got, tt.want)
		}
	}
}

// agentFacts are the facts, scope and result state of one agent, without what differs between two
// temporary roots.
func agentFacts(t *testing.T, scan facts.Scan, name string) string {
	t.Helper()
	contexts := map[string]bool{}
	for _, c := range scan.Contexts {
		contexts[c.ID] = c.Agent == name
	}
	var out []string
	for _, a := range scan.Agents {
		if a.Name == name {
			out = append(out, "state "+string(a.State)+" "+a.Version)
		}
	}
	add := func(v any) {
		data, err := json.Marshal(v)
		if err != nil {
			t.Fatal(err)
		}
		out = append(out, regexp.MustCompile(`/[^"]*?/user/|[0-9a-f]{16}`).ReplaceAllString(string(data), "x"))
	}
	for _, f := range scan.Facts {
		if contexts[f.Context] {
			add([]any{f.Kind, f.Subject, f.Attrs, f.Evidence.State})
		}
	}
	for _, f := range scan.Findings {
		if contexts[f.Context] {
			add([]any{f.Rule.ID, f.Outcome, f.Severity, f.Subjects})
		}
	}
	slices.Sort(out)
	return strings.Join(out, "\n")
}

// Every agent alone and beside the two others: absent, configured, restricted, with a version that is
// not known and with a damaged file. What the files of one say changes nothing about another (plan
// item 11, spec v0.1-9 SC-004).
func TestThreeAgentMatrix(t *testing.T) {
	const invocation = "user/.local/bin/"
	profiles := map[string]map[string]map[string]string{
		facts.AgentClaudeCode: {
			"absent":          {},
			"configured":      {"user/.claude/settings.json": `{"permissions": {"allow": ["Bash"], "defaultMode": "bypassPermissions"}}`},
			"restricted":      {"user/.claude/settings.json": `{"permissions": {"deny": ["Bash", "Read(~/.ssh/**)"], "defaultMode": "plan"}}`},
			"unknown version": {"user/.claude/settings.json": `{}`, invocation + "claude": "x"},
			"damaged":         {"user/.claude/settings.json": `{"permissions": `},
		},
		facts.AgentCodex: {
			"absent":          {},
			"configured":      {"user/.codex/config.toml": "sandbox_mode = \"danger-full-access\"\napproval_policy = \"never\"\n"},
			"restricted":      {"user/.codex/config.toml": "sandbox_mode = \"read-only\"\napproval_policy = \"on-request\"\n"},
			"unknown version": {"user/.codex/config.toml": "", invocation + "codex": "x"},
			"damaged":         {"user/.codex/config.toml": "sandbox_mode = "},
		},
		facts.AgentAntigravity: {
			"absent":          {},
			"configured":      {geminiSettings: `{"toolPermission": "always-proceed", "trustedWorkspaces": ["{root}/user/work"]}`},
			"restricted":      {geminiSettings: `{"toolPermission": "strict", "trustedWorkspaces": ["{root}/user/work"]}`},
			"unknown version": {geminiSettings: `{}`, invocation + "agy": "x"},
			"damaged":         {geminiSettings: `{"toolPermission": `},
		},
	}
	finds := map[string]string{facts.AgentClaudeCode: "CC-EXEC-001", facts.AgentCodex: "CX-EXEC-001", facts.AgentAntigravity: "AG-EXEC-001"}
	names := []string{facts.AgentClaudeCode, facts.AgentCodex, facts.AgentAntigravity}
	common := map[string]string{"user/work/README.md": "x", "user/work/.git/HEAD": "", "user/work/AGENTS.md": "x", "user/.ssh/id_ed25519": "x"}
	lay := func(parts ...map[string]string) map[string]string {
		out := map[string]string{}
		for _, part := range append(parts, common) {
			for k, v := range part {
				out[k] = v
			}
		}
		return out
	}
	outcome := func(scan facts.Scan, rule string) facts.Outcome {
		for _, f := range scan.Findings {
			if f.Rule.ID == rule {
				return f.Outcome
			}
		}
		return ""
	}
	alone := map[string]string{}
	for _, name := range names {
		for profile, files := range profiles[name] {
			scan := scanAgents(t, lay(files), name)
			alone[name+" "+profile] = agentFacts(t, scan, name)
			got, want := outcome(scan, finds[name]), facts.Outcome("")
			switch profile {
			case "configured":
				want = facts.OutcomeFinding
			case "damaged":
				want = facts.OutcomeUnknown
			case "unknown version":
				// Without a mode Antigravity may start in auto, so its version-free default is open.
				if name == facts.AgentAntigravity {
					want = facts.OutcomeUnknown
				}
			}
			if got != want {
				t.Errorf("%s %s: %s is %q, want %q", name, profile, finds[name], got, want)
			}
		}
	}
	states := []string{"absent", "configured", "restricted", "unknown version", "damaged"}
	for _, claude := range states {
		t.Run("claude "+claude, func(t *testing.T) {
			t.Parallel()
			for _, codex := range states {
				for _, antigravity := range states {
					chosen := map[string]string{facts.AgentClaudeCode: claude, facts.AgentCodex: codex, facts.AgentAntigravity: antigravity}
					scan := scanAgents(t, lay(profiles[names[0]][claude], profiles[names[1]][codex], profiles[names[2]][antigravity]), names...)
					for _, name := range names {
						if got := agentFacts(t, scan, name); got != alone[name+" "+chosen[name]] {
							t.Errorf("%v: %s differs from the scan of it alone:\n%s\n---\n%s", chosen, name, got, alone[name+" "+chosen[name]])
						}
					}
				}
			}
		})
	}
}

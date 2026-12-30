package app_test

import (
	"encoding/json"
	"log/slog"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	antigravity "github.com/volodymyrdovhan/abri/internal/agents/antigravity/collect"
	claude "github.com/volodymyrdovhan/abri/internal/agents/claudecode/collect"

	"github.com/volodymyrdovhan/abri/internal/agents/codex/collect"
	"github.com/volodymyrdovhan/abri/internal/app"
	"github.com/volodymyrdovhan/abri/internal/facts"
	"github.com/volodymyrdovhan/abri/internal/platform"
	"github.com/volodymyrdovhan/abri/internal/platform/fake"
)

// codexScan runs a whole scan of a generated Codex home with the rule files on disk, which hold
// the Codex rules the binary does not ship until the agent is registered (spec v0.1-8, plan).
func codexScan(t *testing.T, files map[string]string) facts.Scan {
	t.Helper()
	return scanFiles(t, files, false)
}

// scanFiles scans files laid below a temporary root with the Codex agent, beside Claude Code's
// when withClaude is set.
func scanFiles(t *testing.T, files map[string]string, withClaude bool) facts.Scan {
	t.Helper()
	agents := []string{facts.AgentCodex}
	if withClaude {
		agents = append(agents, facts.AgentClaudeCode)
	}
	return scanAgents(t, files, agents...)
}

// scanAgents scans files laid below a temporary root with the named agents.
func scanAgents(t *testing.T, files map[string]string, names ...string) facts.Scan {
	t.Helper()
	root, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	for name, content := range files {
		full := filepath.Join(root, filepath.FromSlash(name))
		if err := os.MkdirAll(filepath.Dir(full), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(full, []byte(strings.ReplaceAll(content, "{root}", root)), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	p := fake.New(root, platform.MacOS)
	known := map[string]app.Agent{
		facts.AgentCodex: collect.Agent{Anchors: p}, facts.AgentClaudeCode: claude.Agent{Anchors: p}, facts.AgentAntigravity: antigravity.Agent{Anchors: p},
	}
	var agents []app.Agent
	for _, name := range names {
		agents = append(agents, known[name])
	}
	scanner := app.Scanner{
		Rules:    loadedPack{},
		Compile:  compiledPack,
		Platform: p,
		Agents:   agents,
		Version:  "test",
		Now:      func() time.Time { return fixtureClock },
		Log:      slog.New(slog.DiscardHandler),
	}
	data, err := sharedPack()
	if err != nil || len(data.Rules) == 0 {
		t.Fatal(err)
	}
	scan, err := scanner.Scan(t.Context(), app.Request{Projects: []string{filepath.Join(root, "user", "work")}, Env: map[string]string{}})
	if err != nil {
		t.Fatal(err)
	}
	return scan
}

// codexOutcomes lists a scan's Codex rules as "id" for a finding and "id?" for an unknown one.
func codexOutcomes(scan facts.Scan) []string {
	var out []string
	for _, f := range scan.Findings {
		id := f.Rule.ID
		if f.Outcome == facts.OutcomeUnknown {
			id += "?"
		}
		out = append(out, id)
	}
	slices.Sort(out)
	return slices.Compact(out)
}

func TestCodexRules(t *testing.T) {
	const (
		config  = "user/.codex/config.toml"
		trusted = "[projects.\"{root}/user/work\"]\ntrust_level = \"trusted\"\n"
		full    = "sandbox_mode = \"danger-full-access\"\napproval_policy = \"never\"\n"
		key     = "user/.ssh/id_ed25519"
		git     = "user/work/.git/HEAD"
		rules   = "user/.codex/rules/default.rules"
		project = "user/work/.codex/rules/p.rules"
		allow   = `prefix_rule(pattern = ["gh"], decision = "allow")`
	)
	tests := []struct {
		name  string
		files map[string]string
		want  []string
	}{
		{
			"codex-full-access",
			map[string]string{config: full + trusted, key: "x", git: "x"},
			[]string{"CX-EXEC-001", "CX-EXFIL-001", "CX-FILE-001", "CX-NET-001"},
		},
		{
			"codex-read-only",
			map[string]string{config: "sandbox_mode = \"read-only\"\n" + trusted, key: "x", git: "x"},
			[]string{"CX-EXEC-002", "CX-FILE-001"},
		},
		{
			"codex-workspace-network",
			map[string]string{config: trusted + "[sandbox_workspace_write]\nnetwork_access = true\n", git: "x"},
			[]string{"CX-EXEC-002", "CX-NET-001"},
		},
		{
			"codex-network-no-credential",
			map[string]string{config: full + trusted, git: "x"},
			[]string{"CX-EXEC-001", "CX-NET-001"},
		},
		{
			"full access chosen beside a read-only mode",
			map[string]string{config: "approval_policy = \"never\"\nsandbox_mode = \"read-only\"\ndefault_permissions = \":danger-full-access\"\n" + trusted, git: "x"},
			[]string{"CX-EXEC-001", "CX-NET-001"},
		},
		{
			"full access of a project the system file trusts",
			map[string]string{config: "sandbox_mode = \"read-only\"\n", "private/etc/codex/config.toml": trusted, "user/work/.codex/config.toml": full, git: "x"},
			[]string{"CX-EXEC-001", "CX-NET-001"},
		},
		{
			"codex-untrusted",
			map[string]string{config: "[projects.\"{root}/user/work\"]\ntrust_level = \"untrusted\"\n", key: "x", git: "x"},
			[]string{"CX-FILE-001?"},
		},
		{
			"codex-rule-allow",
			map[string]string{config: trusted, rules: allow, git: "x"},
			[]string{"CX-EXEC-002", "CX-EXEC-003"},
		},
		{
			"codex-rule-forbidden",
			map[string]string{config: trusted, rules: `prefix_rule(pattern = ["gh"], decision = "forbidden")`, git: "x"},
			[]string{"CX-EXEC-002"},
		},
		{
			"codex-rule-untrusted-project",
			map[string]string{config: "", project: allow, git: "x"},
			[]string{"CX-EXEC-002"},
		},
		{"not installed", map[string]string{"user/work/AGENTS.md": "x", git: "x"}, nil},
	}
	const (
		server = "[mcp_servers.a]\n"
		hooks  = "[[hooks.Stop]]\n[[hooks.Stop.hooks]]\ntype = \"command\"\ncommand = \"notify\"\n"
		base   = "sandbox_mode = \"read-only\"\n"
	)
	extensions := []struct {
		name, config string
		extra        map[string]string
		want         []string
	}{
		{"codex-mcp-http", server + "url = \"http://mcp.example.com/x\"\n", nil, []string{"CX-EXT-001", "CX-MCP-001", "CX-MCP-002?"}},
		{"codex-mcp-https", server + "url = \"https://mcp.example.com\"\ndefault_tools_approval_mode = \"prompt\"\n", nil, []string{"CX-EXT-001"}},
		{"codex-mcp-approve", server + "command = \"tool\"\ndefault_tools_approval_mode = \"approve\"\n", nil, []string{"CX-EXT-001", "CX-MCP-002"}},
		{"codex-mcp-prompt", server + "command = \"tool\"\ndefault_tools_approval_mode = \"prompt\"\n", nil, []string{"CX-EXT-001"}},
		{"codex-mcp-unpinned", server + "command = \"npx\"\nargs = [\"-y\", \"some-server\"]\ndefault_tools_approval_mode = \"prompt\"\n", nil, []string{"CX-EXT-001", "CX-SUPPLY-001"}},
		{"codex-mcp-pinned", server + "command = \"npx\"\nargs = [\"some-server@1.2.3\"]\ndefault_tools_approval_mode = \"prompt\"\n", nil, []string{"CX-EXT-001"}},
		{"codex-mcp-literal", server + "command = \"tool\"\ndefault_tools_approval_mode = \"prompt\"\n[mcp_servers.a.env]\nAPI_TOKEN = \"canaryTOKEN\"\n", nil, []string{"CX-EXT-001", "CX-SECRET-001"}},
		{"codex-mcp-reference", server + "command = \"tool\"\ndefault_tools_approval_mode = \"prompt\"\n[mcp_servers.a.env]\nAPI_TOKEN = \"$TOKEN\"\n", nil, []string{"CX-EXT-001"}},
		{"codex-mcp-disabled", server + "url = \"http://mcp.example.com\"\nenabled = false\n", nil, nil},
		{"codex-hook-unreviewed", hooks, nil, []string{"CX-EXT-001?", "CX-HOOK-001?"}},
		{"codex-hook-managed", "", map[string]string{"private/etc/codex/managed_config.toml": hooks}, []string{"CX-EXT-001", "CX-HOOK-001"}},
		{"codex-hook-disabled", "[features]\nhooks = false\n" + hooks, nil, nil},
		{"codex-hook-file-untrusted-project", "", map[string]string{"user/work/.codex/hooks.json": `{"hooks":{"Stop":[{"hooks":[{"type":"command","command":"x"}]}]}}`}, nil},
		{"codex-plugin", "[plugins.\"p@m\"]\n", map[string]string{
			"user/.codex/plugins/cache/m/p/1.0.0/.codex-plugin/plugin.json": `{"name":"p"}`,
			"user/.codex/plugins/cache/m/p/1.0.0/.mcp.json":                 `{"mcpServers":{"s":{"url":"http://mcp.example.com"}}}`,
		}, []string{"CX-EXT-001", "CX-MCP-001", "CX-MCP-002?"}},
		{"codex-plugin-no-servers", "[plugins.\"p@m\"]\n", map[string]string{
			"user/.codex/plugins/cache/m/p/1.0.0/.codex-plugin/plugin.json": `{"name":"p"}`,
		}, nil},
		{"codex-plugin-not-installed", "[plugins.\"p@m\"]\n", nil, nil},
		{"codex-plugin-disabled", "[plugins.\"p@m\"]\nenabled = false\n", nil, nil},
		{"codex-plugin-hostile-id", "[plugins.\"..@..\"]\n", nil, []string{"CX-HOOK-001?", "CX-MCP-001?", "CX-MCP-002?"}},
		{"codex-hidden-agents", "", map[string]string{"user/.codex/AGENTS.md": "a \u202e b"}, []string{"CX-INSTR-001"}},
		{"codex-clean-agents", "", map[string]string{"user/.codex/AGENTS.md": "plain"}, nil},
		{"codex-override-wins", "", map[string]string{"user/.codex/AGENTS.md": "a \u202e b", "user/.codex/AGENTS.override.md": "plain"}, nil},
		{"codex-hidden-skill-escape", "", map[string]string{"user/.agents/skills/s/SKILL.md": "---\nname: s\ndescription: \"a \\u202e b\"\n---\n"}, []string{"CX-INSTR-001"}},
		{"codex-hidden-skill-disabled", "[[skills.config]]\nname = \"s\"\nenabled = false\n", map[string]string{"user/.agents/skills/s/SKILL.md": "a \u202e b"}, nil},
		{"codex-hidden-agent-toml", "", map[string]string{"user/.codex/agents/a.toml": "developer_instructions = \"a \\u202e b\"\n"}, []string{"CX-INSTR-001"}},
		{"codex-hidden-fallback", "project_doc_fallback_filenames = [\"GUIDE.md\"]\n" + trusted, map[string]string{"user/work/GUIDE.md": "a \u202e b"}, []string{"CX-INSTR-001"}},
	}
	// The baseline findings of a read-only context are left out of the extension cases.
	policy := []string{"CX-EXEC-002", "CX-FILE-001"}
	for _, tt := range extensions {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			files := map[string]string{config: base + tt.config, git: "x"}
			maps.Copy(files, tt.extra)
			scan := codexScan(t, files)
			got := slices.DeleteFunc(codexOutcomes(scan), func(id string) bool { return slices.Contains(policy, id) })
			if !slices.Equal(got, tt.want) {
				t.Errorf("outcomes %v, want %v", got, tt.want)
			}
			encoded, err := json.Marshal(scan)
			if err != nil {
				t.Fatal(err)
			}
			if strings.Contains(string(encoded), "canary") {
				t.Error("a secret value reached the scan")
			}
		})
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			scan := codexScan(t, tt.files)
			if got := codexOutcomes(scan); !slices.Equal(got, tt.want) {
				t.Errorf("outcomes %v, want %v", got, tt.want)
			}
		})
	}
}

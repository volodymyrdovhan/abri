package app_test

import (
	"strings"
	"testing"

	"github.com/volodymyrdovhan/abri/internal/facts"
)

// TestPrivatePathsOfProgramsStayOut: a program in a private folder is named at most by its base
// name, for servers, hooks and the notify program of every agent (spec FR-005).
func TestPrivatePathsOfProgramsStayOut(t *testing.T) {
	servers := `{"mcpServers": {"a": {"command": "/Users/alice/private-CANARY/bin/npx", "args": ["pkg@1.0.0"]},
		"b": {"command": "/Users/alice/CANARY dir/bin/server"}, "c": {"command": "node /private/CANARY.js"}}}`
	hooks := func(command string) string {
		return `{"type": "command", "command": "` + command + `"}`
	}
	handlers := strings.Join([]string{
		hooks("/Users/alice/private-CANARY/run.sh --x"), hooks("\\\"/Users/alice/CANARY dir/run\\\""),
		hooks("FILE=private-CANARY.txt run"), hooks("/Users/alice/CANARY\\\\ dir/run"),
	}, ",")
	scan := scanAgents(t, map[string]string{
		"user/.claude.json": servers,
		"user/.codex/config.toml": "notify = [\"/Users/alice/private-CANARY/notify\"]\n" +
			"[mcp_servers.a]\ncommand = \"/Users/alice/private-CANARY/bin/npx\"\nargs = [\"pkg@1.0.0\"]\n" +
			"[mcp_servers.b]\ncommand = \"/Users/alice/CANARY dir/bin/server\"\n" +
			"[mcp_servers.c]\ncommand = \"node /private/CANARY.js\"\n",
		"user/.codex/hooks.json":              `{"hooks": {"PreToolUse": [{"hooks": [` + handlers + `]}]}}`,
		"user/.gemini/config/mcp_config.json": servers,
		"user/.gemini/config/hooks.json":      `{"h": {"Stop": [` + handlers + `]}}`,
		"user/work/README.md":                 "x",
	}, versionAgents...)
	hooked := 0
	for _, f := range scan.Facts {
		if f.Kind == facts.KindHook {
			hooked++
		}
	}
	if hooked < 9 {
		t.Fatalf("only %d hooks were read", hooked)
	}
	for name, out := range reportsOf(t, scan) {
		if i := strings.Index(out, "CANARY"); i >= 0 {
			t.Errorf("the %s report holds a canary: %q", name, out[max(0, i-80):min(len(out), i+80)])
		}
	}
}

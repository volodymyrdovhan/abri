package app_test

import (
	"bytes"
	"encoding/json"
	"slices"
	"strings"
	"testing"

	"github.com/volodymyrdovhan/abri/internal/facts"
	"github.com/volodymyrdovhan/abri/internal/report"
)

// capabilities lists what a scan says each extension can do, as "extension kind: text".
func capabilities(scan facts.Scan) []string {
	var out []string
	for _, f := range scan.Facts {
		if f.Kind == facts.KindExtensionCapability {
			kind, _ := f.Attrs["extensionKind"].(string)
			text, _ := f.Attrs["capabilityText"].(string)
			out = append(out, kind+": "+text)
		}
	}
	slices.Sort(out)
	return slices.Compact(out)
}

// literalNames lists the settings a scan says hold a credential as written.
func literalNames(scan facts.Scan) []string {
	var out []string
	for _, f := range scan.Facts {
		if f.Kind == facts.KindCredentialLiteral {
			name, _ := f.Attrs["name"].(string)
			out = append(out, name)
		}
	}
	slices.Sort(out)
	return slices.Compact(out)
}

func TestCodexExtensionCoverage(t *testing.T) {
	const (
		config  = "user/.codex/config.toml"
		managed = "private/etc/codex/managed_config.toml"
		remote  = "[mcp_servers.a]\nurl = \"https://mcp.example.com\"\ndefault_tools_approval_mode = \"prompt\"\n"
		calls   = "hook: calls a tool of a connected MCP server when its event happens"
		helper  = "MCP server: runs a local command when it connects"
		reaches = "MCP server: connects to a remote endpoint"
	)
	hook := func(event, server, tool string) string {
		return "[[hooks." + event + "]]\n[[hooks." + event + ".hooks]]\ntype = \"mcp_tool\"\n" +
			"server = \"" + server + "\"\ntool = \"" + tool + "\"\n"
	}
	plugin := func(mcp string) map[string]string {
		const dir = "user/.codex/plugins/cache/m/p/1.0.0/"
		return map[string]string{
			config:                            "[plugins.\"p@m\"]\n",
			dir + ".codex-plugin/plugin.json": `{"name": "p"}`,
			dir + ".mcp.json":                 mcp,
		}
	}
	tests := []struct {
		name         string
		files        map[string]string
		rules        []string
		capabilities []string
		literals     []string
	}{
		{
			"managed MCP tool hook",
			map[string]string{managed: hook("Stop", "scanner", "scan")},
			[]string{"CX-EXT-001", "CX-HOOK-001"},
			[]string{calls},
			nil,
		},
		{
			"unreviewed MCP tool hook",
			map[string]string{config: hook("Stop", "scanner", "scan")},
			[]string{"CX-EXT-001?", "CX-HOOK-001?"},
			[]string{calls},
			nil,
		},
		{
			"MCP tool hook Codex skips at session end",
			map[string]string{managed: hook("SessionEnd", "scanner", "scan")},
			nil, nil, nil,
		},
		{
			"MCP tool hook without a tool",
			map[string]string{managed: hook("Stop", "scanner", " ")},
			nil, nil, nil,
		},
		{
			"headers helper",
			map[string]string{config: remote + "http_headers_helper = \"get-headers\"\n"},
			[]string{"CX-EXT-001"},
			[]string{reaches, helper},
			nil,
		},
		{
			"headers helper holding a key",
			map[string]string{config: remote + "http_headers_helper = \"get-headers --token CANARY-HELPER\"\n"},
			[]string{"CX-EXT-001", "CX-SECRET-001"},
			[]string{reaches, helper},
			[]string{"http_headers_helper"},
		},
		{
			"headers helper of a server turned off",
			map[string]string{config: remote + "enabled = false\nhttp_headers_helper = \"get-headers\"\n"},
			nil, nil, nil,
		},
		{
			"literal client secret",
			map[string]string{config: remote + "[mcp_servers.a.oauth]\nclient_id = \"abri\"\nclient_secret = \"CANARY-CLIENT\"\n"},
			[]string{"CX-EXT-001", "CX-SECRET-001"},
			[]string{reaches},
			[]string{"oauth.client_secret"},
		},
		{
			"referenced client secret",
			map[string]string{config: remote + "[mcp_servers.a.oauth]\nclient_id = \"abri\"\nclient_secret = \"$CLIENT_SECRET\"\n"},
			[]string{"CX-EXT-001"},
			[]string{reaches},
			nil,
		},
		{
			"plugin client secret and headers helper",
			plugin(`{"mcpServers": {"a": {"url": "https://mcp.example.com", "http_headers_helper": "get-headers",` +
				` "oauth": {"clientId": "abri", "clientSecret": "CANARY-PLUGIN"}}}}`),
			[]string{"CX-EXT-001", "CX-SECRET-001"},
			[]string{reaches, helper},
			[]string{"oauth.clientSecret"},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			tt.files["user/work/README.md"] = "x"
			scan := codexScan(t, tt.files)
			var got []string
			for _, id := range codexOutcomes(scan) {
				if strings.HasPrefix(id, "CX-EXT") || strings.HasPrefix(id, "CX-HOOK") || strings.HasPrefix(id, "CX-SECRET") {
					got = append(got, id)
				}
			}
			if !slices.Equal(got, tt.rules) {
				t.Errorf("rules %v, want %v", got, tt.rules)
			}
			if got := capabilities(scan); !slices.Equal(got, tt.capabilities) {
				t.Errorf("capabilities %v, want %v", got, tt.capabilities)
			}
			if got := literalNames(scan); !slices.Equal(got, tt.literals) {
				t.Errorf("literals %v, want %v", got, tt.literals)
			}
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
			for name, out := range map[string]string{"json": string(data), "terminal": terminal.String(), "html": string(page)} {
				if strings.Contains(out, "CANARY") {
					t.Errorf("the %s report holds a secret value", name)
				}
			}
		})
	}
}

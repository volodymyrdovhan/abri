package collect

import (
	"slices"
	"testing"

	"github.com/volodymyrdovhan/abri/internal/facts"
)

// names lists a kind's facts by name in the account context.
func (s scan) names(kind string) []string {
	var out []string
	for _, f := range s.result.Facts {
		if f.Kind == kind {
			name, _ := f.Attrs["name"].(string)
			out = append(out, name)
		}
	}
	slices.Sort(out)
	return out
}

func TestPluginContributions(t *testing.T) {
	const (
		cache    = "home/.codex/plugins/cache/m/p/"
		manifest = "1.0.0/.codex-plugin/plugin.json"
		server   = `{"mcpServers":{"s":{"command":"tool"}}}`
		hooks    = `{"hooks":{"Stop":[{"hooks":[{"type":"command","command":"x"}]}]}}`
	)
	tests := []struct {
		name           string
		files          map[string]string
		servers, hooks []string
		version        string
	}{
		{"a plugin with neither invents neither", map[string]string{cache + manifest: `{}`}, nil, nil, "1.0.0"},
		{"servers only", map[string]string{cache + manifest: `{}`, cache + "1.0.0/.mcp.json": server}, []string{"s"}, nil, "1.0.0"},
		{"default files", map[string]string{cache + manifest: `{}`, cache + "1.0.0/.mcp.json": server, cache + "1.0.0/hooks/hooks.json": hooks}, []string{"s"}, []string{"Stop[0][0]"}, "1.0.0"},
		{"a manifest names its files", map[string]string{
			cache + manifest:                    `{"mcpServers":"./config/servers.json","hooks":["./config/hooks.json"]}`,
			cache + "1.0.0/config/servers.json": server,
			cache + "1.0.0/config/hooks.json":   hooks,
			cache + "1.0.0/.mcp.json":           `{"mcpServers":{"ignored":{"command":"tool"}}}`,
		}, []string{"s"}, []string{"Stop[0][0]"}, "1.0.0"},
		{"a manifest holds its servers and hooks", map[string]string{
			cache + manifest: `{"mcpServers":{"s":{"command":"tool"}},"hooks":` + hooks + `}`,
		}, []string{"s"}, []string{"Stop[0][0]"}, "1.0.0"},
		{"the Claude manifest is read too", map[string]string{cache + "1.0.0/.claude-plugin/plugin.json": `{}`, cache + "1.0.0/.mcp.json": server}, []string{"s"}, nil, "1.0.0"},
		{"a path outside the plugin is ignored", map[string]string{cache + manifest: `{"mcpServers":"./../x.json"}`, cache + "1.0.0/.mcp.json": server}, []string{"s"}, nil, "1.0.0"},
		{"the highest version", map[string]string{cache + "1.9.0/.codex-plugin/plugin.json": `{}`, cache + "1.10.0/.codex-plugin/plugin.json": `{}`, cache + "1.10.0/.mcp.json": server}, []string{"s"}, nil, "1.10.0"},
		{"local wins", map[string]string{cache + "local/.codex-plugin/plugin.json": `{}`, cache + "9.0.0/.codex-plugin/plugin.json": `{}`}, nil, nil, "local"},
		{"no manifest, nothing loaded", map[string]string{cache + "1.0.0/.mcp.json": server}, nil, nil, "unknown"},
		{"a malformed server file is unknown for servers only", map[string]string{cache + manifest: `{}`, cache + "1.0.0/.mcp.json": `{`}, []string{"unknown"}, nil, "1.0.0"},
		{"an unread format is unknown for both", map[string]string{cache + "1.0.0/plugin.json": `{"$schema":"https://agent-plugins.org/schemas/1"}`}, []string{"unknown"}, []string{"unknown"}, "1.0.0"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			files := map[string]string{"home/.codex/config.toml": "[plugins.\"p@m\"]\n"}
			for k, v := range tt.files {
				files[k] = v
			}
			s := run(t, files, nil, nil, nil)
			if got := s.names(facts.KindMCPServer); !slices.Equal(got, tt.servers) {
				t.Errorf("servers %q, want %q", got, tt.servers)
			}
			if got := s.names(facts.KindHook); !slices.Equal(got, tt.hooks) {
				t.Errorf("hooks %q, want %q", got, tt.hooks)
			}
			for _, f := range s.result.Facts {
				if f.Kind == facts.KindPlugin && f.Attrs["version"] != tt.version {
					t.Errorf("version %v, want %s", f.Attrs["version"], tt.version)
				}
			}
		})
	}
}

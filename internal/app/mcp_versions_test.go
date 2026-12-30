package app_test

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/santhosh-tekuri/jsonschema/v6"

	"github.com/volodymyrdovhan/abri/internal/drift"
	"github.com/volodymyrdovhan/abri/internal/facts"
)

// serverRecords gives the version records of one agent's servers by server subject, as
// "state version reason", and fails for a server fact without one.
func serverRecords(t *testing.T, scan facts.Scan, agent string) map[string]string {
	t.Helper()
	agents := map[string]string{}
	for _, c := range scan.Contexts {
		agents[c.ID] = c.Agent
	}
	records := map[string]facts.Fact{}
	for _, f := range scan.Facts {
		if f.Kind == facts.KindComponentVersion && f.Attrs["component"] == "mcp-server" {
			records[f.Context+" "+f.Subject] = f
		}
	}
	out := map[string]string{}
	for _, f := range scan.Facts {
		if f.Kind != facts.KindMCPServer || agents[f.Context] != agent || f.Attrs["name"] == nil || strings.HasPrefix(f.Subject, "file:") {
			continue
		}
		r, ok := records[f.Context+" version:server:"+f.Subject]
		if !ok {
			t.Errorf("%s server %q has no version record", agent, f.Subject)
			continue
		}
		reason, _ := r.Attrs["reason"].(string)
		installed, _ := r.Attrs["installedReason"].(string)
		if r.Attrs["installed"] != "unknown" || installed == "" || (reason == "") != (r.Attrs["state"] == "configured") {
			t.Errorf("%s server %q: record %v", agent, f.Subject, r.Attrs)
		}
		name, _ := r.Attrs["name"].(string)
		out[name] = strings.TrimSpace(r.Attrs["state"].(string) + " " + r.Attrs["version"].(string) + " " + reason)
	}
	return out
}

// versionServers is one server of each kind of launch command. CANARY stands for every value that
// must not be kept: a secret, an argument and a private path.
func versionServers(pinned string) []struct{ name, command, args, want string } {
	return []struct{ name, command, args, want string }{
		{"pinned", "npx", `["-y", "pkg@` + pinned + `", "--root", "/private/CANARY", "--api-key", "CANARY"]`, "configured pkg@" + pinned},
		{"floating", "npx", `["pkg@latest", "CANARY"]`, "unknown  version-not-fixed"},
		{"bare", "uvx", `["tool"]`, "unknown  version-not-fixed"},
		{"binary", "server", `["--token", "CANARY"]`, "unknown  version-not-recorded"},
		{"local", "npx", `["/private/CANARY/pkg@1.0.0"]`, "unknown  unsupported"},
		{"localuvx", "uvx", `["CANARY/tool@1.0"]`, "unknown  unsupported"},
		{"file", "npx", `["file:../CANARY"]`, "unknown  unsupported"},
		{"flags", "npx", `["--registry", "CANARY", "pkg@1.0.0"]`, "unknown  unsupported"},
		{"spaces", "uvx", `["tool --root CANARY@1.2.3"]`, "unknown  unsupported"},
		{"gopath", "go", `["run", "private/CANARY/main.go"]`, "unknown  unsupported"},
		{"npmpath", "npx", `["pkg@../private/CANARY"]`, "unknown  unsupported"},
		{"emptyname", "uvx", `["@/private/CANARY"]`, "unknown  unsupported"},
		{"extras", "uvx", `["tool[,,,]@1.2.3"]`, "unknown  unsupported"},
		{"gofile", "go", `["run", "private.work/CANARY/main.go"]`, "unknown  unsupported"},
		{"tarball", "npx", `["private-CANARY.tgz"]`, "unknown  unsupported"},
		{"digest", "docker", `["run", "img@sha256:` + strings.Repeat("ab", 32) + `"]`, "withheld  identity-withheld"},
	}
}

func versionFiles(pinned string) map[string]string {
	var claude, codex []string
	for _, s := range versionServers(pinned) {
		claude = append(claude, `"`+s.name+`": {"command": "`+s.command+`", "args": `+s.args+`, "env": {"API_TOKEN": "CANARY"}}`)
		codex = append(codex, "[mcp_servers."+s.name+"]\ncommand = \""+s.command+"\"\nargs = "+s.args+"\nenv = { API_TOKEN = \"CANARY\" }\n")
	}
	servers := `{"mcpServers": {` + strings.Join(claude, ",") + `, "remote": {"type": "http", "url": "https://u:CANARY@example.com/CANARY"}}}`
	antigravity := strings.ReplaceAll(servers, `"type": "http", "url"`, `"serverUrl"`)
	return map[string]string{
		"user/.claude.json":                   servers,
		"user/.codex/config.toml":             strings.Join(codex, "") + "[mcp_servers.remote]\nurl = \"https://u:CANARY@example.com/CANARY\"\n",
		"user/.gemini/config/mcp_config.json": antigravity,
		"user/work/README.md":                 "x",
	}
}

var versionAgents = []string{facts.AgentClaudeCode, facts.AgentCodex, facts.AgentAntigravity}

func TestServerVersionsForEveryAgent(t *testing.T) {
	scan := scanAgents(t, versionFiles("1.2.3"), versionAgents...)
	want := map[string]string{"remote": "unknown  version-not-recorded"}
	for _, s := range versionServers("1.2.3") {
		want[s.name] = s.want
	}
	for _, agent := range versionAgents {
		got := serverRecords(t, scan, agent)
		for name, w := range want {
			if got[name] != w {
				t.Errorf("%s %s: %q, want %q", agent, name, got[name], w)
			}
		}
	}
	for name, out := range reportsOf(t, scan) {
		if strings.Contains(out, "CANARY") {
			t.Errorf("the %s report holds a canary", name)
		}
		for _, shown := range []string{"pkg@1.2.3", "not fixed"} {
			if !strings.Contains(out, shown) {
				t.Errorf("the %s report does not show %q", name, shown)
			}
		}
	}
	schema, err := jsonschema.NewCompiler().Compile("../../schema/scan-2.schema.json")
	if err != nil {
		t.Fatal(err)
	}
	data, err := json.Marshal(scan)
	if err != nil {
		t.Fatal(err)
	}
	doc, err := jsonschema.UnmarshalJSON(strings.NewReader(string(data)))
	if err != nil {
		t.Fatal(err)
	}
	if err := schema.Validate(doc); err != nil {
		t.Error(err)
	}
}

func TestServerVersionChanges(t *testing.T) {
	// The two scans are of two folders with the same layout, so facts match by their ids.
	side := func(pinned string) drift.Side {
		return drift.Side{Scan: scanAgents(t, versionFiles(pinned), versionAgents...)}
	}
	for _, tc := range []struct {
		from, to string
		class    facts.VersionClass
		shown    string
	}{
		{"1.2.3", "1.3.0", facts.VersionClassUpgraded, "pkg@1.3.0"},
		{"1.2.3", "1.0.0", facts.VersionClassDowngraded, "pkg@1.0.0"},
		{"1.2.3", "latest", facts.VersionClassBecameUnknown, "not fixed"},
	} {
		t.Run(string(tc.class), func(t *testing.T) {
			from, to := side("1.2.3"), side(tc.to)
			got := map[string]bool{}
			agents := map[string]string{}
			for _, c := range to.Scan.Contexts {
				agents[c.ID] = c.Agent
			}
			for _, c := range drift.Compare(from, to, facts.ChangeDirections{}).Changes {
				if c.Kind == facts.KindComponentVersion && c.Name == "pinned" && c.Version != nil {
					if c.Version.Class != tc.class || c.Version.To != tc.shown {
						t.Errorf("%s: %+v", agents[c.Context], c.Version)
					}
					got[agents[c.Context]] = true
				}
			}
			for _, agent := range versionAgents {
				if !got[agent] {
					t.Errorf("no version change for %s", agent)
				}
			}
		})
	}
}

// TestCodexLaunchFromTwoFiles checks that a command and arguments taken from different files are
// not reported as the version either file pins on its own.
func TestCodexLaunchFromTwoFiles(t *testing.T) {
	user := "[projects.\"{root}/user/work\"]\ntrust_level = \"trusted\"\n" +
		"[mcp_servers.args]\ncommand = \"npx\"\nargs = [\"pkg@1.0.0\"]\n" +
		"[mcp_servers.command]\ncommand = \"npx\"\nargs = [\"pkg@1.0.0\"]\n" +
		"[mcp_servers.both]\ncommand = \"npx\"\nargs = [\"pkg@1.0.0\"]\n" +
		"[mcp_servers.other]\ncommand = \"npx\"\nargs = [\"pkg@1.0.0\"]\nenabled = true\n" +
		"[mcp_servers.url]\ncommand = \"npx\"\nargs = [\"pkg@1.0.0\"]\n" +
		"[mcp_servers.badcommand]\ncommand = \"npx\"\nargs = [\"pkg@1.0.0\"]\n" +
		"[mcp_servers.badurl]\ncommand = \"npx\"\nargs = [\"pkg@1.0.0\"]\n"
	project := "[mcp_servers.args]\nargs = [\"pkg@latest\"]\n" +
		"[mcp_servers.command]\ncommand = \"node\"\n" +
		"[mcp_servers.both]\ncommand = \"npx\"\nargs = [\"pkg@2.0.0\"]\n" +
		"[mcp_servers.other]\nenabled = false\n" +
		"[mcp_servers.url]\nurl = \"https://example.com/mcp\"\n" +
		"[mcp_servers.badcommand]\ncommand = 1\n" +
		"[mcp_servers.badurl]\nurl = 1\n"
	scan := scanAgents(t, map[string]string{"user/.codex/config.toml": user, "user/work/.codex/config.toml": project, "user/work/README.md": "x"}, facts.AgentCodex)
	got := serverRecords(t, scan, facts.AgentCodex)
	for name, want := range map[string]string{
		"args": "unknown  unsupported", "command": "unknown  unsupported",
		"both": "configured pkg@2.0.0", "other": "configured pkg@1.0.0",
		"url": "unknown  unsupported", "badcommand": "unknown  unsupported",
		"badurl": "unknown  unsupported",
	} {
		if got[name] != want {
			t.Errorf("%s: %q, want %q", name, got[name], want)
		}
	}
}

// TestBrokenServerEntriesSayWhy checks that an entry that cannot be read still has a record with
// the reason, and that a file that cannot be read invents no server.
func TestBrokenServerEntriesSayWhy(t *testing.T) {
	scan := scanAgents(t, map[string]string{
		"user/.claude.json":                   `{"mcpServers": {"broken": {"command": 1}}}`,
		"user/.codex/config.toml":             "[mcp_servers.broken]\nenabled = true\n",
		"user/.gemini/config/mcp_config.json": `{"mcpServers": {"broken": 1}}`,
		"user/work/README.md":                 "x",
	}, versionAgents...)
	for agent, want := range map[string]string{
		facts.AgentClaudeCode:  "unknown  malformed",
		facts.AgentCodex:       "unknown  unsupported",
		facts.AgentAntigravity: "unknown  malformed",
	} {
		if got := serverRecords(t, scan, agent)["broken"]; got != want {
			t.Errorf("%s: %q, want %q", agent, got, want)
		}
	}
	unread := scanAgents(t, map[string]string{"user/.codex/config.toml": "sandbox_mode = ", "user/work/README.md": "x"}, facts.AgentCodex)
	for _, f := range unread.Facts {
		if f.Kind == facts.KindComponentVersion {
			t.Errorf("a record for a file that could not be read: %v", f.Attrs)
		}
	}
}

// TestTwoScopesOfOneName checks that each scope of one server name shows its own version.
func TestTwoScopesOfOneName(t *testing.T) {
	server := func(version string) string {
		return `{"s": {"command": "npx", "args": ["pkg@` + version + `"]}}`
	}
	scan := scanAgents(t, map[string]string{
		"user/.claude.json":   `{"mcpServers": ` + server("1.0.0") + `, "projects": {"{root}/user/work": {"mcpServers": ` + server("2.0.0") + `}}}`,
		"user/work/README.md": "x",
	}, facts.AgentClaudeCode)
	terminal := reportsOf(t, scan)["terminal"]
	for _, shown := range []string{"pkg@1.0.0", "pkg@2.0.0"} {
		if !strings.Contains(terminal, shown) {
			t.Errorf("the terminal report does not show %s:\n%s", shown, terminal)
		}
	}
}

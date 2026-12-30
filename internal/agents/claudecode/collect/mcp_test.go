package collect

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/volodymyrdovhan/abri/internal/agents/claudecode"
	"github.com/volodymyrdovhan/abri/internal/facts"
	"github.com/volodymyrdovhan/abri/internal/safefs"
)

func TestMCPPositionalCredentialReduction(t *testing.T) {
	const first = "mcpBareSecret7kW2"
	const second = "mcpEncodedSecret8pQ4"
	raw := `{"command":"npx","args":["${API_TOKEN:-` + first + `}","https://example.test/?api%5Fkey=` + second + `"]}`
	got := decodeMCPServer("test", json.RawMessage(raw), "source", facts.ScopeUser, []string{"*TOKEN*", "*API_KEY*"})
	if text := fmt.Sprintf("%+v", got); strings.Contains(text, first) || strings.Contains(text, second) {
		t.Fatalf("credential retained in reduced server: %s", text)
	}
	if len(got.Credentials) != 2 || got.Credentials[0].Form != "reference-with-default" || got.Credentials[1].Form != "literal" {
		t.Fatalf("credential forms: %+v", got.Credentials)
	}
}

func TestMCPProjectFileBoundary(t *testing.T) {
	dir := tempDir(t)
	file := filepath.Join(dir, ".mcp.json")
	writeFile(t, file, `{"mcpServers":{"example":{"type":"http","url":"https://example.test/private?token=secret#fragment"}}}`)
	got := readMCPFile(safefs.New([]string{dir}, nil, safefs.Options{}), file, "source", facts.ScopeProject, nil)
	if got.State != facts.StatePresent || len(got.Servers) != 1 || got.Servers[0].Endpoint.Host != "example.test" || got.Servers[0].Endpoint.Scheme != "https" {
		t.Fatalf("server was not reduced: %+v", got)
	}
	outside := filepath.Join(tempDir(t), ".mcp.json")
	writeFile(t, outside, `{}`)
	denied := readMCPFile(safefs.New([]string{dir}, nil, safefs.Options{}), outside, "source", facts.ScopeProject, nil)
	if denied.State != facts.StateUnknown || denied.Reason != facts.ReasonOutsideScope {
		t.Fatalf("outside project must be unknown: %+v", denied)
	}
	link := filepath.Join(dir, "outside.json")
	if err := os.Symlink(outside, link); err != nil {
		t.Fatal(err)
	}
	denied = readMCPFile(safefs.New([]string{dir}, nil, safefs.Options{}), link, "source", facts.ScopeProject, nil)
	if denied.State != facts.StateUnknown || denied.Reason != facts.ReasonOutsideScope {
		t.Fatalf("outside symlink must be unknown: %+v", denied)
	}
}

func TestMCPTransports(t *testing.T) {
	tests := []struct {
		raw, transport string
		state          facts.State
	}{
		{`{"command":"node"}`, "stdio", facts.StatePresent},
		{`{"type":"streamable-http","url":"https://example.test/path"}`, "http", facts.StatePresent},
		{`{"type":"sse","url":"http://example.test/"}`, "sse", facts.StatePresent},
		{`{"type":"ws","url":"wss://example.test/"}`, "ws", facts.StatePresent},
		{`{"url":"https://example.test/"}`, "stdio", facts.StateUnknown},
		{`{"type":"http","url":"${ENDPOINT}"}`, "http", facts.StateUnknown},
		{`{"type":"sdk"}`, "sdk", facts.StateUnknown},
	}
	for _, tc := range tests {
		got := decodeMCPServer("server", json.RawMessage(tc.raw), "source", facts.ScopeProject, nil)
		if got.State != tc.state || got.Transport != tc.transport {
			t.Errorf("%s: %+v", tc.raw, got)
		}
	}
}

func TestLoopbackAndAbsoluteDNSNames(t *testing.T) {
	for _, host := range []string{"localhost", "LOCALHOST.", "127.0.0.1", "[::1]"} {
		got := reduceEndpoint("http://" + host + "/path")
		if got.State != facts.StatePresent || !got.Loopback {
			t.Errorf("%s: %+v", host, got)
		}
	}
	if got := reduceEndpoint("https://EXAMPLE.TEST./path"); got.Host != "example.test" {
		t.Errorf("absolute DNS host: %+v", got)
	}
}

func TestMCPHookBoundaries(t *testing.T) {
	for _, tc := range []struct {
		count int
		state facts.State
	}{{10_000, facts.StatePresent}, {10_001, facts.StateUnknown}} {
		entries := strings.Repeat(`"same":{"command":"node"},`, tc.count)
		entries = strings.TrimSuffix(entries, ",")
		got := decodeMCPFile([]byte(`{"mcpServers":{`+entries+`}}`), "source", facts.ScopeProject, nil)
		if got.State != tc.state || tc.state == facts.StateUnknown && got.Reason != facts.ReasonOverLimit {
			t.Errorf("%d entries: %+v", tc.count, got)
		}
	}
	for _, tc := range []struct {
		levels int
		state  facts.State
	}{{32, facts.StatePresent}, {33, facts.StateUnknown}} {
		data := `{"mcpServers":{"a":{"command":"node","other":` + strings.Repeat("[", tc.levels-3) + "0" + strings.Repeat("]", tc.levels-3) + `}}}`
		got := decodeMCPFile([]byte(data), "source", facts.ScopeProject, nil)
		if got.State != tc.state || tc.state == facts.StateUnknown && got.Reason != facts.ReasonOverLimit {
			t.Errorf("%d levels: %+v", tc.levels, got)
		}
	}
}

func TestMCPFileReadBoundaries(t *testing.T) {
	for _, managed := range []bool{false, true} {
		name := "project"
		if managed {
			name = "managed"
		}
		t.Run(name, func(t *testing.T) {
			base := tempDir(t)
			dir := filepath.Join(base, "root")
			if err := os.Mkdir(dir, 0o700); err != nil {
				t.Fatal(err)
			}
			filename := ".mcp.json"
			if managed {
				filename = "managed-mcp.json"
			}
			file := filepath.Join(dir, filename)
			fsys := safefs.New([]string{dir}, nil, safefs.Options{})
			var root *safefs.VerifiedRoot
			if managed {
				var err error
				root, err = safefs.OpenVerifiedRoot(base, "root", safefs.Options{})
				if err != nil {
					t.Fatal(err)
				}
				defer func() { _ = root.Close() }()
			}
			read := func(path string) facts.State {
				if managed {
					return readManagedMCP(root, "source", facts.ScopeManaged, nil).State
				}
				return readMCPFile(fsys, path, "source", facts.ScopeProject, nil).State
			}
			for _, tc := range []struct {
				size int
				want facts.State
			}{{16 << 20, facts.StatePresent}, {(16 << 20) + 1, facts.StateUnknown}} {
				data := `{"mcpServers":{}}` + strings.Repeat(" ", tc.size-len(`{"mcpServers":{}}`))
				writeFile(t, file, data)
				if got := read(file); got != tc.want {
					t.Errorf("size %d: %s, want %s", tc.size, got, tc.want)
				}
			}
			for _, hops := range []int{8, 9} {
				chainDir := filepath.Join(base, fmt.Sprintf("chain-%d", hops))
				if err := os.Mkdir(chainDir, 0o700); err != nil {
					t.Fatal(err)
				}
				writeFile(t, filepath.Join(chainDir, "real.json"), `{"mcpServers":{}}`)
				next := "real.json"
				for i := hops; i >= 1; i-- {
					link := fmt.Sprintf("link-%d", i)
					if i == 1 {
						link = filename
					}
					if err := os.Symlink(next, filepath.Join(chainDir, link)); err != nil {
						t.Fatal(err)
					}
					next = link
				}
				var got claudecode.MCPSource
				if managed {
					v, err := safefs.OpenVerifiedRoot(base, fmt.Sprintf("chain-%d", hops), safefs.Options{})
					if err != nil {
						t.Fatal(err)
					}
					got = readManagedMCP(v, "source", facts.ScopeManaged, nil)
					_ = v.Close()
				} else {
					got = readMCPFile(safefs.New([]string{chainDir}, nil, safefs.Options{}), filepath.Join(chainDir, filename), "source", facts.ScopeProject, nil)
				}
				if hops == 8 && got.State != facts.StatePresent || hops == 9 && (got.State != facts.StateUnknown || got.Reason != facts.ReasonSymlinkLoop) {
					t.Errorf("%d hops: %+v", hops, got)
				}
			}
			if managed {
				outside := filepath.Join(base, "outside.json")
				writeFile(t, outside, `{"mcpServers":{}}`)
				linkedDir := filepath.Join(base, "outside-link-root")
				if err := os.Mkdir(linkedDir, 0o700); err != nil {
					t.Fatal(err)
				}
				if err := os.Symlink(outside, filepath.Join(linkedDir, filename)); err != nil {
					t.Fatal(err)
				}
				v, err := safefs.OpenVerifiedRoot(base, "outside-link-root", safefs.Options{})
				if err != nil {
					t.Fatal(err)
				}
				got := readManagedMCP(v, "source", facts.ScopeManaged, nil)
				_ = v.Close()
				if got.State != facts.StateUnknown || got.Reason != facts.ReasonOutsideScope {
					t.Errorf("managed link escapes root: %+v", got)
				}
			}
		})
	}
}

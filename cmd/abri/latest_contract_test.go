package main

import (
	"bytes"
	"context"
	"crypto/x509"
	"encoding/json"
	"errors"
	"io"
	"io/fs"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"testing/iotest"

	"github.com/volodymyrdovhan/abri/internal/app"
	"github.com/volodymyrdovhan/abri/internal/registry"
	"github.com/volodymyrdovhan/abri/internal/safefs"
	"github.com/volodymyrdovhan/abri/internal/schematest"
)

// The contract of `scan --check-latest` (spec v0.1-12). The registries are an in-process server
// that records every request: no test reaches the real ones. Every package name is made up.

type fakeRegistry struct {
	server   *httptest.Server
	mu       sync.Mutex
	requests []string
	// clients counts the registry clients built.
	clients int
}

var fakeAnswers = map[string]string{
	"registry.npmjs.org/@example/files/latest": `{"name":"@example/files","version":"1.2.0"}`,
	"registry.npmjs.org/example-search/latest": `{"name":"example-search","version":"3.0.0"}`,
	"pypi.org/pypi/example-clock/json":         `{"info":{"name":"example-clock","version":"2.0"}}`,
}

func latestHarness(t *testing.T, servers string) (*harness, *fakeRegistry) {
	t.Helper()
	h := newHarness(t)
	h.putFile(t, ".claude.json", `{"mcpServers": {`+servers+`}}`)
	f := &fakeRegistry{}
	f.server = httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		f.mu.Lock()
		defer f.mu.Unlock()
		headers := r.Header.Clone()
		headers.Del("Connection")
		var keys []string
		for key := range headers {
			keys = append(keys, key+"="+headers.Get(key))
		}
		f.requests = append(f.requests, r.Method+" "+r.Host+r.URL.RequestURI()+" "+strings.Join(keys, ";"))
		body, ok := fakeAnswers[r.Host+r.URL.Path]
		if !ok {
			w.WriteHeader(http.StatusNotFound)
			return
		}
		_, _ = io.WriteString(w, body)
	}))
	t.Cleanup(f.server.Close)
	h.d.environ = func() []string { return nil }
	h.d.newFetcher = func() app.Fetcher {
		f.clients++
		transport := registry.Transport()
		address := f.server.Listener.Addr().String()
		transport.DialContext = func(ctx context.Context, network, _ string) (net.Conn, error) {
			var d net.Dialer
			return d.DialContext(ctx, network, address)
		}
		roots := x509.NewCertPool()
		roots.AddCert(f.server.Certificate())
		transport.TLSClientConfig.RootCAs, transport.TLSClientConfig.ServerName = roots, "example.com"
		return registry.NewWithTransport(transport)
	}
	return h, f
}

const (
	pinnedServer = `"files": {"command": "npx", "args": ["-y", "@example/files@1.0.0"]}`
	otherServers = `, "clock": {"command": "uvx", "args": ["example-clock==2.0.0"]},
		"search": {"command": "npx", "args": ["example-search"]},
		"gone": {"command": "npx", "args": ["example-gone@1.0.0"]}`
)

func (h *harness) answer(text string) { h.d.stdin = strings.NewReader(text) }

// TestSC001CheckAfterYes checks the question, the exact requests and the three outputs.
func TestSC001CheckAfterYes(t *testing.T) {
	for _, yes := range []string{"y\n", "Y\r\n", "yes\n", " YES \n"} {
		h, f := latestHarness(t, pinnedServer+otherServers)
		h.answer(yes)
		htmlPath := filepath.Join(h.d.root, "report.html")
		code, stdout, stderr := h.run("scan", "--check-latest", "--html", htmlPath)
		if code != exitOK {
			t.Fatalf("exit %d, stderr %q", code, stderr)
		}
		question := "abri: --check-latest would send 4 package names to these public registries:\n" +
			"  host  registry.npmjs.org\n  host  pypi.org\n" +
			"  npm   @example/files\n  npm   example-gone\n  npm   example-search\n  pypi  example-clock\n" +
			"Only these names are sent. Each registry also sees your computer's IP address and the time of the request.\nSend them? [y/N] "
		if stderr != question {
			t.Fatalf("stderr = %q", stderr)
		}
		slices.Sort(f.requests)
		want := []string{
			"GET pypi.org/pypi/example-clock/json User-Agent=abri",
			"GET registry.npmjs.org/@example/files/latest User-Agent=abri",
			"GET registry.npmjs.org/example-gone/latest User-Agent=abri",
			"GET registry.npmjs.org/example-search/latest User-Agent=abri",
		}
		if !slices.Equal(f.requests, want) || f.clients != 1 {
			t.Fatalf("requests %v", f.requests)
		}
		for _, line := range []string{
			"Latest published versions", "Checked 2026-10-26 12:00:00 UTC at registry.npmjs.org, pypi.org.",
			"  npm  @example/files  referenced 1.0.0  latest 1.2.0  older than latest",
			"  npm  example-gone  referenced 1.0.0  unknown: the registry does not know the name",
			"  npm  example-search  latest 3.0.0  version not fixed",
			"  pypi  example-clock  referenced 2.0.0  latest 2.0  matches latest",
		} {
			if !strings.Contains(stdout, line) {
				t.Fatalf("missing %q:\n%s", line, stdout)
			}
		}
		page := readFile(t, htmlPath)
		if !strings.Contains(page, `<h2 id="latest">Latest published versions</h2>`) || !strings.Contains(page, "older than latest") || !strings.Contains(page, `href="#latest"`) {
			t.Fatal("the HTML report lacks the section")
		}
		for _, output := range []string{stdout, page} {
			if strings.Contains(strings.ToLower(output), "up to date") {
				t.Fatal("the words \"up to date\" are not used")
			}
		}
	}
}

func readFile(t *testing.T, path string) string {
	t.Helper()
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	return string(data)
}

// shortWriter takes half of each write and reports no error. It has no WriteString of its own.
type shortWriter struct{}

func (shortWriter) Write(p []byte) (int, error) { return len(p) / 2, nil }

// TestFR002NothingWithoutYes checks every other answer and an unwritten question: no client is
// built, nothing is requested and the rest of the report is that of a scan without the flag.
func TestFR002NothingWithoutYes(t *testing.T) {
	h, f := latestHarness(t, pinnedServer)
	_, plain, _ := h.run("scan")
	answers := map[string]io.Reader{
		"empty line": strings.NewReader("\n"), "no": strings.NewReader("n\n"), "yess": strings.NewReader("yess\n"),
		"end of input": strings.NewReader(""), "no end of line": strings.NewReader("y"),
		"long line": strings.NewReader("y" + strings.Repeat(" ", 200) + "\n"), "read error": iotest.ErrReader(errors.New("x")),
	}
	for name, stdin := range answers {
		h.d.stdin = stdin
		code, stdout, stderr := h.run("scan", "--check-latest")
		if code != exitOK || len(f.requests) != 0 || f.clients != 0 {
			t.Fatalf("%s: exit %d, requests %v, clients %d, stderr %q", name, code, f.requests, f.clients, stderr)
		}
		before, after, found := strings.Cut(stdout, "\nLatest published versions\n")
		if !found || strings.TrimRight(before, "\n") != strings.TrimRight(plain, "\n") {
			t.Fatalf("%s: the rest of the report changed:\n%s", name, stdout)
		}
		if !strings.Contains(after, "nothing was sent") || !strings.Contains(after, "not checked: you did not confirm sending the names") {
			t.Fatalf("%s:\n%s", name, after)
		}
	}
	h.answer("y\n")
	var out bytes.Buffer
	code := run([]string{"scan", "--no-snapshot", "--check-latest"}, func(string) (string, bool) { return "", false }, &out, shortWriter{}, h.d)
	if code != exitOK || len(f.requests) != 0 || f.clients != 0 {
		t.Fatalf("a question not written in full must send nothing: %v", f.requests)
	}
}

// TestFR001OnlyTheFlag checks that without the flag no client is built and no package manager
// configuration is read, whatever the files and variables say.
func TestFR001OnlyTheFlag(t *testing.T) {
	h, _ := latestHarness(t, pinnedServer)
	h.putFile(t, ".npmrc", "check-latest=true\n")
	h.putFile(t, ".config/uv/uv.toml", "check-latest = true\n")
	h.putFile(t, "Library/Application Support/pip/pip.conf", "[global]\ncheck-latest = true\n")
	h.putFile(t, ".claude/settings.json", `{"env": {"ABRI_CHECK_LATEST": "1"}}`)
	h.env["ABRI_CHECK_LATEST"] = "1"
	h.d.environ = func() []string { t.Fatal("the variables of the process were listed"); return nil }
	h.d.newFetcher = func() app.Fetcher { t.Fatal("a registry client was built"); return nil }
	var accessed []string
	h.d.wrapObserve = func(next func(safefs.Op, string)) func(safefs.Op, string) {
		return func(op safefs.Op, path string) {
			base := filepath.Base(path)
			if base == "uv.toml" || base == "pip.conf" || base == "pyproject.toml" || base == "npmrc" || base == ".npmrc" && op == safefs.OpOpen {
				accessed = append(accessed, string(op)+" "+path)
			}
			next(op, path)
		}
	}
	project := h.project(t)
	for _, args := range [][]string{{"scan"}, {"scan", "--project", project, "--json", "-"}, {"diff"}, {"version"}} {
		h.run(args...)
	}
	if len(accessed) != 0 {
		t.Fatalf("read without the flag: %v", accessed)
	}
}

// TestFR003NothingToCheck checks that with nothing to send nothing is asked.
func TestFR003NothingToCheck(t *testing.T) {
	h, f := latestHarness(t, `"local": {"command": "node", "args": ["server.js"]}`)
	h.d.stdin = iotest.ErrReader(errors.New("standard input must not be read"))
	code, stdout, stderr := h.run("scan", "--check-latest", "--json", "-")
	if code != exitOK || f.clients != 0 || stderr != "abri: --check-latest: there is no package name to send, so nothing is asked.\n" {
		t.Fatalf("exit %d, stderr %q", code, stderr)
	}
	doc := reportDocument(t, stdout)
	if doc.Latest.Status != "nothing-to-check" || len(doc.Latest.Packages) != 0 {
		t.Fatalf("%+v", doc.Latest)
	}
}

type document struct {
	Schema string          `json:"schema"`
	Scan   json.RawMessage `json:"scan"`
	Latest struct {
		Status    string   `json:"status"`
		CheckedAt string   `json:"checkedAt"`
		Hosts     []string `json:"hosts"`
		Packages  []struct {
			Registry, Name, Result, Reason string
		} `json:"packages"`
	} `json:"latest"`
}

func reportDocument(t *testing.T, data string) document {
	t.Helper()
	if err := schematest.Valid(t, schematest.ReportSchema(t), []byte(data)); err != nil {
		t.Fatalf("report-1: %v\n%s", err, data)
	}
	var doc document
	if err := json.Unmarshal([]byte(data), &doc); err != nil {
		t.Fatal(err)
	}
	return doc
}

// TestFR013JSONDocument checks report-1 after a yes and a no: its scan is the plain report.
func TestFR013JSONDocument(t *testing.T) {
	h, _ := latestHarness(t, pinnedServer+otherServers)
	_, plain, _ := h.run("scan", "--json", "-")
	for answer, status := range map[string]string{"y\n": "checked", "n\n": "declined"} {
		h.answer(answer)
		_, stdout, _ := h.run("scan", "--check-latest", "--json", "-")
		doc := reportDocument(t, stdout)
		if doc.Schema != "urn:abri:schema:report:1" || doc.Latest.Status != status || (doc.Latest.CheckedAt != "") != (status == "checked") {
			t.Fatalf("%q: %+v", answer, doc.Latest)
		}
		var got, want any
		if err := json.Unmarshal(doc.Scan, &got); err != nil {
			t.Fatal(err)
		}
		if err := json.Unmarshal([]byte(plain), &want); err != nil {
			t.Fatal(err)
		}
		a, _ := json.Marshal(got)
		b, _ := json.Marshal(want)
		if !bytes.Equal(a, b) {
			t.Fatalf("%q: the scan differs from a scan without the flag", answer)
		}
	}
}

// TestFR006HeldNamesAreNeverSent checks holds end to end: the names are neither shown in the
// question nor requested.
func TestFR006HeldNamesAreNeverSent(t *testing.T) {
	tests := []struct {
		name    string
		arrange func(t *testing.T, h *harness)
		sent    []string
	}{
		{"scope registry", func(t *testing.T, h *harness) {
			h.putFile(t, ".npmrc", "@example:registry=https://npm.internal.example/\n")
		}, []string{"example-gone", "example-search", "example-clock"}},
		{"npm registry variable", func(_ *testing.T, h *harness) {
			h.d.environ = func() []string { return []string{"NPM_CONFIG_REGISTRY=https://npm.internal.example/"} }
		}, []string{"example-clock"}},
		{"pip index", func(t *testing.T, h *harness) {
			h.putFile(t, ".config/pip/pip.conf", "[global]\nindex-url=https://pkg.internal.example/simple\n")
		}, []string{"@example/files", "example-gone", "example-search"}},
		{"settings env block", func(t *testing.T, h *harness) {
			h.settings(t, `{"env": {"UV_INDEX_URL": "https://pkg.internal.example"}}`)
		}, []string{"@example/files", "example-gone", "example-search"}},
		{"server env", func(t *testing.T, h *harness) {
			h.putFile(t, ".claude.json", `{"mcpServers": {`+pinnedServer+otherServers+`, "other": {"command": "npx", "args": ["other"], "env": {"HOME": "/x"}}, "cwd": {"command": "npx", "args": ["example-search"], "cwd": "/x"}}}`)
		}, []string{"@example/files", "example-gone", "example-clock"}},
		{"options in another server", func(t *testing.T, h *harness) {
			h.putFile(t, ".claude.json", `{"mcpServers": {`+pinnedServer+`, "private": {"command": "npx", "args": ["--registry=https://npm.internal.example/", "@example/files"]}}}`)
		}, nil},
		{"hook with an assignment", func(t *testing.T, h *harness) {
			h.putFile(t, ".claude.json", `{"mcpServers": {`+pinnedServer+`}}`)
			h.settings(t, `{"hooks": {"Stop": [{"hooks": [{"type": "command", "command": "npm_config_registry=https://npm.internal.example/ npx @example/files"}]}]}}`)
		}, nil},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			h, f := latestHarness(t, pinnedServer+otherServers)
			tt.arrange(t, h)
			h.answer("y\n")
			_, stdout, stderr := h.run("scan", "--check-latest")
			var sent []string
			for _, r := range f.requests {
				url := strings.Fields(r)[1]
				url = strings.TrimSuffix(strings.TrimSuffix(url, "/latest"), "/json")
				_, name, _ := strings.Cut(url, "/")
				sent = append(sent, strings.TrimPrefix(name, "pypi/"))
			}
			slices.Sort(sent)
			want := slices.Clone(tt.sent)
			slices.Sort(want)
			if !slices.Equal(sent, want) {
				t.Fatalf("sent %v, want %v\n%s", sent, want, stderr)
			}
			if !strings.Contains(stdout, "not checked: ") {
				t.Fatalf("held names are not listed:\n%s", stdout)
			}
		})
	}
}

// TestSC004Canaries plants a token in every file and place the check reads or passes by, and
// looks for it in every output, request and snapshot.
func TestSC004Canaries(t *testing.T) {
	const canary = "CANARY9Zq"
	h, f := latestHarness(t, `"files": {"command": "npx", "args": ["-y", "@example/files@1.0.0", "--token", "`+canary+`"], "env": {"API_TOKEN": "`+canary+`"}},
		"clock": {"command": "uvx", "args": ["--index-url", "https://u:`+canary+`@pkg.internal.example", "example-clock"]}`)
	project := h.project(t)
	h.putFile(t, ".npmrc", "//registry.example/:_authToken="+canary+"\nemail="+canary+"\n")
	h.putFile(t, ".config/pip/pip.conf", "[global]\ncert="+canary+"\n")
	h.putFile(t, ".pip/pip.conf", "[global]\nindex-url=https://"+canary+"@pkg.internal.example\n")
	h.putFile(t, ".config/uv/uv.toml", "index-url = \"https://"+canary+"@pkg.internal.example\"\n")
	for name, content := range map[string]string{".npmrc": "x=" + canary, "uv.toml": canary + " =", "pyproject.toml": "[tool.uv]\nindex-url = '" + canary + "'\n"} {
		if err := os.WriteFile(filepath.Join(project, name), []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	h.d.environ = func() []string { return []string{"SOME_SECRET=" + canary} }
	h.tracking = true
	htmlPath, jsonPath := filepath.Join(h.d.root, "r.html"), filepath.Join(h.d.root, "r.json")
	var outputs []string
	for range 2 {
		h.answer("y\n")
		_, stdout, stderr := h.run("scan", "--check-latest", "--project", project, "--html", htmlPath, "--json", jsonPath, "--debug")
		outputs = append(outputs, stdout, stderr, readFile(t, htmlPath), readFile(t, jsonPath))
	}
	outputs = append(outputs, strings.Join(f.requests, "\n"))
	snapshots := 0
	err := filepath.WalkDir(h.stateDir(), func(path string, e fs.DirEntry, err error) error {
		if err != nil || e.IsDir() {
			return err
		}
		snapshots++
		data := readFile(t, path)
		if strings.Contains(data, "urn:abri:schema:report") || strings.Contains(data, `"latest":`) {
			t.Errorf("a snapshot holds a result of the check: %s", path)
		}
		outputs = append(outputs, data)
		return nil
	})
	if err != nil || snapshots == 0 || len(f.requests) == 0 {
		t.Fatalf("snapshots %d, requests %d, %v", snapshots, len(f.requests), err)
	}
	for i, out := range outputs {
		if strings.Contains(out, canary) || strings.Contains(strings.ToLower(out), strings.ToLower(canary)) {
			t.Fatalf("the token reached output %d:\n%s", i, out)
		}
	}
}

// TestFR014NoEffectOnTracking checks that the results create no finding and no change.
func TestFR014NoEffectOnTracking(t *testing.T) {
	h, _ := latestHarness(t, pinnedServer)
	h.tracking = true
	first, _, _ := h.run("scan")
	h.answer("y\n")
	second, stdout, _ := h.run("scan", "--check-latest")
	if first != second {
		t.Fatalf("exit %d, then %d", first, second)
	}
	code, diff, _ := h.run("diff")
	if code != exitOK || strings.Contains(diff, "1.2.0") || !strings.Contains(stdout, "1.2.0") {
		t.Fatalf("diff %d:\n%s", code, diff)
	}
}

// TestFR007ReportNeverReplacesAConfiguration checks that a report target the check reads is
// refused as any other source.
func TestFR007ReportNeverReplacesAConfiguration(t *testing.T) {
	h, _ := latestHarness(t, pinnedServer)
	h.putFile(t, ".config/pip/pip.conf", "[global]\n")
	target := filepath.Join(h.home, ".config", "pip", "pip.conf")
	h.answer("n\n")
	code, _, stderr := h.run("scan", "--check-latest", "--json", target)
	if code != exitFailed || readFile(t, target) != "[global]\n" {
		t.Fatalf("exit %d, stderr %q", code, stderr)
	}
}

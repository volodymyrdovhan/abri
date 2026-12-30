package collect

import (
	"encoding/json"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/volodymyrdovhan/abri/internal/facts"
	"github.com/volodymyrdovhan/abri/internal/platform"
	"github.com/volodymyrdovhan/abri/internal/platform/fake"
	"github.com/volodymyrdovhan/abri/internal/safefs"
)

// scanWith lays out files, given by path below the root, lets arrange add links and scans the
// project user/work. It returns the result and the files opened.
func scanWith(t *testing.T, files map[string]string, codexHomes []string, arrange func(place func(string) string) error) (facts.AgentResult, []string) {
	t.Helper()
	root := tempDir(t)
	place := func(name string) string { return filepath.Join(root, filepath.FromSlash(name)) }
	for name, content := range files {
		writeFile(t, place(name), content)
	}
	if arrange != nil {
		if err := arrange(place); err != nil {
			t.Fatal(err)
		}
	}
	agent := Agent{Anchors: fake.New(root, platform.MacOS)}
	for _, home := range codexHomes {
		agent.CodexHomes = append(agent.CodexHomes, place(home))
	}
	var opened []string
	agent.Observe = func(op safefs.Op, p string) {
		if op == safefs.OpOpen {
			opened = append(opened, p)
		}
	}
	req := facts.ScanRequest{Projects: []string{place("user/work")}, Env: map[string]string{}}
	req.Data.SensitiveLocations = []facts.SensitiveLocation{
		{Category: "docker", Label: "Docker", Anchor: "home", Path: ".docker/config.json", Kind: "file"},
		{Category: "dotenv", Label: "env", Anchor: "project", Path: ".env", Kind: "file"},
	}
	res, err := agent.Scan(t.Context(), req)
	if err != nil {
		t.Fatal(err)
	}
	return res, opened
}

// A settings, MCP or plugin file that is a link, symbolic or hard, to a credential file is never
// opened, and the report says why.
func TestConfigurationLinksOpenNoCredential(t *testing.T) {
	const canary = `{"env": {"CANARY": "x"}, "mcpServers": {"CANARY": {"command": "x"}}}`
	for _, link := range []string{
		"user/work/.claude/settings.json", "user/work/.claude/settings.local.json", "user/work/.mcp.json",
		"user/.claude/settings.json", "user/.claude/plugins/installed_plugins.json",
	} {
		base := "user/work/"
		if strings.HasPrefix(link, "user/.claude/") {
			base = "user/.claude/"
		}
		if strings.Contains(link, "/plugins/") {
			base += "plugins/"
		}
		for _, secret := range []string{".env", ".aws/credentials", ".aws.bak/credentials", "auth copy.json", "server.pem", ".credentials.json"} {
			for _, hard := range []bool{false, true} {
				files := map[string]string{"user/work/.git/HEAD": "", "user/.claude/keep": "", base + secret: canary}
				res, opened := scanWith(t, files, nil, func(place func(string) string) error {
					if err := os.MkdirAll(filepath.Dir(place(link)), 0o755); err != nil {
						return err
					}
					if hard {
						return os.Link(place(base+secret), place(link))
					}
					target, err := filepath.Rel(filepath.Dir(place(link)), place(base+secret))
					if err != nil {
						return err
					}
					return os.Symlink(target, place(link))
				})
				for _, p := range opened {
					if strings.HasSuffix(p, "/"+secret) || strings.HasSuffix(p, link) {
						t.Errorf("%s -> %s (hard %v): opened %s", link, secret, hard, p)
					}
				}
				if data, err := json.Marshal(res); err != nil || strings.Contains(string(data), "CANARY") {
					t.Errorf("%s -> %s (hard %v): a canary reached the result (%v)", link, secret, hard, err)
				}
				want := facts.ReasonProtectedTarget
				if hard {
					want = facts.ReasonHardLinked
				}
				i := slices.IndexFunc(res.Sources, func(s facts.Source) bool { return strings.HasSuffix(s.Path, strings.TrimPrefix(link, "user")) })
				if i < 0 || res.Sources[i].State != facts.StateUnknown || res.Sources[i].Reason != want {
					t.Errorf("%s -> %s (hard %v): source %d of %+v", link, secret, hard, i, res.Sources)
				}
			}
		}
	}
}

// The state files are the one exception by name: they are still read, and so are ordinary links.
func TestStateFileAndOrdinaryLinksAreRead(t *testing.T) {
	files := map[string]string{
		"user/work/.git/HEAD": "", "user/.claude.json": `{"projects": {}}`, "user/.claude/keep": "", "user/work/shared.json": `{}`, "user/work/.claude/keep": "",
	}
	_, opened := scanWith(t, files, nil, func(place func(string) string) error {
		return os.Symlink("../shared.json", place("user/work/.claude/settings.json"))
	})
	for _, want := range []string{"/user/.claude.json", "/user/work/shared.json"} {
		if !slices.ContainsFunc(opened, func(p string) bool { return strings.HasSuffix(p, want) }) {
			t.Errorf("%s was not read: %v", want, opened)
		}
	}
}

// A Codex home that only --codex-home names keeps its secrets from the Claude Code scan too.
func TestNamedCodexHomeIsProtected(t *testing.T) {
	files := map[string]string{
		"user/work/.git/HEAD": "", "user/work/CLAUDE.md": "@codex/secrets/other.md\n@codex/plain.md\n",
		"user/work/codex/secrets/other.md": "CANARY", "user/work/codex/plain.md": "x",
	}
	isSecret := func(p string) bool { return strings.HasSuffix(p, "/secrets/other.md") }
	if _, opened := scanWith(t, files, nil, nil); !slices.ContainsFunc(opened, isSecret) {
		t.Fatal("the fixture does not reach the file without the flag")
	}
	_, opened := scanWith(t, files, []string{"user/work/codex"}, nil)
	if slices.ContainsFunc(opened, isSecret) {
		t.Errorf("opened %v", opened)
	}
	if !slices.ContainsFunc(opened, func(p string) bool { return strings.HasSuffix(p, "/codex/plain.md") }) {
		t.Errorf("the ordinary import was not read: %v", opened)
	}
}

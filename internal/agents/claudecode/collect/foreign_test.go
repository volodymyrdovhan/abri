package collect

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/volodymyrdovhan/abri/internal/facts"
	"github.com/volodymyrdovhan/abri/internal/safefs"
)

// Codex's sign-in files are refused by name and through a hard link, and its TOML files are read
// without a content identity (spec v0.1-8 NFR-002).
func TestForeignAgentFiles(t *testing.T) {
	home, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	custom := filepath.Join(home, "elsewhere")
	for _, p := range []string{".codex/auth.json", ".codex/config.toml", "elsewhere/x.toml", "project/notes.toml", "project/auth.json", ".codex/secrets/gateway_oauth.json", ".gemini/antigravity-cli/brain/t.md", ".gemini.bak/antigravity-cli/brain/t.md", ".gemini/GEMINI.md", "project/mcp_oauth_tokens.json", "project/gateway_oauth.json", "project/secrets/x.json"} {
		full := filepath.Join(home, filepath.FromSlash(p))
		if err := os.MkdirAll(filepath.Dir(full), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(full, []byte("key = 1\n"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.Link(filepath.Join(home, ".codex", "auth.json"), filepath.Join(home, "project", "alias.md")); err != nil {
		t.Fatal(err)
	}
	if err := os.Link(filepath.Join(home, ".codex", "secrets", "gateway_oauth.json"), filepath.Join(home, "project", "token.md")); err != nil {
		t.Fatal(err)
	}
	others := otherCredentials([]string{home}, []string{custom}, nil, nil)
	deny := others.deny(safefs.Options{})
	for path, want := range map[string]bool{
		".codex/auth.json": true, "project/auth.json": true, "project/alias.md": true,
		".codex/secrets/gateway_oauth.json": true, "project/gateway_oauth.json": true, "project/token.md": true,
		".gemini/antigravity-cli/brain/t.md": true, ".gemini.bak/antigravity-cli/brain/t.md": true, "project/mcp_oauth_tokens.json": true, ".gemini/GEMINI.md": false,
		".codex/config.toml": false, "project/notes.toml": false, "project/secrets/x.json": false,
	} {
		full := filepath.Join(home, filepath.FromSlash(path))
		info, err := os.Lstat(full)
		if err != nil {
			t.Fatal(err)
		}
		if got := deny(full, info); got != want {
			t.Errorf("deny(%s) = %v", path, got)
		}
	}

	root, err := safefs.OpenVerifiedRoot(filepath.Dir(home), filepath.Base(home), safefs.Options{})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = root.Close() }()
	for path, want := range map[string]facts.ContentIdentity{
		".codex/config.toml": facts.ContentIdentityUnknown,
		"elsewhere/x.toml":   facts.ContentIdentityUnknown,
		"project/notes.toml": facts.ContentIdentityUnknown,
	} {
		res := newBodyReader(nil).read(root, filepath.FromSlash(path), bodyRequest{})
		if got := res.identity.State(); res.State != facts.StatePresent || got != want {
			t.Errorf("%s: state %s, identity %s, want %s", path, res.State, got, want)
		}
	}
}

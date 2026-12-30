package protect

import (
	"slices"
	"testing"

	"github.com/volodymyrdovhan/abri/internal/facts"
)

func TestCodexFiles(t *testing.T) {
	named := Codex([]string{"/home/u/.codex"})
	for path, want := range map[string]bool{
		"/home/u/.codex/auth.json": true, "/elsewhere/AUTH.json": true, "/p/.credentials.json": true,
		"/home/u/.codex/secrets/gateway_oauth.json": true, "/home/u/.codex/secrets/anything": true,
		"/other/secrets/gateway_oauth.json": true, "/other/secrets/mcp_oauth.age": true,
		"/home/u/.codex/config.toml": false, "/p/secrets/notes.md": false, "/home/u/.codex/secrets-of-go.md": false,
	} {
		if got := named(path); got != want {
			t.Errorf("%s = %v, want %v", path, got, want)
		}
	}
	if files := CodexFiles([]string{"/a"}); !slices.Contains(files, "/a/secrets/gateway_oauth.json") || !slices.Contains(files, "/a/auth.json") {
		t.Errorf("files %v", files)
	}
}

// Every character APFS takes for ASCII letters when it ignores case, and what it takes it for.
func TestFold(t *testing.T) {
	for name, want := range map[string]string{
		".AWS": ".aws", ".aw\u017f": ".aws", ".\u017f\u017fh": ".ssh", ".\u00dfh": ".ssh", ".\u1e9eh": ".ssh",
		".\u212aube": ".kube", "con\ufb01g": "config", "\ufb00": "ff", "\ufb02": "fl", "\ufb03": "ffi", "\ufb04": "ffl",
		"ho\ufb05s": "hosts", "ho\ufb06s": "hosts", "caf\u00e9": "caf\u00e9",
	} {
		if got := Fold(name); got != want {
			t.Errorf("Fold(%q) = %q, want %q", name, got, want)
		}
	}
}

// A home that is a link protects its locations under both of its paths.
func TestTwoSpellingsOfAHome(t *testing.T) {
	specs := []facts.SensitiveLocation{
		{Anchor: Home, Path: ".docker/config.json", Kind: "file"},
		{Anchor: Home, Path: "tokens", Kind: "file"},
		{Anchor: Home, Path: ".config/gcloud", Kind: "dir"},
	}
	deny := Matcher(specs, "/home/u", "/data/u", "")
	for path, want := range map[string]bool{
		"/home/u/.docker/config.json": true, "/data/u/.docker/config.json": true, "/data/u/.docker/con\ufb01g.json": true,
		"/data/u/tokens": true, "/data/u/tokens.bak": true, "/data/u/.config/gcloud/x": true, "/other/.docker/config.json": false, "/tokens": false,
	} {
		if got := deny(path); got != want {
			t.Errorf("%s = %v, want %v", path, got, want)
		}
	}
	if !Under("/data/u/.CONFIG/gcloud/x", Dirs(specs, "/home/u", "/data/u")) {
		t.Error("a folder in another letter case is not under the location")
	}
}

// A copy of a credential file or folder is protected under the names that editors, the Finder,
// browsers, archivers and people give copies.
func TestCopiesOfCredentials(t *testing.T) {
	specs := []facts.SensitiveLocation{
		{Anchor: Home, Path: ".docker/config.json", Kind: "file"},
		{Anchor: Home, Path: ".config/gcloud", Kind: "dir"},
		{Anchor: Home, Path: ".netrc", Kind: "file"},
	}
	known, codex := Matcher(specs, "/home/u.old"), Codex([]string{"/home/u.old/.codex"})
	for _, path := range []string{
		"/p/auth copy.json", "/p/auth copy 2.json", "/p/auth 2.json", "/p/auth (1).json", "/p/auth.json copy", "/p/auth - Copy (2).json",
		"/p/auth.json.bak2", "/p/auth.json.bak.gz", "/p/auth.bak.json", "/p/auth.json-old", "/p/auth_backup.json", "/p/auth.json.20260102",
		"/p/auth.json.bak-2026-01-02T10:11:12Z", "/p/auth.json.tmp.123.9f3a", "/p/auth.json.~1~", "/p/.auth.json.swp", "/p/.netrc.swp", "/p/.auth.json.swo",
		"/p/.netrc copy", "/p/.claude copy.json", "/p/.claude.json.backup.1700000000", "/p/.credentials.json.zip",
		"/p/.aws.bak/credentials", "/p/.ssh copy/k", "/p/.kube-old/config", "/p/.aws.tar.gz", "/p/.gnupg_2026/x",
		"/home/u.old/.docker.bak/config.json", "/home/u.old/.docker/config copy.json", "/home/u.old/.config.old/gcloud/x",
		"/home/u.old/.config/gcloud 2/x", "/home/u.old/.codex.bak/secrets/x", "/home/u.old/.codex/secrets copy/x",
		"/p/id_rsa copy", "/p/server copy.pem", "/p/server.pem.bak2", "/p/.env copy", "/p/prod.env.old", "/p/history.jsonl.gz",
	} {
		if !known(path) && !codex(path) {
			t.Errorf("%s is not protected", path)
		}
	}
	for _, path := range []string{
		"/p/settings.json", "/p/settings copy.json", "/p/CLAUDE.md", "/p/CLAUDE.md.bak", "/p/.mcp.json", "/p/authors.json", "/p/auth.md",
		"/p/copy.json", "/p/notes 2.md", "/p/environment.md", "/p/aws.bak/notes.md", "/p/1.2.3/plugin.json", "/p/.bak", "/p/~", "/", "/p/keys.md",
		"/other/.docker.bak/config.json",
	} {
		if known(path) || codex(path) {
			t.Errorf("%s is protected", path)
		}
	}
}

func TestAntigravity(t *testing.T) {
	protected := Antigravity([]string{"/home/u/.gemini"})
	for path, want := range map[string]bool{
		"/home/u/.gemini/antigravity-cli/settings.json":                 false,
		"/home/u/.gemini/antigravity-cli/skills/a/SKILL.md":             false,
		"/home/u/.gemini/config/mcp_config.json":                        false,
		"/home/u/.gemini/config/skills/oauth-guide.md":                  false,
		"/home/u/.gemini/GEMINI.md":                                     false,
		"/p/.agents/rules/token.md":                                     false,
		"/home/u/.gemini/antigravity-cli/settings.json.corrupted.17000": true,
		"/home/u/.gemini/antigravity-cli/settings.json.bak":             true,
		"/home/u/.gemini/Antigravity-CLI/brain/1/transcript.txt":        true,
		"/home/u/.gemini/antigravity-cli/conversations/1.pb":            true,
		"/home/u/.gemini/antigravity-cli/anything-new":                  true,
		"/home/u/.gemini/antigravity-cli.bak/brain/x":                   true,
		"/home/u/.gemini/antigravity/mcp_oauth_tokens.json":             true,
		"/home/u/.gemini/antigravity/brain/x.md":                        true,
		"/home/u/.gemini/antigravity.old/x":                             true,
		"/home/u/.gemini.bak/antigravity-cli/brain/t.md":                true,
		"/home/u/.gemini.bak/antigravity-cli/settings.json.old":         true,
		"/home/u/.Gemini copy 2/config/agy-token-store":                 true,
		"/home/u/.gemini.bak/antigravity-cli.old/brain/t.md":            true,
		"/home/u/.gemini.tar.gz":                                        true,
		"/home/u/.gemini.bak/GEMINI.md":                                 false,
		"/home/u/.gemini.bak/config/skills/oauth-guide.md":              false,
		"/home/u/.gemini-notes/antigravity-cli/brain/t.md":              false,
		"/home/u/.gemini/oauth_creds.json":                              true,
		"/home/u/.gemini/config/agy-token-store":                        true,
		"/home/u/.gemini/tmp/x/logs.json":                               true,
		"/p/mcp_oauth_tokens copy.json":                                 true,
		"/p/OAuth_Creds.json":                                           true,
	} {
		if got := protected(path); got != want {
			t.Errorf("%s: protected %v, want %v", path, got, want)
		}
	}
}

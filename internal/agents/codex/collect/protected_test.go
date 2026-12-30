package collect

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/volodymyrdovhan/abri/internal/facts"
	"github.com/volodymyrdovhan/abri/internal/safefs"
)

// source is the recorded source whose path ends so.
func (s scan) source(t *testing.T, suffix string) facts.Source {
	t.Helper()
	i := slices.IndexFunc(s.result.Sources, func(o facts.Source) bool { return strings.HasSuffix(o.Path, suffix) })
	if i < 0 {
		t.Fatalf("no source %s in %v", suffix, s.result.Sources)
	}
	return s.result.Sources[i]
}

// clean fails when a file that holds a canary was opened, or its text reached the result.
func (s scan) clean(t *testing.T, canaries ...string) {
	t.Helper()
	for _, p := range s.opened {
		for _, c := range canaries {
			if strings.HasSuffix(p, c) {
				t.Errorf("opened %s", p)
			}
		}
	}
	data, err := json.Marshal(s.result)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(data), "CANARY") {
		t.Error("a canary reached the result")
	}
}

// A repository chooses the names of its instruction files, so it can name a credential file.
func TestFallbackNamesOpenNoCredential(t *testing.T) {
	names := []string{
		".env", ".env.local", "prod.env", "prod.env.local", ".netrc", "auth.json", "auth.json.bak", "auth.json~",
		"gateway_oauth.json", "id_ed25519", "server.pem", "server.pem.old", "history.jsonl",
	}
	for _, name := range names {
		for trust, table := range map[string]string{"trusted": trusted, "untrusted": untrusted, "no entry": ""} {
			t.Run(name+" "+trust, func(t *testing.T) {
				fallback := "project_doc_fallback_filenames = [\"" + name + "\"]\n"
				s := run(t, map[string]string{userConfig: table, gitDir: "", projectCfg: fallback, "home/work/" + name: "CANARY"}, []string{"home/work"}, nil, nil)
				s.clean(t, "/"+name)
				if trust == "trusted" {
					if got := s.source(t, "/work/"+name); got.State != facts.StateUnknown || got.Reason != facts.ReasonProtectedTarget {
						t.Errorf("source %+v", got)
					}
				}
				// The user's own file can name it too.
				run(t, map[string]string{userConfig: fallback + table, gitDir: "", "home/work/" + name: "CANARY"}, []string{"home/work"}, nil, nil).clean(t, "/"+name)
			})
		}
	}
}

// Codex takes no fallback name from a folder it does not trust, and all from the highest layer.
func TestFallbackNamesByTrust(t *testing.T) {
	files := func(table string) map[string]string {
		return map[string]string{
			userConfig: "project_doc_fallback_filenames = [\"USER.md\"]\n" + table, gitDir: "",
			projectCfg: "project_doc_fallback_filenames = [\"TEAM.md\"]\n", "home/work/TEAM.md": "x", "home/work/USER.md": "x",
		}
	}
	for table, want := range map[string]string{trusted: "TEAM.md", untrusted: "USER.md", "": "USER.md"} {
		s := run(t, files(table), []string{"home/work"}, nil, nil)
		var read []string
		for _, p := range s.opened {
			if strings.HasSuffix(p, ".md") {
				read = append(read, filepath.Base(p))
			}
		}
		if !slices.Equal(read, []string{want}) {
			t.Errorf("with %q read %v, want %s", table, read, want)
		}
	}
}

func TestSymlinksOpenNoCredential(t *testing.T) {
	tests := map[string]struct{ link, target, file string }{
		"environment file":  {"home/work/AGENTS.md", ".env", "home/work/.env"},
		"private key":       {"home/work/AGENTS.md", ".ssh/id_rsa", "home/work/.ssh/id_rsa"},
		"loose private key": {"home/work/AGENTS.md", "keys/id_rsa", "home/work/keys/id_rsa"},
		"key folder":        {"home/work/AGENTS.md", ".aws/other", "home/work/.aws/other"},
		"gateway tokens":    {"home/.codex/AGENTS.md", "secrets/gateway_oauth.json", "home/.codex/secrets/gateway_oauth.json"},
		"prompt history":    {"home/.codex/AGENTS.md", "history.jsonl", "home/.codex/history.jsonl"},
		"session":           {"home/.codex/AGENTS.md", "sessions/2026/rollout.json", "home/.codex/sessions/2026/rollout.json"},
		"any secrets file":  {"home/.codex/AGENTS.md", "secrets/other", "home/.codex/secrets/other"},
		"as configuration":  {"home/work/.codex/config.toml", "../.env", "home/work/.codex/../.env"},
		"as a hook file":    {"home/.codex/hooks.json", "secrets/gateway_oauth.json", "home/.codex/secrets/gateway_oauth.json"},
		"as a skill":        {"home/work/.agents/skills/a/SKILL.md", "../.env", "home/work/.agents/skills/.env"},
	}
	for name, tt := range tests {
		t.Run(name, func(t *testing.T) {
			files := map[string]string{gitDir: "", tt.file: "CANARY"}
			if tt.link != userConfig {
				files[userConfig] = trusted
			}
			s := run(t, files, []string{"home/work"}, nil, map[string]string{tt.link: tt.target})
			s.clean(t, filepath.Base(tt.file))
			if got := s.source(t, strings.TrimPrefix(tt.link, "home/")); got.State != facts.StateUnknown {
				t.Errorf("source %+v", got)
			}
		})
	}
}

// The private files of Antigravity are as closed to the Codex scan as Codex's own, in the folder, in a
// backup copy of it and, for a sign-in file, anywhere.
func TestAntigravityFilesAreNotOpened(t *testing.T) {
	for _, target := range []string{".gemini/antigravity-cli/brain/t.md", ".gemini.bak/antigravity-cli/brain/t.md", ".gemini/antigravity/mcp_oauth_tokens.json", "work/oauth_creds.json"} {
		s := run(t, map[string]string{userConfig: "[projects.\"{root}/user\"]\ntrust_level = \"trusted\"\n", "home/.git/HEAD": "", "home/" + target: "CANARY"}, []string{"home/"}, nil, map[string]string{"home/AGENTS.md": target})
		s.clean(t, target)
		if got := s.source(t, "~/AGENTS.md"); got.Reason != facts.ReasonProtectedTarget {
			t.Errorf("%s: source %+v", target, got)
		}
	}
}

// A hard link shows no other name of its file, so a file with more than one is never opened.
func TestHardLinksAreNotOpened(t *testing.T) {
	for _, link := range []string{
		"home/work/AGENTS.md", "home/.codex/AGENTS.md", userConfig, projectCfg, "home/.codex/hooks.json",
		"home/.codex/rules/a.rules", "home/.codex/agents/a.toml", "home/work/.agents/skills/a/SKILL.md", "private/etc/codex/config.toml",
	} {
		for _, secret := range []string{"home/.codex/auth.json", "home/.codex/secrets/gateway_oauth.json", "elsewhere/unknown-name"} {
			t.Run(link+" "+secret, func(t *testing.T) {
				files := map[string]string{gitDir: "", secret: "CANARY"}
				if link != userConfig {
					files[userConfig] = trusted
				}
				s := runWith(t, files, []string{"home/work"}, nil, nil, func(place func(string) string) {
					if err := os.MkdirAll(filepath.Dir(place(link)), 0o755); err != nil {
						t.Fatal(err)
					}
					if err := os.Link(place(secret), place(link)); err != nil {
						t.Fatal(err)
					}
				})
				s.clean(t, strings.TrimPrefix(link, "home/"), filepath.Base(secret))
				if got := s.source(t, strings.TrimPrefix(strings.TrimPrefix(link, "home/"), "private")); got.State != facts.StateUnknown || got.Reason != facts.ReasonHardLinked {
					t.Errorf("source %+v", got)
				}
			})
		}
	}
}

// A folder named like a secret file is an ordinary project, and its files are read.
func TestFolderNamedLikeASecret(t *testing.T) {
	s := run(t, map[string]string{userConfig: "", "home/app.env/AGENTS.md": "x"}, []string{"home/app.env"}, nil, nil)
	if got := s.source(t, "/app.env/AGENTS.md"); got.State != facts.StatePresent {
		t.Errorf("source %+v", got)
	}
}

// What a credential folder holds is not listed either.
func TestProtectedFolders(t *testing.T) {
	c := &collector{platformRoot: "/", protected: protected(nil, resolved{userHome: "/home/u", defaultHome: "/home/u/.codex", homes: []string{"/other"}})}
	for _, dir := range []string{"/p/.ssh", "/home/u/.codex/secrets", "/other/secrets"} {
		if _, err := c.dir(dir); !errors.Is(err, safefs.ErrProtected) {
			t.Errorf("%s: %v", dir, err)
		}
	}
}

// A home folder that is a link protects its credential locations under its link-free path too.
func TestLinkedHomeOpensNoCredential(t *testing.T) {
	for _, tt := range []struct{ name, link, target, file string }{
		{"credential location", "real/AGENTS.md", ".docker/config.json", "real/.docker/config.json"},
		{"secrets of the default home", "real/AGENTS.md", ".codex/secrets/other", "real/.codex/secrets/other"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			files := map[string]string{"real/.git/HEAD": "", "elsewhere/config.toml": "", tt.file: "CANARY"}
			s := run(t, files, []string{"real"}, map[string]string{"CODEX_HOME": "{root}/elsewhere"}, map[string]string{"user": "real", tt.link: tt.target})
			s.clean(t, strings.TrimPrefix(tt.file, "real"))
			if got := s.source(t, "/AGENTS.md"); got.State != facts.StateUnknown || got.Reason != facts.ReasonProtectedTarget {
				t.Errorf("source %+v", got)
			}
		})
	}
}

// Codex passes over a rule file that is a link, so Abri neither reads it nor shows its rules.
func TestLinkedRuleFileIsNotInForce(t *testing.T) {
	files := map[string]string{
		"home/.codex/rules/own.rules":    "prefix_rule(pattern = [\"git\", \"push\"], decision = \"forbidden\")\n",
		"home/.codex/rules/shared.other": "prefix_rule(pattern = [\"rm\"], decision = \"forbidden\")\n",
	}
	s := run(t, files, nil, nil, map[string]string{"home/.codex/rules/linked.rules": "shared.other"})
	s.clean(t, "linked.rules", "shared.other")
	if slices.ContainsFunc(s.result.Sources, func(o facts.Source) bool { return strings.HasSuffix(o.Path, "linked.rules") }) {
		t.Error("the link is a source")
	}
	if got := s.source(t, "/own.rules"); got.State != facts.StatePresent {
		t.Errorf("source %+v", got)
	}
	data, err := json.Marshal(s.result.Facts)
	if err != nil {
		t.Fatal(err)
	}
	if text := string(data); !strings.Contains(text, "push") || strings.Contains(text, "\"rm\"") {
		t.Errorf("facts %s", text)
	}
}

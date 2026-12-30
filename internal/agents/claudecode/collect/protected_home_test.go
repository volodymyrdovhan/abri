package collect

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/volodymyrdovhan/abri/internal/facts"
	"github.com/volodymyrdovhan/abri/internal/platform"
	"github.com/volodymyrdovhan/abri/internal/platform/fake"
	"github.com/volodymyrdovhan/abri/internal/safefs"
)

// importsOpened scans a project that is the home folder itself, whose CLAUDE.md imports a file, and
// returns the files that were opened. With linked, the user's home is a link to it.
func importsOpened(t *testing.T, target, file string, linked bool) []string {
	t.Helper()
	root, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	home := filepath.Join(root, "user")
	if linked {
		home = filepath.Join(root, "real")
	}
	for name, content := range map[string]string{".git/HEAD": "", "CLAUDE.md": "@" + target + "\n@plain.md\n", "plain.md": "x", file: "CANARY"} {
		full := filepath.Join(home, filepath.FromSlash(name))
		if err := os.MkdirAll(filepath.Dir(full), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(full, []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	if linked {
		if err := os.Symlink("real", filepath.Join(root, "user")); err != nil {
			t.Fatal(err)
		}
	}
	var opened []string
	agent := Agent{Anchors: fake.New(root, platform.MacOS), Observe: func(op safefs.Op, p string) {
		if op == safefs.OpOpen {
			opened = append(opened, p)
		}
	}}
	req := facts.ScanRequest{Projects: []string{home}, Env: map[string]string{}}
	req.Data.SensitiveLocations = []facts.SensitiveLocation{{Category: "docker", Label: "Docker", Anchor: "home", Path: ".docker/config.json", Kind: "file"}}
	if _, err := agent.Scan(t.Context(), req); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(strings.Join(opened, "\n"), "plain.md") {
		t.Fatalf("the ordinary import was not read: %v", opened)
	}
	return opened
}

// A home folder that is a link protects its credential locations under its link-free path too.
func TestLinkedHomeImportsNoCredential(t *testing.T) {
	for _, file := range []string{".docker/config.json", ".codex/secrets/other.md"} {
		for _, linked := range []bool{false, true} {
			for _, p := range importsOpened(t, file, file, linked) {
				if strings.HasSuffix(p, file) {
					t.Errorf("linked %v: opened %s", linked, p)
				}
			}
		}
	}
}

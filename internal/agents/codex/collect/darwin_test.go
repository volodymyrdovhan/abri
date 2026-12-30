package collect

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/volodymyrdovhan/abri/internal/facts"
)

// foldsCase skips a test on a volume that tells letter case apart.
func foldsCase(t *testing.T) {
	t.Helper()
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "s"), nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(filepath.Join(dir, "\u017f")); err != nil {
		t.Skipf("this volume tells the names apart: %v", err)
	}
}

// APFS finds a credential file under Unicode variants of its name, so none may open it.
func TestUnicodeCaseVariantsOpenNoCredential(t *testing.T) {
	foldsCase(t)
	tests := map[string]struct{ link, target, file string }{
		"key folder":     {"home/work/AGENTS.md", ".aw\u017f/credentials", "home/work/.aws/credentials"},
		"sharp s":        {"home/work/AGENTS.md", ".\u00dfh/k", "home/work/.ssh/k"},
		"kelvin sign":    {"home/work/AGENTS.md", ".\u212aube/config", "home/work/.kube/config"},
		"secrets folder": {"home/.codex/AGENTS.md", "\u017fecrets/other", "home/.codex/secrets/other"},
		"ligature":       {"home/AGENTS.md", ".docker/con\ufb01g.json", "home/.docker/config.json"},
	}
	for name, tt := range tests {
		t.Run(name, func(t *testing.T) {
			project := strings.TrimSuffix(filepath.Dir(tt.link), "/.codex")
			if project == "home" {
				project = "home/"
			}
			s := run(t, map[string]string{userConfig: "", gitDir: "", tt.file: "CANARY"}, []string{project}, nil, map[string]string{tt.link: tt.target})
			s.clean(t, filepath.Base(tt.target), filepath.Base(tt.file))
			if got := s.source(t, strings.TrimPrefix(tt.link, "home")); got.State != facts.StateUnknown || got.Reason != facts.ReasonProtectedTarget {
				t.Errorf("source %+v", got)
			}
		})
	}
	t.Run("fallback name", func(t *testing.T) {
		fallback := "project_doc_fallback_filenames = [\"auth.j\u017fon\"]\n"
		s := run(t, map[string]string{userConfig: fallback, gitDir: "", "home/work/auth.json": "CANARY"}, []string{"home/work"}, nil, nil)
		s.clean(t, "auth.json", "auth.j\u017fon")
	})
}

// Codex looks trust up under the name a folder has on disk, not the one it was typed in.
func TestLetterCaseOfAProject(t *testing.T) {
	foldsCase(t)
	files := map[string]string{userConfig: trusted, gitDir: "", projectCfg: wide}
	for _, project := range []string{"home/work", "home/WORK", "USER/Work"} {
		s := run(t, files, []string{project}, nil, nil)
		if got := s.attr(t, "home/work", "", facts.KindSandbox, "mode"); got != "danger-full-access" {
			t.Errorf("%s: sandbox mode %q in %+v", project, got, s.result.Contexts)
		}
		if got := s.result.Scope.Projects; len(got) != 1 || got[0] != filepath.Join(s.root, "user", "work") {
			t.Errorf("%s: scope %v", project, got)
		}
	}
}

// The Codex home is no project layer in whatever letter case CODEX_HOME names it.
func TestLetterCaseOfTheHome(t *testing.T) {
	foldsCase(t)
	files := map[string]string{
		userConfig:                     "sandbox_mode = \"read-only\"\n[projects.\"{root}/user\"]\ntrust_level = \"trusted\"\n",
		"home/.codex/wide.config.toml": wide, "home/.git/HEAD": "",
	}
	for _, home := range []string{".codex", ".Codex", ".CODEX"} {
		s := run(t, files, []string{"home/"}, map[string]string{"CODEX_HOME": "{root}/user/" + home}, nil)
		if got := s.attr(t, "~", "wide", facts.KindSandbox, "mode"); got != "danger-full-access" {
			t.Errorf("%s: sandbox mode %q in %+v", home, got, s.result.Contexts)
		}
	}
}

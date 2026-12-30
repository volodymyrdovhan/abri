package collect

import (
	"slices"
	"strings"
	"testing"

	"github.com/volodymyrdovhan/abri/internal/facts"
)

const (
	systemConfig  = "private/etc/codex/config.toml"
	managedConfig = "private/etc/codex/managed_config.toml"
	subCfg        = "home/work/sub/.codex/config.toml"
)

// entry is one trust table entry for a path below the user's home.
func entry(path, level string) string {
	return "[projects.\"{root}/user/" + path + "\"]\ntrust_level = \"" + level + "\"\n"
}

// Codex decides the trust of every folder between the project root and the named one, from the
// merged trust tables of all layers but the project's (research X6).
func TestTrustPerFolder(t *testing.T) {
	const narrow = "sandbox_mode = \"read-only\"\n"
	tests := []struct {
		name           string
		files          map[string]string
		project        string
		trust          string
		approval, mode string
	}{
		{"system file", map[string]string{userConfig: narrow, systemConfig: entry("work", "trusted"), gitDir: "", projectCfg: wide}, "work", "true", "never", "danger-full-access"},
		{"managed file", map[string]string{userConfig: narrow, managedConfig: entry("work", "trusted"), gitDir: "", projectCfg: wide}, "work", "true", "never", "danger-full-access"},
		{"managed file over the user's", map[string]string{userConfig: entry("work", "untrusted"), managedConfig: entry("work", "trusted"), gitDir: "", projectCfg: wide}, "work", "true", "never", "danger-full-access"},
		{"user file over the system's", map[string]string{userConfig: entry("work", "untrusted"), systemConfig: entry("work", "trusted"), gitDir: "", projectCfg: wide}, "work", "false", "untrusted", "workspace-write"},
		{"an entry without a level keeps the lower one", map[string]string{userConfig: "[projects.\"{root}/user/work\"]\n", systemConfig: entry("work", "trusted"), gitDir: "", projectCfg: wide}, "work", "true", "never", "danger-full-access"},
		{"an unreadable user file under a system entry", map[string]string{userConfig: "x = ", systemConfig: entry("work", "trusted"), gitDir: ""}, "work", "unknown", "unknown", "unknown"},
		{"untrusted folder in a trusted root", map[string]string{userConfig: entry("work", "trusted") + entry("work/sub", "untrusted"), gitDir: "", projectCfg: wide, subCfg: narrow}, "work/sub", "false", "never", "danger-full-access"},
		{"trusted folder in an untrusted root", map[string]string{userConfig: entry("work", "untrusted") + entry("work/sub", "trusted"), gitDir: "", projectCfg: narrow, subCfg: wide}, "work/sub", "true", "never", "danger-full-access"},
		{"untrusted folder between", map[string]string{userConfig: entry("work", "trusted") + entry("work/sub", "untrusted"), gitDir: "", projectCfg: wide, subCfg: narrow, "home/work/sub/deep/": ""}, "work/sub/deep", "true", "never", "danger-full-access"},
		{"an entry without a level", map[string]string{userConfig: entry("work", "trusted") + "[projects.\"{root}/user/work/sub\"]\n", gitDir: "", projectCfg: "", subCfg: ""}, "work/sub", "none", "on-request", "read-only"},
		{"a custom marker above the repository", map[string]string{userConfig: "project_root_markers = [\"ROOT\"]\n" + entry("work", "trusted"), "home/ROOT": "", gitDir: "", subCfg: wide}, "work/sub", "true", "never", "danger-full-access"},
		{"a custom marker below the repository", map[string]string{userConfig: "project_root_markers = [\"ROOT\"]\n" + entry("work", "trusted"), gitDir: "", "home/work/sub/ROOT": "", projectCfg: narrow, subCfg: wide}, "work/sub", "true", "never", "danger-full-access"},
		{"a marker root's entry is for its configuration only", map[string]string{userConfig: "project_root_markers = [\"ROOT\"]\n" + entry("work", "trusted"), "home/work/ROOT": "", projectCfg: "approval_policy = \"never\"\n", "home/work/sub/": ""}, "work/sub", "none", "never", "read-only"},
		{"markers of the system file", map[string]string{systemConfig: "project_root_markers = [\"ROOT\"]\n" + entry("work/sub", "trusted"), "home/work/ROOT": "", projectCfg: wide, subCfg: ""}, "work/sub", "true", "on-request", "workspace-write"},
		{"no marker means the folder alone", map[string]string{userConfig: "project_root_markers = []\n" + entry("work", "trusted"), gitDir: "", projectCfg: wide, subCfg: narrow}, "work/sub", "true", "on-request", "read-only"},
		{"an empty .git folder is no repository", map[string]string{userConfig: entry("work", "trusted"), gitDir: "", projectCfg: wide, "home/work/sub/.git/": ""}, "work/sub", "true", "never", "danger-full-access"},
		{"a trusted project's own trust table", map[string]string{userConfig: entry("work", "trusted") + entry("work/sub", "untrusted"), gitDir: "", projectCfg: entry("work/sub", "trusted"), subCfg: wide}, "work/sub", "true", "on-request", "workspace-write"},
		{"an untrusted project's own trust table", map[string]string{userConfig: entry("work", "untrusted"), gitDir: "", projectCfg: wide + entry("work", "trusted")}, "work", "false", "untrusted", "workspace-write"},
		{"a worktree with an entry at its root", map[string]string{userConfig: entry("work", "trusted"), "home/work/.git": "gitdir: elsewhere\n", projectCfg: wide, "home/work/sub/": ""}, "work/sub", "unknown", "never", "danger-full-access"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if _, ok := tt.files[userConfig]; !ok {
				tt.files["home/.codex/auth.json"] = "{}"
			}
			s := run(t, tt.files, []string{"home/" + tt.project}, nil, nil)
			got := []string{s.result.Contexts[0].Trusted, s.attr(t, tt.project, "", facts.KindPermissionMode, "approval"), s.attr(t, tt.project, "", facts.KindSandbox, "mode")}
			if want := []string{tt.trust, tt.approval, tt.mode}; !slices.Equal(got, want) {
				t.Errorf("trust, approval, mode = %v, want %v", got, want)
			}
		})
	}
}

// Command rules and hooks follow the trust of their own folder.
func TestRulesAndHooksPerFolder(t *testing.T) {
	const hook = `{"hooks": {"Stop": [{"hooks": [{"type": "command", "command": "say"}]}]}}`
	s := run(t, map[string]string{
		userConfig: entry("work", "trusted") + entry("work/sub", "untrusted"), gitDir: "",
		"home/work/.codex/rules/a.rules": `prefix_rule(pattern = ["root"])`, "home/work/sub/.codex/rules/b.rules": `prefix_rule(pattern = ["nested"])`,
		"home/work/.codex/hooks.json": hook, "home/work/sub/.codex/hooks.json": hook,
	}, []string{"home/work/sub"}, nil, nil)
	var rules, hooks []string
	for _, f := range s.result.Facts {
		switch f.Kind {
		case facts.KindCommandRule:
			rules = append(rules, f.Attrs["prefix"].(string))
		case facts.KindHook:
			hooks = append(hooks, f.Attrs["applies"].(string))
		}
	}
	if !slices.Equal(rules, []string{"root"}) || len(hooks) != 1 {
		t.Errorf("rules %v, hooks %v", rules, hooks)
	}
}

// A broken rule file counts only where Codex loads it: beside a forbidding rule of the user, one in a
// trusted project leaves that rule open, and one in an untrusted project does not.
func TestBrokenRuleFileOfAProject(t *testing.T) {
	for table, want := range map[string]string{trusted: "unknown", untrusted: "forbidden", "": "forbidden"} {
		s := run(t, map[string]string{
			userConfig: table, gitDir: "", "home/.codex/rules/a.rules": `prefix_rule(pattern = ["rm"], decision = "forbidden")`,
			"home/work/.codex/rules/b.rules": `prefix_rule(pattern = ["gh"], match = ["git"])`,
		}, []string{"home/work"}, nil, nil)
		f := s.first(t, facts.KindCommandRule, func(f facts.Fact) bool { return f.Attrs["decision"] == "forbidden" })
		if f.Attrs["effective"] != want {
			t.Errorf("with %q: effective %v, want %s", table, f.Attrs["effective"], want)
		}
	}
}

// The Codex home is the user's layer even where it lies in a project, so it is not read as a project
// layer too: that would put it above a profile, and count its hooks, rules and agents twice.
func TestCodexHomeIsNoProjectLayer(t *testing.T) {
	const hook = `{"hooks": {"Stop": [{"hooks": [{"type": "command", "command": "say"}]}]}}`
	files := map[string]string{
		userConfig:                     "sandbox_mode = \"read-only\"\n[projects.\"{root}/user\"]\ntrust_level = \"trusted\"\n",
		"home/.codex/full.config.toml": wide, "home/.git/HEAD": "", "home/.codex/hooks.json": hook, "home/work/": "",
		"home/.codex/rules/a.rules": `prefix_rule(pattern = ["gh"])`, "home/.codex/agents/a.toml": "", "home/.codex/skills/a/SKILL.md": "", "home/.agents/skills/b/SKILL.md": "",
	}
	check := func(t *testing.T, s scan, project string) {
		t.Helper()
		if got := s.attr(t, project, "full", facts.KindSandbox, "mode"); got != "danger-full-access" {
			t.Errorf("profile: %s", got)
		}
		if got := s.attr(t, project, "", facts.KindSandbox, "mode"); got != "read-only" {
			t.Errorf("default: %s", got)
		}
		count := map[string]int{}
		for _, f := range s.result.Facts {
			if f.Context == s.result.Contexts[0].ID {
				count[f.Kind]++
			}
		}
		if count[facts.KindHook] != 1 || count[facts.KindCommandRule] != 1 || count[facts.KindInstruction] != 3 {
			t.Errorf("facts %v", count)
		}
	}
	t.Run("below the home folder", func(t *testing.T) {
		check(t, run(t, files, []string{"home/work"}, nil, nil), "work")
	})
	t.Run("the home folder itself", func(t *testing.T) {
		check(t, run(t, files, []string{"home/"}, nil, nil), "~")
	})
	// Another home leaves ~/.codex an ordinary project layer.
	t.Run("another home", func(t *testing.T) {
		s := run(t, map[string]string{
			"home/other/config.toml": "sandbox_mode = \"read-only\"\n[projects.\"{root}/user\"]\ntrust_level = \"trusted\"\n",
			userConfig:               wide, "home/.git/HEAD": "", "home/work/": "",
		}, []string{"home/work"}, map[string]string{"CODEX_HOME": "{root}/user/other"}, nil)
		if got := s.attr(t, "work", "", facts.KindSandbox, "mode"); got != "danger-full-access" {
			t.Errorf("mode %s", got)
		}
	})
}

// In a linked worktree Codex takes hooks from the main checkout. Abri opens neither the .git file nor
// that checkout, so it says that these hooks are not known, once, and why its own may not run.
func TestHooksOfALinkedWorktree(t *testing.T) {
	const (
		hook      = `{"hooks": {"Stop": [{"hooks": [{"type": "command", "command": "say"}]}]}}`
		inline    = "[[hooks.Stop]]\n[[hooks.Stop.hooks]]\ntype = \"command\"\ncommand = \"tell\"\n"
		pointer   = "gitdir: {root}/user/main/.git/worktrees/w\n"
		elsewhere = "unknown"
	)
	base := map[string]string{
		"home/work/.git": pointer, projectCfg: inline, "home/work/.codex/hooks.json": hook, "home/work/sub/.codex/hooks.json": hook,
		"home/main/.git/worktrees/w/gitdir": "{root}/user/work/.git\n", "home/main/.codex/hooks.json": hook,
	}
	tests := []struct {
		name, config string
		change       map[string]string
		// moved counts the hooks that may come from elsewhere, plain the others.
		moved, plain int
		main         bool
	}{
		{"trusted", trusted, nil, 3, 0, true},
		{"may be trusted", "", nil, 3, 0, true},
		{"untrusted", untrusted + entry("work/sub", "untrusted"), nil, 0, 0, false},
		{"hooks turned off", "[features]\nhooks = false\n" + trusted, nil, 0, 3, false},
		{"an ordinary repository", trusted, map[string]string{"home/work/.git": "", gitDir: ""}, 0, 3, false},
		{"above the checkout", "project_root_markers = [\"ROOT\"]\n" + trusted, map[string]string{"home/work/ROOT": "", "home/work/.git": "", "home/work/sub/.git": pointer}, 1, 2, true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			files := map[string]string{userConfig: tt.config}
			for _, m := range []map[string]string{base, tt.change} {
				for name, text := range m {
					files[name] = text
				}
			}
			for name, text := range tt.change {
				if text == "" && strings.HasSuffix(name, ".git") {
					delete(files, name)
				}
			}
			s := run(t, files, []string{"home/work/sub"}, nil, nil)
			moved, plain, main := 0, 0, 0
			for _, f := range s.result.Facts {
				switch {
				case f.Kind != facts.KindHook:
				case f.Attrs["name"] == elsewhere:
					main++
					if f.Attrs["applies"] != "unknown" || f.Attrs["reason"] != string(facts.ReasonGitfileMainCheckout) {
						t.Errorf("main checkout %v", f.Attrs)
					}
				case f.Attrs["reason"] == string(facts.ReasonGitfileMainCheckout):
					moved++
				default:
					plain++
				}
			}
			if moved != tt.moved || plain != tt.plain || main != map[bool]int{true: 1}[tt.main] {
				t.Errorf("moved %d, plain %d, main %d", moved, plain, main)
			}
			for _, p := range s.opened {
				if strings.Contains(p, "/user/main") || strings.HasSuffix(p, "/.git") {
					t.Errorf("opened %s", p)
				}
			}
		})
	}
}

// A profile file is a layer of its own, so it can trust a project for its context alone.
func TestTrustFromAProfile(t *testing.T) {
	s := run(t, map[string]string{userConfig: "", "home/.codex/team.config.toml": entry("work", "trusted"), gitDir: "", projectCfg: wide}, []string{"home/work"}, nil, nil)
	if got := s.attr(t, "home/work", "", facts.KindSandbox, "mode"); got != "read-only" {
		t.Errorf("default context: %s", got)
	}
	if got := s.attr(t, "home/work", "team", facts.KindSandbox, "mode"); got != "danger-full-access" {
		t.Errorf("profile context: %s", got)
	}
}

// Every trust table lists projects, and an entry that decided a folder's trust is not one that was
// left out.
func TestUnassessedFromEveryTable(t *testing.T) {
	s := run(t, map[string]string{
		userConfig: entry("work", "trusted") + entry("other", "trusted"), systemConfig: entry("third", "untrusted") + entry("other", "trusted"),
		gitDir: "", "home/work/sub/": "",
	}, []string{"home/work/sub"}, nil, nil)
	var paths []string
	for _, f := range s.result.Facts {
		if f.Kind == facts.KindProjectUnassessed {
			paths = append(paths, f.Attrs["path"].(string))
		}
	}
	if len(paths) != 2 {
		t.Errorf("unassessed %v", paths)
	}
}

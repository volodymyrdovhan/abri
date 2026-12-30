package collect

import (
	"fmt"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/volodymyrdovhan/abri/internal/facts"
)

// applies maps the path of each instruction fact of a kind, from the user's home down, to whether it
// applies.
func (s scan) applies(kind string) map[string]string {
	out := map[string]string{}
	for _, f := range s.result.Facts {
		if f.Kind == facts.KindInstruction && f.Attrs["kind"] == kind {
			out[strings.TrimPrefix(f.Attrs["path"].(string), "~/")] = f.Attrs["applies"].(string)
		}
	}
	return out
}

// Codex looks for skills six folders deep, in the home, the user's folder, the system folder and, with
// no regard to trust, each project folder (research X23).
func TestSkillPlaces(t *testing.T) {
	files := map[string]string{
		"home/.codex/skills/SKILL.md":                  "",
		"home/.codex/skills/a/b/c/d/e/f/SKILL.md":      "",
		"home/.codex/skills/a/b/c/d/e/f/g/SKILL.md":    "",
		"home/.codex/skills/.hidden/SKILL.md":          "",
		"home/.codex/skills/.system/made/SKILL.md":     "",
		"home/.codex/skills/.system/made/in/SKILL.md":  "",
		"home/.agents/skills/group/one/SKILL.md":       "",
		"private/etc/codex/skills/group/two/SKILL.md":  "",
		"home/work/.codex/skills/group/three/SKILL.md": "",
		"home/work/.agents/skills/x/y/SKILL.md":        "",
		"home/work/sub/.codex/skills/four/SKILL.md":    "",
		"home/work/.codex/skills/group/notes.md":       "",
		gitDir:                                         "",
	}
	want := map[string]string{
		".codex/skills/SKILL.md": "yes", ".codex/skills/a/b/c/d/e/f/SKILL.md": "yes", ".codex/skills/.system/made/SKILL.md": "yes",
		".agents/skills/group/one/SKILL.md": "yes", "/etc/codex/skills/group/two/SKILL.md": "yes",
		"work/.codex/skills/group/three/SKILL.md": "yes", "work/.agents/skills/x/y/SKILL.md": "yes", "work/sub/.codex/skills/four/SKILL.md": "yes",
	}
	for _, table := range []string{trusted, untrusted, ""} {
		files[userConfig] = table
		if got := run(t, files, []string{"home/work/sub"}, nil, nil).applies("skill"); !maps.Equal(got, want) {
			t.Errorf("with %q:\n got %v\nwant %v", table, got, want)
		}
	}
}

// Agent files are found at any depth, hidden folders included, and those of a project folder are
// loaded only when that folder is trusted (research X24).
func TestAgentPlaces(t *testing.T) {
	files := map[string]string{
		"home/.codex/agents/a/b/c/d/e/f/g/h/deep.toml": "", "home/.codex/agents/.x/hidden.toml": "", "home/.codex/agents/a/readme.md": "",
		"private/etc/codex/agents/team/system.toml": "", gitDir: "",
		"home/work/.codex/agents/team/root.toml": "", "home/work/sub/.codex/agents/team/nested.toml": "",
	}
	for table, trust := range map[string][2]string{
		trusted: {"yes", "yes"}, untrusted: {"no", "no"}, "": {"no", "no"},
		entry("work", "trusted") + entry("work/sub", "untrusted"): {"yes", "no"},
		entry("work", "untrusted") + entry("work/sub", "trusted"): {"no", "yes"},
		"[projects.\"{root}/user/work\"]\ntrust_level = \"x\"\n":  {"unknown", "unknown"},
	} {
		files[userConfig] = table
		want := map[string]string{
			".codex/agents/a/b/c/d/e/f/g/h/deep.toml": "yes", ".codex/agents/.x/hidden.toml": "yes", "/etc/codex/agents/team/system.toml": "yes",
			"work/.codex/agents/team/root.toml": trust[0], "work/sub/.codex/agents/team/nested.toml": trust[1],
		}
		if got := run(t, files, []string{"home/work/sub"}, nil, nil).applies("agent"); !maps.Equal(got, want) {
			t.Errorf("with %q:\n got %v\nwant %v", table, got, want)
		}
	}
}

// What is hidden in a nested file is found.
func TestHiddenTextInNestedFiles(t *testing.T) {
	const zeroWidth = "a\u200bb"
	files := map[string]string{
		userConfig: "[plugins.\"p@m\"]\n" + trusted, gitDir: "",
		"home/.codex/skills/g/a/SKILL.md":                                                            zeroWidth,
		"home/.codex/agents/g/a.toml":                                                                "description = \"" + zeroWidth + "\"\n",
		"home/work/.codex/skills/g/a/SKILL.md":                                                       zeroWidth,
		"home/work/.codex/agents/g/a.toml":                                                           "description = \"" + zeroWidth + "\"\n",
		"home/.codex/plugins/cache/m/p/1.0.0/.codex-plugin/plugin.json":                              `{"name":"p"}`,
		"home/.codex/plugins/cache/m/p/1.0.0/skills/g/a/SKILL.md":                                    zeroWidth,
		"home/.codex/plugins/cache/m/p/1.0.0/.codex-plugin/migrated-command-skills/command/SKILL.md": zeroWidth,
	}
	s := run(t, files, []string{"home/work"}, nil, nil)
	var found []string
	for _, f := range s.result.Facts {
		if f.Kind == facts.KindInstructionHidden && f.Attrs["hidden"] == "yes" && f.Attrs["applies"] == "yes" {
			found = append(found, f.Attrs["path"].(string))
		}
	}
	if len(found) != 6 {
		t.Errorf("hidden text found in %v", found)
	}
}

// Only the user's files turn a skill off, one selector at a time. The skills that come with Codex have
// a switch of their own, and a plugin's are named after the plugin.
func TestSkillSwitches(t *testing.T) {
	const (
		manifest = "home/.codex/plugins/cache/m/p/1.0.0/.codex-plugin/plugin.json"
		plugin   = ".codex/plugins/cache/m/p/1.0.0/skills/one/SKILL.md"
		own      = ".agents/skills/one/SKILL.md"
		made     = ".codex/skills/.system/made/SKILL.md"
	)
	off := func(selector string) string { return "[[skills.config]]\n" + selector + "\nenabled = false\n" }
	tests := []struct {
		name, user, project string
		off                 []string
	}{
		{"nothing set", "", "", nil},
		{"by name", off(`name = "one"`), "", []string{own}},
		{"a plugin's by name", off(`name = "tools:one"`), "", []string{plugin}},
		{"by path", off(`path = "{root}/user/.agents/skills/one/SKILL.md"`), "", []string{own}},
		{"two selectors in one entry", off("name = \"one\"\npath = \"{root}/user/.agents/skills/one/SKILL.md\""), "", nil},
		{"by a project", "", off(`name = "one"`), nil},
		{"those of Codex", "[skills.bundled]\nenabled = false\n", "", []string{made}},
		{"those of Codex, by a project", "", "[skills.bundled]\nenabled = false\n", []string{made}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			s := run(t, map[string]string{
				userConfig: tt.user + "[plugins.\"p@m\"]\n" + trusted, projectCfg: tt.project, gitDir: "",
				manifest: `{"name":"tools"}`, "home/" + plugin: "", "home/" + own: "", "home/" + made: "",
			}, []string{"home/work"}, nil, nil)
			var got []string
			all := s.applies("skill")
			for path, applies := range all {
				if applies == "no" {
					got = append(got, path)
				}
			}
			if len(all) != 3 || !slices.Equal(got, tt.off) {
				t.Errorf("off %v, want %v, of %v", got, tt.off, all)
			}
		})
	}
}

// A link to a folder is followed inside the folder that is searched and counted once. One that leaves
// it is reported as not read, a loop ends, and Codex passes over a skill file that is itself a link.
func TestLinksInTrees(t *testing.T) {
	s := run(t, map[string]string{
		userConfig: "", "home/.codex/skills/real/SKILL.md": "", "home/.codex/agents/real/a.toml": "", "home/elsewhere/SKILL.md": "x", "home/elsewhere/b.toml": "",
	}, nil, nil, map[string]string{
		"home/.codex/skills/again": "real", "home/.codex/skills/real/loop": "..", "home/.codex/skills/out": "../../elsewhere",
		"home/.codex/skills/linked/SKILL.md": "../real/SKILL.md", "home/.codex/skills/broken": "nowhere", "home/.codex/skills/.hidden": "../../elsewhere",
		"home/.codex/agents/again": "real", "home/.codex/agents/out": "../../elsewhere", "home/.codex/agents/b.toml": "real/a.toml",
	})
	skills := map[string]string{".codex/skills/real/SKILL.md": "yes", ".codex/skills/out": "yes", ".codex/skills/linked/SKILL.md": "no"}
	agents := map[string]string{".codex/agents/real/a.toml": "yes", ".codex/agents/out": "yes", ".codex/agents/b.toml": "yes"}
	if got := s.applies("skill"); !maps.Equal(got, skills) {
		t.Errorf("skills %v", got)
	}
	if got := s.applies("agent"); !maps.Equal(got, agents) {
		t.Errorf("agents %v", got)
	}
	for _, path := range []string{"/skills/out", "/agents/out"} {
		if got := s.source(t, path); got.State != facts.StateUnknown || got.Reason != facts.ReasonOutsideScope {
			t.Errorf("source %+v", got)
		}
	}
	for _, p := range s.opened {
		if strings.Contains(p, "/elsewhere") {
			t.Errorf("opened %s", p)
		}
	}
}

// A search that stops early says so.
func TestTreeLimits(t *testing.T) {
	files := map[string]string{userConfig: ""}
	for i := range maxEntries + 5 {
		files[fmt.Sprintf("home/.codex/agents/%d/a.toml", i)] = ""
	}
	s := run(t, files, nil, nil, nil)
	if got := s.source(t, "/.codex/agents"); got.State != facts.StateUnknown || got.Reason != facts.ReasonOverLimit {
		t.Errorf("source %+v", got)
	}
}

// The nested places open no credential: under its own name, through a link to a file or a folder, in a
// key folder, or as a hard link.
func TestTreesOpenNoCredential(t *testing.T) {
	tops := map[string]string{"home/.codex/skills": "SKILL.md", "home/.codex/agents": "a.toml", "home/work/.codex/skills": "SKILL.md", "home/work/.codex/agents": "a.toml", "home/work/.agents/skills": "SKILL.md"}
	for top, name := range tops {
		for how, tt := range map[string]struct{ secret, link, target, reported string }{
			"link to an environment file":    {top + "/g/.env", top + "/g/x/" + name, "../.env", "/g/x/" + name},
			"link to a private key":          {top + "/g/id_ed25519", top + "/g/x/" + name, "../id_ed25519", "/g/x/" + name},
			"a file in a linked key folder":  {top + "/.aws/" + name, top + "/g/keys", "../.aws", ""},
			"a visible key folder in a link": {top + "/g/.ssh/n/" + name, top + "/g/keys", ".ssh/n", ""},
		} {
			t.Run(top+" "+how, func(t *testing.T) {
				s := run(t, map[string]string{userConfig: trusted, gitDir: "", tt.secret: "CANARY"}, []string{"home/work"}, nil, map[string]string{tt.link: tt.target})
				s.clean(t, strings.TrimPrefix(tt.secret, "home/"), filepath.Base(filepath.Dir(tt.secret))+"/"+name)
				if tt.reported != "" {
					if got := s.source(t, tt.reported); got.State != facts.StateUnknown || got.Reason != facts.ReasonProtectedTarget {
						t.Errorf("source %+v", got)
					}
				} else if !slices.ContainsFunc(s.result.Sources, func(o facts.Source) bool { return o.Reason == facts.ReasonProtectedTarget }) {
					t.Errorf("the folder is not reported: %v", s.result.Sources)
				}
			})
		}
		t.Run(top+" hard link", func(t *testing.T) {
			s := runWith(t, map[string]string{userConfig: trusted, gitDir: "", "home/.codex/secrets/gateway_oauth.json": "CANARY"}, []string{"home/work"}, nil, nil, func(place func(string) string) {
				if err := os.MkdirAll(place(top+"/g/x"), 0o755); err != nil {
					t.Fatal(err)
				}
				if err := os.Link(place("home/.codex/secrets/gateway_oauth.json"), place(top+"/g/x/"+name)); err != nil {
					t.Fatal(err)
				}
			})
			s.clean(t, "/g/x/"+name, "gateway_oauth.json")
			if got := s.source(t, strings.TrimPrefix(top, "home/")+"/g/x/"+name); got.State != facts.StateUnknown || got.Reason != facts.ReasonHardLinked {
				t.Errorf("source %+v", got)
			}
		})
	}
}

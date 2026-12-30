package collect

import (
	"slices"
	"strings"
	"testing"

	"github.com/volodymyrdovhan/abri/internal/facts"
)

// The user's choice in the shared settings wins over what the plugin's manifest starts with.
func TestPluginSwitch(t *testing.T) {
	const hooks = `{"g": {"Stop": [{"command": "x"}]}}`
	for name, tt := range map[string]struct{ manifest, config, applies, project string }{
		"no choice":              {`{}`, `{}`, "yes", "yes"},
		"starts off":             {`{"disabled": true}`, `{}`, "no", "no"},
		"starts off, turned on":  {`{"disabled": true}`, `{"plugins": {"p": {"enabled": true}}}`, "yes", "unknown"},
		"turned off":             {`{}`, `{"plugins": {"p": {"enabled": false}}}`, "no", "yes"},
		"starts off, not known":  {`{"disabled": true}`, `{`, "unknown", "unknown"},
		"another plugin's entry": {`{"disabled": true}`, `{"plugins": {"q": {"enabled": true}}}`, "no", "no"},
	} {
		t.Run(name, func(t *testing.T) {
			s := run(t, files{
				settingsPath: `{` + trusted + `}`, git: "", shared + "config.json": tt.config,
				shared + "plugins/p/plugin.json": tt.manifest, shared + "plugins/p/hooks.json": hooks,
				"user/work/.agents/plugins/p/plugin.json": tt.manifest, "user/work/.agents/plugins/p/hooks.json": hooks,
			}, work)
			for place, want := range map[string]string{"config/plugins/p": tt.applies, "work/.agents/plugins/p": tt.project} {
				if got := s.value(facts.KindPlugin, place, "applies") + " " + s.value(facts.KindHook, place, "applies"); got != want+" "+want {
					t.Errorf("%s: plugin and hook %s, want %s", place, got, want)
				}
			}
		})
	}
}

// A rule names a plugin's server by the documented <plugin>_<server> and by nothing else.
func TestPluginServerName(t *testing.T) {
	const always, review = `"toolPermission": "always-proceed"`, `"agentMode": ""`
	for name, tt := range map[string]struct{ settings, more, want string }{
		"denied under the server's own name":   {always + `, "permissions": {"deny": ["mcp(github/*)"]}`, "", "yes"},
		"denied under the folder's name":       {always + `, "permissions": {"deny": ["mcp(folder_github/*)"]}`, "", "yes"},
		"denied under its name":                {always + `, "permissions": {"deny": ["mcp(helper_github/*)"]}`, "", "no"},
		"asked under its name":                 {always + `, "permissions": {"ask": ["mcp(helper_github/*)"]}`, "", "no"},
		"asked, project rules elsewhere":       {always + `, "permissions": {"ask": ["mcp(helper_github/*)"]}`, "projects/mine.json", "unknown"},
		"denied, project rules elsewhere":      {always + `, "permissions": {"deny": ["mcp(helper_github/*)"]}`, "projects/mine.json", "no"},
		"allowed under the server's own name":  {review + `, "permissions": {"allow": ["mcp(github/*)"]}`, "", "no"},
		"allowed under its name, for one tool": {review + `, "permissions": {"allow": ["mcp(helper_github/list)"]}`, "", "yes"},
	} {
		t.Run(name, func(t *testing.T) {
			tree := files{
				settingsPath: "{" + tt.settings + "}", shared + "plugins/folder/plugin.json": `{"name": "helper"}`,
				shared + "plugins/folder/mcp_config.json": `{"mcpServers": {"github": {"command": "x"}}}`,
			}
			if tt.more != "" {
				tree[shared+tt.more] = `{"permissionGrants": {"allow": ["command(git)"]}}`
			}
			if got := run(t, tree, setup{}).value(facts.KindMCPServer, "github", "unprompted"); got != tt.want {
				t.Errorf("unprompted %q, want %q", got, tt.want)
			}
		})
	}
}

// A hook in a form the documentation does not give is listed as not decided, never passed over.
func TestHookForms(t *testing.T) {
	const handler = `{"command": "x"}`
	for name, tt := range map[string]struct {
		text string
		want []string
	}{
		"schema and note":            {`{"$schema": "https://example.com", "$note": "x", "g": {"Stop": [` + handler + `]}}`, []string{"g.Stop yes"}},
		"group with a dollar sign":   {`{"$g": {"Stop": [` + handler + `]}}`, []string{"$g.Stop yes"}},
		"tool handler, no matcher":   {`{"g": {"PreToolUse": [` + handler + `]}}`, []string{"g.PreToolUse unknown"}},
		"tool handler beside others": {`{"g": {"PreToolUse": [{"command": "x", "hooks": [` + handler + `]}]}}`, []string{"g.PreToolUse yes", "g.PreToolUse unknown"}},
		"handlers under another key": {`{"g": {"PostToolUse": [{"matcher": "*", "handlers": [` + handler + `]}]}}`, []string{"g.PostToolUse unknown"}},
		"matcher without handlers":   {`{"g": {"PostToolUse": [{"matcher": "*"}]}}`, nil},
		"matcher where none belongs": {`{"g": {"Stop": [{"matcher": "*", "hooks": [` + handler + `]}]}}`, []string{"g.Stop unknown"}},
		"unlisted event":             {`{"g": {"UserPromptSubmit": [` + handler + `], "enabled": true}}`, []string{"g.UserPromptSubmit unknown"}},
		"unlisted event, off":        {`{"g": {"UserPromptSubmit": [` + handler + `], "enabled": false}}`, []string{"g.UserPromptSubmit no"}},
		"unlisted key, no hook":      {`{"g": {"description": "x", "Later": []}}`, nil},
	} {
		t.Run(name, func(t *testing.T) {
			s := run(t, files{settingsPath: `{}`, shared + "hooks.json": tt.text}, setup{})
			var got []string
			for _, f := range s.result.Facts {
				if f.Kind == facts.KindHook {
					event, _, _ := strings.Cut(f.Attrs["name"].(string), "[")
					got = append(got, event+" "+f.Attrs["applies"].(string))
				}
			}
			if !slices.Equal(got, tt.want) {
				t.Errorf("hooks %q, want %q", got, tt.want)
			}
		})
	}
}

// When the home folder is a repository, its .agents folder is a project's as well. The skills in it
// are the user's own and are listed once.
func TestHomeIsARepository(t *testing.T) {
	tree := files{
		settingsPath: `{"trustedWorkspaces": ["{root}/user", "{root}/user/work"]}`, "user/.git/HEAD": "", "user/work/README.md": "x",
		"user/.agents/hooks.json": `{"g": {"Stop": [{"command": "x"}]}}`, "user/.agents/mcp_config.json": `{"mcpServers": {"a": {"command": "x"}}}`,
		"user/.agents/skills/two/SKILL.md": "x", "user/.agents/rules/r.md": "---\ntrigger: always_on\n---\n",
	}
	for _, project := range []string{"user", "user/work"} {
		s := run(t, tree, setup{projects: []string{project}})
		if hook, server := s.value(facts.KindHook, ".agents/hooks.json", "applies"), s.value(facts.KindMCPServer, "a", "applies"); hook != "yes" || server != "yes" {
			t.Errorf("%s: hook %q, server %q", project, hook, server)
		}
		listed := map[string]int{}
		for _, f := range s.result.Facts {
			if f.Kind == facts.KindInstruction {
				listed[f.Attrs["path"].(string)]++
			}
		}
		if listed["~/.agents/skills/two/SKILL.md"] != 1 || listed["~/.agents/rules/r.md"] != 1 {
			t.Errorf("%s: listed %v", project, listed)
		}
	}
}

// A hook before a tool call may approve it without a prompt, and Abri does not read what it answers.
func TestHookThatMayApprove(t *testing.T) {
	const tool = `{"matcher": "*", "hooks": [{"command": "x"}]}`
	for name, tt := range map[string]struct {
		tree files
		want bool
	}{
		"before a tool":     {files{shared + "hooks.json": `{"g": {"PreToolUse": [` + tool + `]}}`}, true},
		"after a tool":      {files{shared + "hooks.json": `{"g": {"PostToolUse": [` + tool + `]}}`}, false},
		"switched off":      {files{shared + "hooks.json": `{"g": {"enabled": false, "PreToolUse": [` + tool + `]}}`}, false},
		"cannot be read":    {files{shared + "hooks.json": `{`}, true},
		"of a plugin":       {files{shared + "plugins/p/plugin.json": `{}`, shared + "plugins/p/hooks.json": `{"g": {"PreToolUse": [` + tool + `]}}`}, true},
		"of a plugin, off":  {files{shared + "plugins/p/plugin.json": `{"disabled": true}`, shared + "plugins/p/hooks.json": `{"g": {"PreToolUse": [` + tool + `]}}`}, false},
		"of a folder":       {files{"user/work/.agents/hooks.json": `{"g": {"PreToolUse": [` + tool + `]}}`}, true},
		"no hook of a kind": {nil, false},
	} {
		t.Run(name, func(t *testing.T) {
			tree := files{settingsPath: `{"agentMode": ""}`, git: ""}
			for path, text := range tt.tree {
				tree[path] = text
			}
			for _, f := range run(t, tree, work).result.Facts {
				if f.Kind == facts.KindCapabilityShell {
					if got := slices.ContainsFunc(f.Evidence.Limitations, func(l string) bool { return strings.Contains(l, "PreToolUse") }); got != tt.want {
						t.Errorf("limitations %q", f.Evidence.Limitations)
					}
				}
			}
		})
	}
}

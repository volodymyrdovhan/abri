package app_test

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/volodymyrdovhan/abri/internal/facts"
)

const identitySHA = "0123456789abcdef0123456789abcdef01234567"

// instructionIdentities returns the protected identity of every instruction file of a run, keyed
// by the file's display path. A file in several contexts must have the same identity in each.
func instructionIdentities(t *testing.T, run fixtureRun) map[string]facts.Identity {
	t.Helper()
	out := map[string]facts.Identity{}
	for _, f := range run.scan.Facts {
		if f.Kind != facts.KindInstruction {
			continue
		}
		path, _ := f.Attrs["path"].(string)
		id, ok := run.identities[f.ID]
		if !ok {
			continue
		}
		if state := string(id.State()); f.Attrs["contentIdentity"] != state {
			t.Errorf("%s: the fact says %v, the identity is %s", path, f.Attrs["contentIdentity"], state)
		}
		if prev, dup := out[path]; dup && (prev.ContentHash() != id.ContentHash() || prev.State() != id.State()) {
			t.Errorf("%s has different identities in different contexts", path)
		}
		out[path] = id
	}
	return out
}

// pluginIdentity returns the identity of the plugin version record of a run.
func pluginIdentity(t *testing.T, run fixtureRun) facts.Identity {
	t.Helper()
	for _, f := range run.scan.Facts {
		if f.Kind == facts.KindComponentVersion && f.Attrs["component"] == "plugin" {
			id, ok := run.identities[f.ID]
			if !ok {
				t.Fatalf("the plugin version record has no identity: %v", f.Attrs)
			}
			return id
		}
	}
	t.Fatal("no plugin version record")
	return facts.Identity{}
}

func editFile(t *testing.T, root, rel string, edit func(string) string) {
	t.Helper()
	path := filepath.Join(root, filepath.FromSlash(rel))
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(edit(string(data))), 0o600); err != nil {
		t.Fatal(err)
	}
}

const (
	appDir    = "user/projects/repo/app/"
	appShown  = "~/projects/repo/app/"
	skillRel  = appDir + ".claude/skills/deploy/SKILL.md"
	skillPath = appShown + ".claude/skills/deploy/SKILL.md"
	rulePath  = appShown + ".claude/rules/style.md"
	ruleRel   = appDir + ".claude/rules/style.md"
)

func TestSC509FileIdentities(t *testing.T) {
	base := instructionIdentities(t, runFixtureAt(t, "identity-files", nil, fixtureClock))
	for _, path := range []string{
		"~/.claude/CLAUDE.md", appShown + "CLAUDE.md", skillPath, appShown + ".claude/agents/reviewer.md", rulePath, appShown + ".claude/commands/ship.md",
	} {
		if id, ok := base[path]; !ok || id.State() != facts.ContentIdentityObserved || len(id.ContentHash()) != 64 {
			t.Errorf("%s: identity %v (found %v), want observed", path, id.State(), ok)
		}
	}
	for _, path := range []string{appShown + ".claude/rules/alias.md", appShown + ".claude/rules/dup.md"} {
		if id := base[path]; id.State() != facts.ContentIdentityUnknown || id.Reason() != facts.IdentityReasonFrontmatter || id.ContentHash() != "" {
			t.Errorf("%s: an unreducible header gave %v %v hash %q, want unknown with no hash", path, id.State(), id.Reason(), id.ContentHash())
		}
	}

	change := func(mutate func(root string)) map[string]facts.Identity {
		return instructionIdentities(t, runFixtureAt(t, "identity-files", mutate, fixtureClock))
	}
	edit := func(rel string, f func(string) string) func(string) {
		return func(root string) { editFile(t, root, rel, f) }
	}
	same := map[string]func(string){
		"no change": func(string) {},
		"a header description": edit(skillRel, func(s string) string {
			return strings.Replace(s, "ships the build to staging", "does another thing", 1)
		}),
		"a credential literal": edit(skillRel, func(s string) string { return strings.Replace(s, "first-literal", "second-literal", 1) }),
	}
	for name, mutate := range same {
		got := change(mutate)
		if got[skillPath].ContentHash() != base[skillPath].ContentHash() {
			t.Errorf("%s changed the skill's identity, so it would be visible: it is reduced", name)
		}
	}
	differ := []struct {
		name, path string
		mutate     func(string)
	}{
		{"a body", rulePath, edit(ruleRel, func(s string) string { return s + "Use spaces too.\n" })},
		{"a skill body", skillPath, edit(skillRel, func(s string) string { return strings.Replace(s, "staging deploy", "production deploy", 1) })},
		{"a credential form", skillPath, edit(skillRel, func(s string) string { return strings.Replace(s, "first-literal", "${API_TOKEN}", 1) })},
		{"the header name", skillPath, edit(skillRel, func(s string) string { return strings.Replace(s, "name: deploy", "name: release", 1) })},
	}
	for _, tt := range differ {
		got := change(tt.mutate)
		if got[tt.path].ContentHash() == base[tt.path].ContentHash() {
			t.Errorf("%s did not change the identity of %s", tt.name, tt.path)
		}
		for path, id := range base {
			if path != tt.path && got[path].ContentHash() != id.ContentHash() {
				t.Errorf("%s changed the identity of %s as well", tt.name, path)
			}
		}
	}

	// A header over the 64 KiB limit cannot be reduced.
	big := change(edit(appDir+".claude/agents/reviewer.md", func(s string) string {
		return strings.Replace(s, "description: reviews a change", "description: "+strings.Repeat("x", 70<<10), 1)
	}))
	if id := big[appShown+".claude/agents/reviewer.md"]; id.State() != facts.ContentIdentityUnknown || id.Reason() != facts.IdentityReasonFrontmatter || id.ContentHash() != "" {
		t.Errorf("an over-limit header gave %v %v hash %q", id.State(), id.Reason(), id.ContentHash())
	}
}

func TestSC509PluginIdentities(t *testing.T) {
	const plugin = "user/.claude/plugins/cache/market/tool/1.0.0/"
	base := pluginIdentity(t, runFixtureAt(t, "identity-plugin", nil, fixtureClock))
	if base.State() != facts.ContentIdentityObserved || len(base.ContentHash()) != 64 || base.InstallCommit() != identitySHA {
		t.Fatalf("base = %v hash %q commit %q", base.State(), base.ContentHash(), base.InstallCommit())
	}
	change := func(mutate func(root string)) facts.Identity {
		return pluginIdentity(t, runFixtureAt(t, "identity-plugin", mutate, fixtureClock))
	}
	edit := func(rel string, f func(string) string) func(string) {
		return func(root string) { editFile(t, root, rel, f) }
	}
	for name, mutate := range map[string]func(string){
		"a file the scan never reads": edit(plugin+"scripts/run.sh", func(string) string { return "echo two\n" }),
		"manifest free text":          edit(plugin+".claude-plugin/plugin.json", func(s string) string { return strings.Replace(s, "first description", "second", 1) }),
		"a credential literal":        edit(plugin+".mcp.json", func(s string) string { return strings.Replace(s, "first-literal", "second-literal", 1) }),
		"a hook command string":       edit(plugin+"hooks/hooks.json", func(s string) string { return strings.Replace(s, "echo stopped", "echo done", 1) }),
	} {
		if got := change(mutate); got.ContentHash() != base.ContentHash() {
			t.Errorf("%s changed the aggregate, so it would be visible: it is reduced", name)
		}
	}
	for name, mutate := range map[string]func(string){
		"a skill body":      edit(plugin+"skills/review/SKILL.md", func(s string) string { return s + "More.\n" }),
		"an agent body":     edit(plugin+"agents/helper.md", func(s string) string { return s + "More.\n" }),
		"a command body":    edit(plugin+"commands/deploy.md", func(string) string { return "Deploy it twice.\n" }),
		"a credential form": edit(plugin+".mcp.json", func(s string) string { return strings.Replace(s, "first-literal", "${API_TOKEN}", 1) }),
		"a server added":    edit(plugin+".mcp.json", func(s string) string { return strings.Replace(s, `"srv"`, `"extra": {"command": "x"}, "srv"`, 1) }),
	} {
		if got := change(mutate); got.ContentHash() == base.ContentHash() {
			t.Errorf("%s did not change the aggregate", name)
		}
	}

	// An install commit that changes under the same version changes the commit and not the aggregate.
	moved := change(edit("user/.claude/plugins/installed_plugins.json", func(s string) string {
		return strings.Replace(s, identitySHA, "fedcba9876543210fedcba9876543210fedcba98", 1)
	}))
	if moved.ContentHash() != base.ContentHash() || moved.InstallCommit() != "fedcba9876543210fedcba9876543210fedcba98" {
		t.Errorf("a new install commit gave hash %q commit %q", moved.ContentHash(), moved.InstallCommit())
	}
}

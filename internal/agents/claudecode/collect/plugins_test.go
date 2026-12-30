package collect

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/volodymyrdovhan/abri/internal/agents/claudecode"
	"github.com/volodymyrdovhan/abri/internal/facts"
	"github.com/volodymyrdovhan/abri/internal/platform"
	"github.com/volodymyrdovhan/abri/internal/platform/fake"
	"github.com/volodymyrdovhan/abri/internal/safefs"
)

const (
	canarySHA  = "0123456789abcdef0123456789abcdef01234567"
	canarySHA2 = "fedcba9876543210fedcba9876543210fedcba98"
)

// pluginBed is a synthetic home with a plugin root, and a collector that records every access.
type pluginBed struct {
	root, home, dir string
	seen            []string
	c               *collector
}

func newPluginBed(t *testing.T) *pluginBed {
	t.Helper()
	root, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	b := &pluginBed{root: root, home: filepath.Join(root, "user", ".claude")}
	b.dir = filepath.Join(b.home, "plugins")
	opts := safefs.Options{Observe: func(op safefs.Op, p string) { b.seen = append(b.seen, string(op)+" "+p) }}
	b.c = &collector{
		anchors:      fake.New(root, platform.MacOS),
		fs:           safefs.New([]string{b.home}, nil, opts),
		opts:         opts,
		platformRoot: root,
		body:         newBodyReader(nil),
	}
	if err := os.MkdirAll(b.dir, 0o755); err != nil {
		t.Fatal(err)
	}
	return b
}

func (b *pluginBed) put(t *testing.T, rel, content string) {
	t.Helper()
	writeFile(t, filepath.Join(b.dir, rel), content)
}

// install writes an installed plugin and returns its absolute installation path.
func (b *pluginBed) install(t *testing.T, rel string, files map[string]string) string {
	t.Helper()
	for name, content := range files {
		b.put(t, filepath.Join(rel, name), content)
	}
	if err := os.MkdirAll(filepath.Join(b.dir, rel), 0o755); err != nil {
		t.Fatal(err)
	}
	return filepath.Join(b.dir, rel)
}

func (b *pluginBed) opened(prefix string) []string {
	var out []string
	for _, a := range b.seen {
		if strings.HasPrefix(a, "open ") && strings.Contains(a, prefix) {
			out = append(out, a)
		}
	}
	return out
}

func installed(entries ...string) string {
	return `{"version": 2, "plugins": {` + strings.Join(entries, ",") + `}}`
}

func entry(id string, records ...string) string {
	return fmt.Sprintf("%q: [%s]", id, strings.Join(records, ","))
}

func record(scope, path, version, project string) string {
	extra := ""
	if project != "" {
		extra = fmt.Sprintf(`, "projectPath": %q`, project)
	}
	return fmt.Sprintf(`{"scope": %q, "installPath": %q, "version": %q, "gitCommitSha": %q%s}`, scope, path, version, canarySHA, extra)
}

func everything(t *testing.T, v any) string {
	t.Helper()
	data, err := json.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	return string(data)
}

func TestFR3B01Inventory(t *testing.T) {
	b := newPluginBed(t)
	dir := b.install(t, "cache/market/tool/1.2.3", map[string]string{
		".claude-plugin/plugin.json": `{"version": "1.2.3", "commands": ["./extra/run.md"], "lspServers": {"gopls": {"command": "gopls"}}}`,
		"skills/review/SKILL.md":     "# instruction body that must never be read",
		"agents/helper.md":           "body",
		"commands/deploy.md":         "body",
		".lsp.json":                  `{"ignored": {}}`,
		"monitors/monitors.json":     `[{"name": "watch"}]`,
	})
	b.put(t, "installed_plugins.json", installed(entry("tool@market", record("user", dir, "1.2.3", ""))))
	b.put(t, "known_marketplaces.json", `{"market": {"source": {"source": "github", "repo": "owner/market", "ref": "`+canarySHA+`"}, "autoUpdate": true}, "odd": {"source": 3}}`)

	inv := b.c.readPlugins(b.home, false, nil)
	if len(inv.Unassessed) != 0 || inv.Override {
		t.Fatalf("unassessed %v override %v", inv.Unassessed, inv.Override)
	}
	if inv.Installed.State != facts.StatePresent || inv.Known.State != facts.StatePresent || len(inv.Plugins) != 1 || len(inv.Marketplaces) != 2 {
		t.Fatalf("inventory %+v", inv)
	}
	rec := inv.Plugins[0]
	if rec.Name != "tool" || rec.Marketplace != "market" || rec.Scope != "user" || rec.Version != "1.2.3" || rec.VersionWithheld || !rec.SHARecorded {
		t.Errorf("record %+v", rec)
	}
	if rec.InstallState != facts.StatePresent || rec.Manifest.State != facts.StatePresent || rec.Manifest.Version != "1.2.3" {
		t.Errorf("installation %+v", rec)
	}
	got := map[string]bool{}
	for _, c := range rec.Components {
		got[c.Kind+":"+c.Name] = c.State == facts.StatePresent
	}
	for _, want := range []string{"skill:review", "agent:helper", "command:deploy", "command:run", "lsp-server:gopls", "monitor:watch"} {
		if !got[want] {
			t.Errorf("component %s missing from %v", want, got)
		}
	}
	m := inv.Marketplaces[0]
	if m.Name != "market" || m.Kind != "github" || m.Repo != "owner/market" || m.AutoUpdate.State != facts.StatePresent || !m.AutoUpdate.Bool {
		t.Errorf("marketplace %+v", m)
	}
	if odd := inv.Marketplaces[1]; odd.State != facts.StateUnknown || odd.Reason != facts.ReasonMalformed || odd.Position != 1 {
		t.Errorf("malformed marketplace %+v", odd)
	}
	if strings.Contains(everything(t, inv)+everything(t, b.c.sources), canarySHA) {
		t.Error("an identity value reached the inventory or its sources")
	}
	// Since phase 3C an instruction file is opened once, to scan it in memory; its text is not kept.
	if n := len(b.opened("SKILL.md")); n != 1 {
		t.Errorf("SKILL.md was opened %d times: %v", n, b.opened("SKILL.md"))
	}
	if strings.Contains(everything(t, inv)+everything(t, b.c.sources), "instruction body") {
		t.Error("instruction text reached the inventory or its sources")
	}
}

func TestFR3B01InventoryStates(t *testing.T) {
	b := newPluginBed(t)
	good := b.install(t, "cache/m/ok/1", nil)
	inv := b.c.readPlugins(b.home, false, nil)
	if inv.Installed.State != facts.StateNotFound || inv.Known.State != facts.StateNotFound || len(inv.Plugins) != 0 {
		t.Errorf("absent records: %+v", inv)
	}
	b.put(t, "installed_plugins.json", installed(
		entry("missing@m", record("user", filepath.Join(b.dir, "cache/m/gone/1"), "1", "")),
		entry("ok@m", record("user", good, "1", "")),
		entry("badscope@m", record("sideways", good, "1", "")),
		`"shape@m": {"version": "1"}`,
		entry("nopath@m", `{"scope": "user"}`),
	))
	b.c.sources = nil
	inv = b.c.readPlugins(b.home, false, nil)
	byID := map[string]claudecode.PluginRecord{}
	for _, r := range inv.Plugins {
		byID[r.ID] = r
	}
	if r := byID["missing@m"]; r.State != facts.StatePresent || r.InstallState != facts.StateNotFound {
		t.Errorf("missing installation %+v", r)
	}
	if r := byID["ok@m"]; r.InstallState != facts.StatePresent || r.Manifest.State != facts.StateNotFound {
		t.Errorf("an absent manifest is not malformed: %+v", r)
	}
	for id, reason := range map[string]facts.Reason{"badscope@m": facts.ReasonUnsupported, "shape@m": facts.ReasonUnsupported, "nopath@m": facts.ReasonMalformed} {
		if r := byID[id]; r.State != facts.StateUnknown || r.Reason != reason {
			t.Errorf("%s: %+v, want unknown %s", id, r, reason)
		}
	}
	for i, r := range inv.Plugins {
		if r.Position != i {
			t.Errorf("record %s has position %d, want %d", r.ID, r.Position, i)
		}
	}
	b.put(t, "known_marketplaces.json", `{"a": `)
	inv = b.c.readPlugins(b.home, false, nil)
	if inv.Known.State != facts.StateUnknown || inv.Known.Reason != facts.ReasonMalformed {
		t.Errorf("malformed marketplaces file: %+v", inv.Known)
	}
}

func TestFR3B01SelectedAndUnselectedProjects(t *testing.T) {
	b := newPluginBed(t)
	dir := b.install(t, "cache/m/p/1", map[string]string{"commands/c.md": ""})
	other := b.install(t, "cache/m/other/1", map[string]string{"commands/secret.md": ""})
	project := filepath.Join(b.root, "user", "projects", "app")
	b.put(t, "installed_plugins.json", installed(
		entry("p@m", record("project", dir, "1", project+"/./"), record("local", dir, "1", filepath.Join(project, "sub", ".."))),
		entry("other@m", record("project", other, "1", filepath.Join(b.root, "user", "projects", "unselected-"+canarySHA))),
	))
	projects := []pluginProject{{display: "~/projects/app", forms: []string{project}}}
	inv := b.c.readPlugins(b.home, false, projects)
	unassessed := inv.Unassessed
	if len(inv.Plugins) != 2 {
		t.Fatalf("records %+v: the unselected project's record must be dropped", inv.Plugins)
	}
	for _, r := range inv.Plugins {
		if r.Project != "~/projects/app" {
			t.Errorf("project %q", r.Project)
		}
	}
	if len(unassessed) != 1 || unassessed[0] != "~/projects/unselected-<identity>" {
		t.Errorf("unassessed %v, want the protected path alone", unassessed)
	}
	if strings.Contains(everything(t, inv)+strings.Join(unassessed, ""), "unselected-0123") || len(b.opened("other")) != 0 {
		t.Errorf("an unselected project's details were kept or its installation opened: %v", b.opened("other"))
	}
}

func TestFR3B02Override(t *testing.T) {
	b := newPluginBed(t)
	dir := b.install(t, "cache/m/p/1", nil)
	b.put(t, "installed_plugins.json", installed(entry("p@m", record("user", dir, "1", ""))))
	b.put(t, "known_marketplaces.json", `{}`)
	b.seen = nil
	inv := b.c.readPlugins(b.home, true, nil)
	if !inv.Override || len(inv.Plugins) != 0 || len(inv.Marketplaces) != 0 {
		t.Fatalf("inventory %+v", inv)
	}
	for _, f := range []claudecode.RecordFile{inv.Installed, inv.Known} {
		if f.State != facts.StateUnknown || f.Reason != facts.ReasonPluginCacheOverride {
			t.Errorf("record file %+v", f)
		}
	}
	for _, a := range b.seen {
		if strings.Contains(a, "plugins") {
			t.Errorf("an override must open nothing under the plugin root: %s", a)
		}
	}
}

func TestFR3B02OverrideDetection(t *testing.T) {
	name := claudecode.PluginCacheDirVariable
	for _, tc := range []struct {
		settings string
		want     bool
	}{
		{`{}`, false},
		{`{"env": {"OTHER": "1"}}`, false},
		{`{"env": {"` + name + `": ""}}`, true},
		{`{"env": {"` + name + `": "/outside"}}`, true},
		{`{"env": {"` + name + `": null}}`, false},
	} {
		got := decodeSettings([]byte(tc.settings), "id", facts.ScopeProject, decodeOptions{}).settings
		if setsPluginCacheDir(got) != tc.want {
			t.Errorf("%s: override %v, want %v", tc.settings, setsPluginCacheDir(got), tc.want)
		}
	}
}

func TestFR3B02Boundaries(t *testing.T) {
	t.Run("hostile installation paths", func(t *testing.T) {
		b := newPluginBed(t)
		outside := filepath.Join(b.root, "outside")
		writeFile(t, filepath.Join(outside, ".claude-plugin", "plugin.json"), `{"version": "9"}`)
		sibling := b.install(t, "cache/m/sibling/1", map[string]string{"commands/s.md": ""})
		if err := os.Symlink(outside, filepath.Join(b.dir, "cache", "m", "link")); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink(sibling, filepath.Join(b.dir, "cache", "m", "inroot")); err != nil {
			t.Fatal(err)
		}
		b.put(t, "installed_plugins.json", installed(
			entry("abs@m", record("user", outside, "1", "")),
			entry("dots@m", record("user", filepath.Join(b.dir, "..", "outside"), "1", "")),
			entry("rel@m", record("user", "cache/m/sibling/1", "1", "")),
			entry("root@m", record("user", b.dir, "1", "")),
			entry("link@m", record("user", filepath.Join(b.dir, "cache", "m", "link"), "1", "")),
			entry("inroot@m", record("user", filepath.Join(b.dir, "cache", "m", "inroot"), "1", "")),
			entry("esc\x1b[31m@m", record("user", b.dir+"/cache/m/sibling/1", "1", "")),
		))
		b.seen = nil
		inv := b.c.readPlugins(b.home, false, nil)
		for _, r := range inv.Plugins {
			switch r.ID {
			case "abs@m", "dots@m", "rel@m", "root@m":
				if r.InstallState == facts.StatePresent || r.Reason != facts.ReasonOutsideScope && r.Reason != "" {
					t.Errorf("%s: %+v", r.ID, r)
				}
			case "link@m", "inroot@m":
				if r.InstallState != facts.StateUnknown || r.InstallReason != facts.ReasonOutsideScope {
					t.Errorf("%s: a linked installation must be unknown (outside-scope): %+v", r.ID, r)
				}
			}
		}
		for _, a := range b.seen {
			if strings.Contains(a, "outside") && !strings.HasPrefix(a, "lstat ") {
				t.Errorf("outside the plugin root: %s", a)
			}
		}
	})
	t.Run("sizes", func(t *testing.T) {
		b := newPluginBed(t)
		base := `{"plugins": {}}`
		for _, tc := range []struct {
			extra  int
			state  facts.State
			reason facts.Reason
		}{
			{extra: 16<<20 - len(base), state: facts.StatePresent},
			{extra: 16<<20 - len(base) + 1, state: facts.StateUnknown, reason: facts.ReasonOverLimit},
		} {
			b.put(t, "installed_plugins.json", base+strings.Repeat(" ", tc.extra))
			inv := b.c.readPlugins(b.home, false, nil)
			if inv.Installed.State != tc.state || inv.Installed.Reason != tc.reason {
				t.Errorf("size %d: %+v", len(base)+tc.extra, inv.Installed)
			}
		}
	})
	t.Run("entries", func(t *testing.T) {
		b := newPluginBed(t)
		for _, tc := range []struct {
			n      int
			state  facts.State
			reason facts.Reason
		}{{10_000, facts.StatePresent, ""}, {10_001, facts.StateUnknown, facts.ReasonOverLimit}} {
			records := strings.TrimSuffix(strings.Repeat(`{"scope": "user"},`, tc.n), ",")
			b.put(t, "installed_plugins.json", `{"plugins": {"p@m": [`+records+`]}}`)
			inv := b.c.readPlugins(b.home, false, nil)
			if inv.Installed.State != tc.state || inv.Installed.Reason != tc.reason {
				t.Errorf("%d entries: %+v", tc.n, inv.Installed)
			}
		}
	})
	t.Run("json depth", func(t *testing.T) {
		b := newPluginBed(t)
		for _, tc := range []struct {
			levels int
			state  facts.State
			reason facts.Reason
		}{{32, facts.StatePresent, ""}, {33, facts.StateUnknown, facts.ReasonOverLimit}} {
			nested := strings.Repeat("[", tc.levels-1) + strings.Repeat("]", tc.levels-1)
			b.put(t, "installed_plugins.json", `{"plugins": {}, "x": `+nested+`}`)
			inv := b.c.readPlugins(b.home, false, nil)
			if inv.Installed.State != tc.state || inv.Installed.Reason != tc.reason {
				t.Errorf("%d levels: %+v", tc.levels, inv.Installed)
			}
		}
	})
	t.Run("directory depth", func(t *testing.T) {
		b := newPluginBed(t)
		deep := filepath.Join(b.dir, "cache", "m", "p", "1")
		b.put(t, "installed_plugins.json", installed(entry("p@m", record("user", deep, "1", ""))))
		b.put(t, filepath.Join("cache/m/p/1/skills", strings.Repeat("d/", 7), "x"), "")
		inv := b.c.readPlugins(b.home, false, nil)
		if inv.Plugins[0].InstallState != facts.StatePresent {
			t.Errorf("%+v", inv.Plugins[0])
		}
	})
	t.Run("plugin root is a link", func(t *testing.T) {
		b := newPluginBed(t)
		target := filepath.Join(b.root, "real-plugins")
		writeFile(t, filepath.Join(target, "installed_plugins.json"), installed())
		if err := os.RemoveAll(b.dir); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink(target, b.dir); err != nil {
			t.Fatal(err)
		}
		b.seen = nil
		inv := b.c.readPlugins(b.home, false, nil)
		if inv.Installed.State != facts.StateUnknown || inv.Installed.Reason != facts.ReasonOutsideScope || len(b.opened("real-plugins")) != 0 {
			t.Errorf("%+v", inv.Installed)
		}
	})
}

func TestFR3B05DuplicateReducedLabelsStayDistinct(t *testing.T) {
	b := newPluginBed(t)
	a := b.install(t, "cache/m/p/"+canarySHA, nil)
	c := b.install(t, "cache/m/p/"+canarySHA2, nil)
	b.put(t, "installed_plugins.json", installed(
		entry("p-"+canarySHA+"@m", record("user", a, "v-"+canarySHA, "")),
		entry("p-"+canarySHA2+"@m", record("user", c, "v-"+canarySHA2, "")),
	))
	b.c.sources = nil
	inv := b.c.readPlugins(b.home, false, nil)
	if len(inv.Plugins) != 2 {
		t.Fatalf("%+v", inv.Plugins)
	}
	x, y := inv.Plugins[0], inv.Plugins[1]
	if x.ID != "p-<identity>@m" || x.ID != y.ID || x.Position != 0 || y.Position != 1 || x.Key == y.Key {
		t.Errorf("records %+v and %+v must share a label and differ in position", x, y)
	}
	if x.Version != "v-<identity>" || !x.VersionWithheld || x.Path != y.Path {
		t.Errorf("%+v", x)
	}
	all := everything(t, inv) + everything(t, b.c.sources)
	for _, canary := range []string{canarySHA, canarySHA2, canarySHA[:8], canarySHA2[:8]} {
		if strings.Contains(all, canary) {
			t.Errorf("%s reached the reduced records", canary)
		}
	}
	seen := map[string]bool{}
	for _, s := range b.c.sources {
		if seen[s.ID] {
			t.Errorf("duplicate source id %s", s.ID)
		}
		seen[s.ID] = true
	}
}

func TestFR3B05PluginDefinitions(t *testing.T) {
	b := newPluginBed(t)
	dir := b.install(t, "cache/m/p/1", map[string]string{
		".claude-plugin/plugin.json": `{"userConfig": {"region": {"sensitive": true, "default": "literal-default"}, "plain": {"sensitive": false}, "odd": 3}}`,
		"hooks/hooks.json":           `{"hooks": {"PreToolUse": [{"matcher": "Bash", "hooks": [{"type": "http", "url": "https://h.example.test/x", "headers": {"X-Token": "${user_config.region}"}}]}]}}`,
		".mcp.json":                  `{"mcpServers": {"srv": {"command": "run", "env": {"OTHER": "${user_config.region}", "BAD": "${user_config.}"}}}}`,
	})
	b.put(t, "installed_plugins.json", installed(entry("p@m", record("user", dir, "1", ""))))
	b.c.data.CredentialNames = []string{"*TOKEN*"}
	rec := b.c.readPlugins(b.home, false, nil).Plugins[0]
	if len(rec.Options) != 3 || rec.Options[0].Sensitive.Bool != true || rec.Options[0].Default != claudecode.FormLiteral || rec.Options[1].Sensitive.Bool || rec.Options[2].Sensitive.State != facts.StateUnknown {
		t.Errorf("options %+v", rec.Options)
	}
	if len(rec.Hooks) != 1 || len(rec.Hooks[0].Items) != 1 || rec.Hooks[0].Items[0].Scope != facts.ScopePlugin {
		t.Fatalf("hooks %+v", rec.Hooks)
	}
	if h := rec.Hooks[0].Items[0].Headers; len(h) != 1 || !h[0].CredentialNamed || h[0].Form != claudecode.FormReference {
		t.Errorf("a reference to a sensitive option is a credential reference: %+v", h)
	}
	if len(rec.MCP) != 1 || len(rec.MCP[0].Servers) != 1 {
		t.Fatalf("servers %+v", rec.MCP)
	}
	server := rec.MCP[0].Servers[0]
	if server.Name != "plugin:p:srv" || server.Scope != facts.ScopePlugin || server.Key != ".mcp.json.mcpServers.srv" && server.Key != ".mcp.json.srv" {
		t.Errorf("server %+v", server)
	}
	forms := map[string]string{}
	for _, e := range server.Env {
		forms[e.Name] = e.Form
	}
	if forms["OTHER"] != claudecode.FormReference || forms["BAD"] != claudecode.FormUnknown {
		t.Errorf("env forms %v: the reference is supported, the malformed one is unknown", forms)
	}
}

func TestFR3B04MoreThanOneSourceIsNotModelled(t *testing.T) {
	b := newPluginBed(t)
	dir := b.install(t, "cache/m/p/1", map[string]string{
		".claude-plugin/plugin.json": `{"hooks": {"Stop": [{"hooks": [{"type": "command", "command": "a"}]}]}}`,
		"hooks/hooks.json":           `{"hooks": {"Stop": [{"hooks": [{"type": "command", "command": "b"}]}]}}`,
		".mcp.json":                  `{"servers": {}}`,
	})
	b.put(t, "installed_plugins.json", installed(entry("p@m", record("user", dir, "1", ""))))
	rec := b.c.readPlugins(b.home, false, nil).Plugins[0]
	if len(rec.Hooks) != 2 {
		t.Fatalf("hooks %+v", rec.Hooks)
	}
	for _, src := range rec.Hooks {
		for _, h := range src.Items {
			if h.State != facts.StateUnknown || h.Reason != facts.ReasonUnsupported {
				t.Errorf("hook %+v: two definition sources are not modelled", h)
			}
		}
	}
	if len(rec.MCP) != 1 || rec.MCP[0].State != facts.StateUnknown || rec.MCP[0].Reason != facts.ReasonUnsupported {
		t.Errorf("a definitions file without the wrapper key is unsupported: %+v", rec.MCP)
	}
}

func TestSharedInstallationKeepsEveryRecordComplete(t *testing.T) {
	b := newPluginBed(t)
	dir := b.install(t, "cache/m/p/1", map[string]string{
		".claude-plugin/plugin.json": `{"userConfig": {"region": {"sensitive": true}}}`,
		"hooks/hooks.json":           `{"hooks": {"Stop": [{"hooks": [{"type": "command", "command": "a"}]}]}}`,
		".mcp.json":                  `{"mcpServers": {"srv": {"command": "run"}}}`,
	})
	project := filepath.Join(b.root, "user", "projects", "app")
	b.put(t, "installed_plugins.json", installed(entry("p@m", record("user", dir, "1", ""), record("project", dir, "1", project))))
	b.seen = nil
	inv := b.c.readPlugins(b.home, false, []pluginProject{{display: "~/projects/app", forms: []string{project}}})
	if len(inv.Plugins) != 2 {
		t.Fatalf("records %+v", inv.Plugins)
	}
	for i, rec := range inv.Plugins {
		if len(rec.Hooks) != 1 || len(rec.MCP) != 1 || len(rec.Options) != 1 || len(rec.Hooks[0].Items) != 1 {
			t.Errorf("record %d lost what its installation holds: %d hook sources, %d server sources, %d options", i, len(rec.Hooks), len(rec.MCP), len(rec.Options))
		}
	}
	if n := len(b.opened("plugin.json")); n != 1 {
		t.Errorf("the shared manifest was opened %d times, want once", n)
	}
}

func TestMarketplaceDescriptorMustBeComplete(t *testing.T) {
	for name, descriptor := range map[string]string{
		"no kind":             `{"source": {"repo": "o/r"}}`,
		"kind of wrong type":  `{"source": {"source": 3}}`,
		"github without repo": `{"source": {"source": "github"}}`,
		"git without url":     `{"source": {"source": "git"}}`,
		"directory no path":   `{"source": {"source": "directory"}}`,
	} {
		rec := reduceMarketplace(0, "m", json.RawMessage(descriptor), "s", func(p string) string { return p })
		if rec.State != facts.StateUnknown || rec.Reason != facts.ReasonMalformed {
			t.Errorf("%s: %+v, want unknown malformed", name, rec)
		}
	}
	for name, descriptor := range map[string]string{
		"github": `{"source": {"source": "github", "repo": "o/r"}}`,
		"git":    `{"source": {"source": "git", "url": "https://example.test/r.git"}}`,
		"other":  `{"source": {"source": "npm", "package": "x"}}`,
	} {
		if rec := reduceMarketplace(0, "m", json.RawMessage(descriptor), "s", nil); rec.State != facts.StatePresent {
			t.Errorf("%s: %+v, want present", name, rec)
		}
	}
}

func TestMarketplaceDescriptorEchoesNothingUnsafe(t *testing.T) {
	bad := reduceMarketplace(0, "m", json.RawMessage(`{"source": {"source": "github", "repo": "https://user:secret@host/repo"}}`), "s", nil)
	if bad.Repo != "" || strings.Contains(everything(t, bad), "secret") {
		t.Errorf("a malformed repository is not kept: %+v", bad)
	}
	unsupported := reduceMarketplace(0, "m", json.RawMessage(`{"source": {"source": "surprise-kind", "repo": "o/r"}}`), "s", nil)
	if unsupported.State != facts.StateUnknown || unsupported.Reason != facts.ReasonUnsupported || unsupported.Kind != "" || unsupported.Repo != "" {
		t.Errorf("an unknown kind is unsupported and echoes nothing: %+v", unsupported)
	}
	if empty := reduceMarketplace(0, "m", json.RawMessage(`{"source": {"source": "directory"}}`), "s", nil); empty.State != facts.StateUnknown {
		t.Errorf("a directory source needs a path even when no display is given: %+v", empty)
	}
}

func TestComponentKeysAreProtected(t *testing.T) {
	b := newPluginBed(t)
	dir := b.install(t, "cache/m/p/1", map[string]string{
		".claude-plugin/plugin.json":        `{"commands": ["./c/` + canarySHA + `.md"], "lspServers": "./lsp/` + canarySHA2 + `/.lsp.json"}`,
		"skills/" + canarySHA + "/SKILL.md": "x",
		"agents/" + canarySHA2 + ".md":      "x",
		"lsp/" + canarySHA2 + "/.lsp.json":  `{"lspServers": {"s": {}}}`,
		"monitors/monitors.json":            `[{"name": "m` + canarySHA + `"}]`,
	})
	b.put(t, "installed_plugins.json", installed(entry("p@m", record("user", dir, "1", ""))))
	rec := b.c.readPlugins(b.home, false, nil).Plugins[0]
	if len(rec.Components) < 5 {
		t.Fatalf("components %+v", rec.Components)
	}
	text := everything(t, rec.Components)
	for _, canary := range []string{canarySHA, canarySHA2, canarySHA[:8], canarySHA2[:8]} {
		if strings.Contains(text, canary) {
			t.Errorf("%s reached a component name or key", canary)
		}
	}
}

func TestMalformedVersionFieldsAreNotAbsent(t *testing.T) {
	for raw, want := range map[string][3]any{
		`"1.0"`: {"1.0", false, false}, `null`: {"", false, false}, `5`: {"", false, true}, `{"a": 1}`: {"", false, true},
		`"1234567890"`: {"<identity>", true, false},
	} {
		v, withheld, malformed := reduceVersion(json.RawMessage(raw))
		if v != want[0] || withheld != want[1] || malformed != want[2] {
			t.Errorf("%s: %q %v %v, want %v", raw, v, withheld, malformed, want)
		}
	}
	if v, w, m := reduceVersion(nil); v != "" || w || m {
		t.Error("an absent field is not malformed")
	}
}

func TestFR3C01PluginComponents(t *testing.T) {
	summary := func(rec claudecode.PluginRecord) []string {
		var out []string
		for _, in := range rec.Instructions {
			line := in.Kind + " " + in.Origin + " " + in.Key
			if in.State != facts.StatePresent {
				line += " [" + string(in.State) + " " + string(in.Reason) + "]"
			}
			out = append(out, line)
		}
		return out
	}
	read := func(t *testing.T, files map[string]string) (claudecode.PluginRecord, *pluginBed) {
		t.Helper()
		b := newPluginBed(t)
		dir := b.install(t, "cache/market/tool/1.0.0", files)
		b.put(t, "installed_plugins.json", installed(entry("tool@market", record("user", dir, "1.0.0", ""))))
		inv := b.c.readPlugins(b.home, false, nil)
		if len(inv.Plugins) != 1 {
			t.Fatalf("inventory %+v", inv)
		}
		return inv.Plugins[0], b
	}

	t.Run("the default folders, recursively", func(t *testing.T) {
		rec, _ := read(t, map[string]string{
			".claude-plugin/plugin.json": `{"version": "1.0.0"}`,
			"skills/review/SKILL.md":     "s", "skills/readme-only/README.md": "x",
			"agents/security.md": "a", "agents/review/deep.md": "a",
			"commands/about.md": "c", "commands/db/migrate.md": "c",
		})
		sameLines(t, summary(rec), []string{
			"skill plugin skills/review/SKILL.md",
			"agent plugin agents/review/deep.md",
			"agent plugin agents/security.md",
			"command plugin commands/about.md",
			"command plugin commands/db/migrate.md",
		})
	})

	t.Run("manifest keys: skills add, agents and commands replace", func(t *testing.T) {
		rec, _ := read(t, map[string]string{
			".claude-plugin/plugin.json": `{"skills": ["./more", "./single"], "agents": "./custom/one.md", "commands": ["./cmds"]}`,
			"skills/default/SKILL.md":    "s", "more/extra/SKILL.md": "s", "single/SKILL.md": "s",
			"agents/ignored.md": "a", "custom/one.md": "a",
			"commands/ignored.md": "c", "cmds/used.md": "c",
		})
		sameLines(t, summary(rec), []string{
			"skill plugin skills/default/SKILL.md",
			"skill plugin more/extra/SKILL.md",
			"skill plugin single/SKILL.md",
			"agent plugin custom/one.md",
			"command plugin cmds/used.md",
		})
	})

	t.Run("a SKILL.md at the plugin root is one skill only without the folder or the key", func(t *testing.T) {
		rec, _ := read(t, map[string]string{".claude-plugin/plugin.json": `{}`, "SKILL.md": "s"})
		sameLines(t, summary(rec), []string{"skill plugin SKILL.md"})
		rec, _ = read(t, map[string]string{".claude-plugin/plugin.json": `{}`, "SKILL.md": "s", "skills/a/SKILL.md": "s"})
		sameLines(t, summary(rec), []string{"skill plugin skills/a/SKILL.md"})
		rec, _ = read(t, map[string]string{".claude-plugin/plugin.json": `{"skills": ["./nothing"]}`, "SKILL.md": "s"})
		sameLines(t, summary(rec), []string(nil))
	})

	t.Run("inline commands and paths that leave the plugin are listed as unknown", func(t *testing.T) {
		rec, _ := read(t, map[string]string{
			".claude-plugin/plugin.json": `{"commands": {"about": {"content": "Summarise."}}, "agents": ["../other.md", "/etc/x.md"], "skills": 5}`,
		})
		sameLines(t, summary(rec), []string{
			"skill plugin .claude-plugin/plugin.json#skills [unknown unsupported]",
			"agent plugin .claude-plugin/plugin.json#agents[0] [unknown outside-scope]",
			"agent plugin .claude-plugin/plugin.json#agents[1] [unknown outside-scope]",
			"command plugin .claude-plugin/plugin.json#commands [unknown unsupported]",
		})
	})

	t.Run("a link out of the installation is not followed", func(t *testing.T) {
		b := newPluginBed(t)
		b.put(t, "cache/market/other/1/skills/stolen/SKILL.md", "sibling body")
		dir := b.install(t, "cache/market/tool/1.0.0", map[string]string{".claude-plugin/plugin.json": `{}`})
		if err := os.MkdirAll(filepath.Join(dir, "skills"), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink("../../../other/1/skills/stolen", filepath.Join(dir, "skills", "stolen")); err != nil {
			t.Fatal(err)
		}
		b.put(t, "installed_plugins.json", installed(entry("tool@market", record("user", dir, "1.0.0", ""))))
		rec := b.c.readPlugins(b.home, false, nil).Plugins[0]
		sameLines(t, summary(rec), []string{"skill plugin skills/stolen/SKILL.md [unknown outside-scope]"})
		if len(b.opened("other")) != 0 {
			t.Errorf("a sibling plugin was opened: %v", b.opened("other"))
		}
	})

	t.Run("hash-shaped names and paths are withheld, and two plugins stay apart", func(t *testing.T) {
		b := newPluginBed(t)
		skill := "---\nname: " + canarySHA + "\n---\nbody\n"
		d1 := b.install(t, "cache/market/one/1.0.0", map[string]string{"skills/" + canarySHA + "/SKILL.md": skill, "agents/" + canarySHA2 + ".md": "a"})
		d2 := b.install(t, "cache/market/two/1.0.0", map[string]string{"skills/" + canarySHA + "/SKILL.md": skill})
		b.put(t, "installed_plugins.json", installed(
			entry("one@market", record("user", d1, "1.0.0", "")), entry("two@market", record("user", d2, "1.0.0", ""))))
		inv := b.c.readPlugins(b.home, false, nil)
		text := everything(t, inv) + everything(t, b.c.sources)
		if strings.Contains(text, canarySHA) || strings.Contains(text, canarySHA2) || strings.Contains(text, canarySHA[:8]) {
			t.Fatalf("an identity value reached the output: %s", text)
		}
		a, c := inv.Plugins[0].Instructions[0], inv.Plugins[1].Instructions[0]
		if a.Source == c.Source || a.Frontmatter.Name != "<identity>" || !strings.Contains(a.Path, "<identity>") {
			t.Fatalf("sources %q and %q, name %q, path %q", a.Source, c.Source, a.Frontmatter.Name, a.Path)
		}
	})

	t.Run("a plugin agent's extensions are listed and not read, a plugin skill's hooks are read", func(t *testing.T) {
		rec, _ := read(t, map[string]string{
			"agents/a.md":       "---\nname: a\nhooks:\n  Stop:\n    - hooks:\n        - type: command\n          command: x\nmcpServers:\n  - s: {type: stdio, command: y}\n---\n",
			"skills/s/SKILL.md": "---\nhooks:\n  Stop:\n    - hooks:\n        - type: command\n          command: x\n---\n",
		})
		var skill, agent claudecode.Instruction
		for _, in := range rec.Instructions {
			switch in.Kind {
			case claudecode.InstructionSkill:
				skill = in
			case claudecode.InstructionAgent:
				agent = in
			}
		}
		if len(skill.Frontmatter.Hooks.Items) != 1 || skill.Frontmatter.Hooks.Items[0].Scope != facts.ScopeFrontmatter {
			t.Errorf("skill hooks: %+v", skill.Frontmatter.Hooks)
		}
		if fmt.Sprint(agent.Frontmatter.Ignored) != "[hooks mcpServers]" || len(agent.Frontmatter.Hooks.Items) != 0 || agent.Frontmatter.Servers.State != facts.StateNotFound {
			t.Errorf("agent: %+v", agent.Frontmatter)
		}
	})
}

// pluginIdentityOf installs one plugin with the given files under installDir in a fresh bed, reads
// the inventory and returns the identity of its record. A fresh bed per call keeps the read-once
// cache of instruction files from hiding a change.
func pluginIdentityOf(t *testing.T, installDir string, files map[string]string, commit string) facts.Identity {
	t.Helper()
	b := newPluginBed(t)
	b.c.data.CredentialNames = testNames
	dir := b.install(t, installDir, files)
	rec := fmt.Sprintf(`{"scope": "user", "installPath": %q, "version": "1.0.0", "gitCommitSha": %q}`, dir, commit)
	b.put(t, "installed_plugins.json", installed(entry("p@m", rec)))
	inv := b.c.readPlugins(b.home, false, nil)
	if len(inv.Plugins) != 1 {
		t.Fatalf("plugins = %+v", inv.Plugins)
	}
	id, ok := claudecode.Collected{Identities: b.c.identities}.IdentityOf(inv.Plugins[0].Identity)
	if !ok {
		t.Fatalf("the record has no identity handle: %d", inv.Plugins[0].Identity)
	}
	return id
}

func basePluginFiles() map[string]string {
	return map[string]string{
		".claude-plugin/plugin.json": `{"name": "p", "version": "1.0.0", "description": "first description"}`,
		"hooks/hooks.json":           `{"hooks": {"Stop": [{"hooks": [{"type": "command", "command": "run-one"}]}]}}`,
		".mcp.json":                  `{"mcpServers": {"srv": {"command": "serve", "env": {"API_TOKEN": "first-literal"}}}}`,
		"skills/review/SKILL.md":     "---\nname: review\n---\nReview the change.\n",
		"agents/helper.md":           "---\nname: helper\n---\nHelp.\n",
		"commands/deploy.md":         "Deploy it.\n",
		"scripts/run.sh":             "echo one\n",
	}
}

func TestFR510PluginAggregate(t *testing.T) {
	base := pluginIdentityOf(t, "cache/m/p/1.0.0", basePluginFiles(), canarySHA)
	if base.State() != facts.ContentIdentityObserved || len(base.ContentHash()) != 64 || base.InstallCommit() != canarySHA {
		t.Fatalf("identity = %q hash %q commit %q", base.State(), base.ContentHash(), base.InstallCommit())
	}

	change := func(edit func(map[string]string)) facts.Identity {
		files := basePluginFiles()
		edit(files)
		return pluginIdentityOf(t, "cache/m/p/1.0.0", files, canarySHA)
	}
	same := map[string]facts.Identity{
		"the same files":             change(func(map[string]string) {}),
		"a file the scan never read": change(func(f map[string]string) { f["scripts/run.sh"] = "echo two\n" }),
		"manifest free text": change(func(f map[string]string) {
			f[".claude-plugin/plugin.json"] = strings.Replace(f[".claude-plugin/plugin.json"], "first description", "second", 1)
		}),
		"a credential literal": change(func(f map[string]string) {
			f[".mcp.json"] = strings.Replace(f[".mcp.json"], "first-literal", "second-literal", 1)
		}),
		"a command string": change(func(f map[string]string) {
			f["hooks/hooks.json"] = strings.Replace(f["hooks/hooks.json"], "run-one", "run-two", 1)
		}),
	}
	for name, id := range same {
		if id.ContentHash() != base.ContentHash() {
			t.Errorf("%s changed the aggregate", name)
		}
	}
	differ := map[string]facts.Identity{
		"a skill body":   change(func(f map[string]string) { f["skills/review/SKILL.md"] += "More.\n" }),
		"an agent body":  change(func(f map[string]string) { f["agents/helper.md"] += "More.\n" }),
		"a command body": change(func(f map[string]string) { f["commands/deploy.md"] = "Deploy it twice.\n" }),
		"a hook added": change(func(f map[string]string) {
			f["hooks/hooks.json"] = `{"hooks": {"Stop": [{"hooks": [{"type": "command", "command": "run-one"}, {"type": "command", "command": "two"}]}]}}`
		}),
		"a server added": change(func(f map[string]string) {
			f[".mcp.json"] = strings.Replace(f[".mcp.json"], `"srv"`, `"other": {"command": "x"}, "srv"`, 1)
		}),
		"the manifest version": change(func(f map[string]string) {
			f[".claude-plugin/plugin.json"] = strings.Replace(f[".claude-plugin/plugin.json"], "1.0.0", "1.0.1", 1)
		}),
		"a credential form": change(func(f map[string]string) {
			f[".mcp.json"] = strings.Replace(f[".mcp.json"], "first-literal", "${API_TOKEN}", 1)
		}),
		"a skill removed": change(func(f map[string]string) { delete(f, "skills/review/SKILL.md") }),
	}
	for name, id := range differ {
		if id.State() != facts.ContentIdentityObserved || id.ContentHash() == base.ContentHash() {
			t.Errorf("%s did not change the aggregate (state %q)", name, id.State())
		}
	}
}

func TestFR510PluginAggregateIgnoresTheInstallPath(t *testing.T) {
	a := pluginIdentityOf(t, "cache/m/p/1.0.0", basePluginFiles(), canarySHA)
	b := pluginIdentityOf(t, "cache/m/p/1.0.1", basePluginFiles(), canarySHA)
	if a.ContentHash() != b.ContentHash() {
		t.Error("the same files under another version folder must give the same aggregate")
	}
}

func TestFR510PluginInstallCommit(t *testing.T) {
	a := pluginIdentityOf(t, "cache/m/p/1", basePluginFiles(), canarySHA)
	b := pluginIdentityOf(t, "cache/m/p/1", basePluginFiles(), canarySHA2)
	c := pluginIdentityOf(t, "cache/m/p/1", basePluginFiles(), "")
	if a.ContentHash() != b.ContentHash() || a.InstallCommit() == b.InstallCommit() || b.InstallCommit() != canarySHA2 {
		t.Errorf("commits %q and %q with hashes %q and %q", a.InstallCommit(), b.InstallCommit(), a.ContentHash(), b.ContentHash())
	}
	if c.State() != facts.ContentIdentityObserved || c.InstallCommit() != "" || c.ContentHash() != a.ContentHash() {
		t.Errorf("a record without a commit: state %q commit %q", c.State(), c.InstallCommit())
	}
}

func TestFR510PluginAggregateUnknown(t *testing.T) {
	cases := map[string]struct {
		edit   func(map[string]string)
		reason facts.IdentityReason
	}{
		"a repeated key in a definition file":    {func(f map[string]string) { f[".mcp.json"] = `{"mcpServers": {"a": {}, "a": {}}}` }, facts.IdentityReasonConfiguration},
		"an ambiguous credential form":           {func(f map[string]string) { f[".mcp.json"] = `{"mcpServers": {"a": {"env": {"API_TOKEN": "x${y"}}}}` }, facts.IdentityReasonConfiguration},
		"a skill whose header cannot be reduced": {func(f map[string]string) { f["skills/review/SKILL.md"] = "---\na: &x 1\nb: *x\n---\nbody\n" }, facts.IdentityReasonMember},
		"a command written inline": {func(f map[string]string) {
			f[".claude-plugin/plugin.json"] = `{"name": "p", "commands": {"inline": {"description": "x"}}}`
		}, facts.IdentityReasonMember},
	}
	for name, tt := range cases {
		files := basePluginFiles()
		tt.edit(files)
		id := pluginIdentityOf(t, "cache/m/p/1", files, canarySHA)
		if id.State() != facts.ContentIdentityUnknown || id.Reason() != tt.reason || id.ContentHash() != "" || id.InstallCommit() != "" {
			t.Errorf("%s: state %q reason %q hash %q commit %q, want unknown (%s) holding nothing", name, id.State(), id.Reason(), id.ContentHash(), id.InstallCommit(), tt.reason)
		}
	}
}

func TestFR510PluginIdentityStaysInTheTable(t *testing.T) {
	b := newPluginBed(t)
	b.c.data.CredentialNames = testNames
	dir := b.install(t, "cache/m/p/1", basePluginFiles())
	b.put(t, "installed_plugins.json", installed(entry("p@m", record("user", dir, "1.0.0", ""))))
	inv := b.c.readPlugins(b.home, false, nil)
	table := claudecode.Collected{Identities: b.c.identities}
	id, _ := table.IdentityOf(inv.Plugins[0].Identity)
	secret := id.ContentHash()
	for name, surface := range map[string]string{
		"the inventory": everything(t, inv), "the sources": everything(t, b.c.sources), "the table": everything(t, b.c.identities),
		"the table as text": fmt.Sprintf("%v %+v %#v", b.c.identities, b.c.identities, b.c.identities),
	} {
		if strings.Contains(surface, secret) || strings.Contains(surface, canarySHA) {
			t.Errorf("a digest reached %s", name)
		}
	}
}

func TestFR510PluginNotReached(t *testing.T) {
	b := newPluginBed(t)
	missing := filepath.Join(b.dir, "cache", "m", "p", "gone")
	b.put(t, "installed_plugins.json", installed(entry("p@m", record("user", missing, "1.0.0", ""))))
	inv := b.c.readPlugins(b.home, false, nil)
	id, ok := claudecode.Collected{Identities: b.c.identities}.IdentityOf(inv.Plugins[0].Identity)
	if !ok || id.State() != facts.ContentIdentityUnknown || id.Reason() != facts.IdentityReasonUnread {
		t.Errorf("an installation that was not reached: %q %q (found %v)", id.State(), id.Reason(), ok)
	}
}

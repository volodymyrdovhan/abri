package main

import (
	"encoding/json"
	"fmt"
	"html"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/volodymyrdovhan/abri/internal/facts"
	"github.com/volodymyrdovhan/abri/internal/schematest"
)

// The scripted changes of spec SC-501: a base home is scanned, one setting is edited, and the
// second scan must list the facts that setting drives, each with its direction, and nothing else.
// A single setting can drive several derived facts (turning the sandbox on changes the sandbox,
// the shell's `sandboxed` attribute and the explanation text of the network and credential
// facts), so each case states the whole set (decision of 2026-11-04, plan "Decisions made during
// build").

const (
	// sessions is the number of contexts of the user's home: interactive and headless sessions.
	sessions = 2
	// categories is the number of credential location categories, each a fact per context.
	categories = 11
)

// home is the files of the user's home that a scripted change edits.
type home struct {
	settings map[string]any
	state    string
	note     string
}

func newHome() *home {
	return &home{
		settings: map[string]any{
			"permissions": map[string]any{"allow": []string{"Read"}, "deny": []string{"Read(~/.ssh/**)", "Read(~/.aws/**)"}, "defaultMode": "default"},
			"sandbox":     map[string]any{"enabled": false, "autoAllowBashIfSandboxed": false, "allowUnsandboxedCommands": false},
			"hooks":       map[string]any{},
		},
		state: `{"mcpServers": {"alpha": {"command": "/usr/local/bin/alpha"}}}`,
		note:  "# Base\nUse tabs.\n",
	}
}

func (hm *home) permissions() map[string]any { return hm.settings["permissions"].(map[string]any) }
func (hm *home) sandbox() map[string]any     { return hm.settings["sandbox"].(map[string]any) }

func (hm *home) write(t *testing.T, h *harness) {
	t.Helper()
	data, err := json.MarshalIndent(hm.settings, "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	h.putFile(t, ".claude/settings.json", string(data))
	h.putFile(t, ".claude.json", hm.state)
	h.putFile(t, ".claude/CLAUDE.md", hm.note)
}

// want is one kind of entry the change report must hold, n times.
type want struct {
	change    facts.ChangeKind
	kind      string
	label     string
	direction facts.Direction
	// reason is a part of the direction reason; empty means any.
	reason string
	n      int
}

func (w want) key() string { return fmt.Sprintf("%s %s %s", w.change, w.kind, w.direction) }

func perSession(change facts.ChangeKind, kind, label string, d facts.Direction, reason string) want {
	return want{change, kind, label, d, reason, sessions}
}

// credentialText is what a sandbox or deny-rule edit does to the credential locations: each of the
// 11 categories changes in each context, because the words that explain them restate the setting.
func credentialText(reason string) want {
	return want{facts.ChangeKindChanged, facts.KindResourceSensitive, "Credential location", facts.DirectionNeutral, reason, categories * sessions}
}

type scriptedChange struct {
	name string
	// base changes the home before the first scan; nil keeps the base home.
	base func(hm *home)
	edit func(hm *home)
	want []want
}

func scriptedChanges() []scriptedChange {
	changed, added, removed := facts.ChangeKindChanged, facts.ChangeKindAdded, facts.ChangeKindRemoved
	widened, narrowed, neutral, unknown := facts.DirectionWidened, facts.DirectionNarrowed, facts.DirectionNeutral, facts.DirectionUnknown
	const (
		shell, network, mode, edit, read = facts.KindCapabilityShell, facts.KindCapabilityNetwork, facts.KindPermissionMode, facts.KindCapabilityFileEdit, facts.KindCapabilityFileRead
		sandbox                          = facts.KindSandbox
	)
	sandboxedOn := func(hm *home) { hm.sandbox()["enabled"] = true }
	return []scriptedChange{
		{name: "an MCP server added", edit: func(hm *home) {
			hm.state = `{"mcpServers": {"alpha": {"command": "/usr/local/bin/alpha"}, "beta": {"command": "/usr/local/bin/beta"}}}`
		}, want: []want{
			perSession(added, facts.KindMCPServer, "MCP server", widened, "adding"),
			perSession(added, facts.KindComponentVersion, "Component version", neutral, "adding"),
			perSession(added, facts.KindExtensionCapability, "Extension capability", neutral, "adding"),
		}},
		{name: "an MCP server removed", edit: func(hm *home) { hm.state = `{"mcpServers": {}}` }, want: []want{
			perSession(removed, facts.KindMCPServer, "MCP server", narrowed, "removing"),
			perSession(removed, facts.KindComponentVersion, "Component version", neutral, "removing"),
			perSession(removed, facts.KindExtensionCapability, "Extension capability", neutral, "removing"),
		}},
		{name: "an allow rule added", edit: func(hm *home) { hm.permissions()["allow"] = []string{"Read", "Bash"} }, want: []want{
			perSession(changed, shell, "Shell commands", widened, "breadth"),
			perSession(changed, network, "Network access", widened, "restricted"),
			perSession(changed, facts.KindGuardrails, "Guardrails", neutral, "no security meaning"),
			credentialText("no security meaning"),
		}},
		{name: "the permission mode widened", edit: func(hm *home) { hm.permissions()["defaultMode"] = "acceptEdits" }, want: []want{
			perSession(changed, mode, "Permission mode", widened, "configured"),
			perSession(changed, shell, "Shell commands", widened, "mode"),
			perSession(changed, edit, "File editing", widened, "breadth"),
			perSession(changed, read, "File reading", widened, "mode"),
			perSession(changed, network, "Network access", widened, "mode"),
		}},
		{name: "the sandbox turned on", edit: sandboxedOn, want: []want{
			perSession(changed, sandbox, "Sandbox", narrowed, "enabled"),
			perSession(changed, facts.KindGuardrails, "Guardrails", neutral, "no security meaning"),
			perSession(changed, shell, "Shell commands", narrowed, "sandboxed"),
			perSession(changed, network, "Network access", neutral, "no security meaning"),
			credentialText("no security meaning"),
		}},
		{name: "a hook added", edit: func(hm *home) {
			hm.settings["hooks"] = map[string]any{"PreToolUse": []any{map[string]any{
				"matcher": "Bash", "hooks": []any{map[string]any{"type": "command", "command": "/usr/local/bin/audit"}},
			}}}
		}, want: []want{
			perSession(added, facts.KindHook, "Hook", widened, "adding"),
			perSession(added, facts.KindExtensionCapability, "Extension capability", neutral, "adding"),
		}},
		{name: "an instruction file's content changed", edit: func(hm *home) { hm.note = "# Base\nUse spaces.\n" }, want: []want{
			{changed, facts.KindInstruction, "Instruction file", unknown, "content changed", 1},
		}},
		{name: "a list reordered", edit: func(hm *home) { hm.permissions()["deny"] = []string{"Read(~/.aws/**)", "Read(~/.ssh/**)"} }, want: []want{
			credentialText("order only"),
		}},
		{name: "a change the table does not cover", edit: func(hm *home) { hm.sandbox()["failIfUnavailable"] = true }, want: []want{
			perSession(changed, sandbox, "Sandbox", unknown, "not classified"),
		}},
		{name: "a mixed change", edit: func(hm *home) { sandboxedOn(hm); hm.sandbox()["autoAllowBashIfSandboxed"] = true }, want: []want{
			perSession(changed, sandbox, "Sandbox", unknown, "mixed"),
			perSession(changed, facts.KindGuardrails, "Guardrails", neutral, "no security meaning"),
			perSession(changed, shell, "Shell commands", unknown, "mixed"),
			perSession(changed, network, "Network access", neutral, "no security meaning"),
			credentialText("no security meaning"),
		}},
		{name: "narrowed with unknown", edit: func(hm *home) { sandboxedOn(hm); hm.sandbox()["failIfUnavailable"] = true }, want: []want{
			perSession(changed, sandbox, "Sandbox", unknown, "not classified"),
			perSession(changed, shell, "Shell commands", narrowed, "sandboxed"),
			perSession(changed, facts.KindGuardrails, "Guardrails", neutral, "no security meaning"),
			perSession(changed, network, "Network access", neutral, "no security meaning"),
			credentialText("no security meaning"),
		}},
		{name: "widened with unknown", base: sandboxedOn, edit: func(hm *home) {
			hm.sandbox()["autoAllowBashIfSandboxed"] = true
			hm.sandbox()["failIfUnavailable"] = true
		}, want: []want{
			perSession(changed, sandbox, "Sandbox", unknown, "not classified"),
			perSession(changed, shell, "Shell commands", widened, "breadth"),
			perSession(changed, facts.KindGuardrails, "Guardrails", neutral, "no security meaning"),
			credentialText("no security meaning"),
		}},
		{name: "an unchanged rescan", edit: func(*home) {}, want: nil},
	}
}

func scriptedPaths(h *harness, t *testing.T) (jsonPath, htmlPath, stateDir string) {
	t.Helper()
	dir := h.tree(t)
	return filepath.Join(dir, "r.json"), filepath.Join(dir, "r.html"), filepath.Join(h.home, "Library", "Application Support", "abri")
}

// scanTwice scans a home, edits it, scans it again and returns the second scan's three reports.
func scanTwice(t *testing.T, sc scriptedChange) (scan facts.Scan, terminal, page string) {
	t.Helper()
	hm := newHome()
	if sc.base != nil {
		sc.base(hm)
	}
	return scanPair(t,
		func(t *testing.T, h *harness) { hm.write(t, h) },
		func(t *testing.T, h *harness) { sc.edit(hm); hm.write(t, h) })
}

// scanPair prepares a home with `first`, scans it, changes it with `second`, scans it again with the
// clock a day later and returns the second scan's JSON, terminal and HTML reports. Both snapshots
// must validate against the snapshot schema.
func scanPair(t *testing.T, first, second func(t *testing.T, h *harness)) (scan facts.Scan, terminal, page string) {
	t.Helper()
	scan, terminal, page, _ = scanPairState(t, first, second)
	return scan, terminal, page
}

// scanPairState is scanPair that also returns the state directory the two snapshots were saved in.
func scanPairState(t *testing.T, first, second func(t *testing.T, h *harness)) (scan facts.Scan, terminal, page, stateDir string) {
	t.Helper()
	h := newHarness(t)
	h.tracking = true
	first(t, h)
	jsonPath, htmlPath, stateDir := scriptedPaths(h, t)
	h.d.now = func() time.Time { return time.Date(2026, 11, 1, 9, 0, 0, 0, time.UTC) }
	if code, _, stderr := h.run("scan", "--json", jsonPath, "--html", htmlPath); code != exitOK || stderr != "" {
		t.Fatalf("first scan: exit %d, stderr %q", code, stderr)
	}
	second(t, h)
	h.d.now = func() time.Time { return time.Date(2026, 11, 2, 12, 0, 0, 0, time.UTC) }
	code, stdout, stderr := h.run("scan", "--json", jsonPath, "--html", htmlPath)
	if code != exitOK || stderr != "" {
		t.Fatalf("second scan: exit %d, stderr %q", code, stderr)
	}
	data, err := os.ReadFile(jsonPath)
	if err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(data, &scan); err != nil {
		t.Fatal(err)
	}
	page, err = readString(htmlPath)
	if err != nil {
		t.Fatal(err)
	}
	if found := schematest.StateDir(t, stateDir); found != 2 {
		t.Errorf("%d snapshots validated, want 2", found)
	}
	return scan, stdout, page, stateDir
}

// newestSnapshotChanges reads the change entries of the newest snapshot under a state directory;
// snapshot names sort by the time they were saved.
func newestSnapshotChanges(t *testing.T, stateDir string) []facts.Change {
	t.Helper()
	var newest string
	err := filepath.WalkDir(filepath.Join(stateDir, "snapshots"), func(path string, d os.DirEntry, err error) error {
		if err == nil && !d.IsDir() && strings.HasPrefix(d.Name(), "snapshot-") && filepath.Base(path) > filepath.Base(newest) {
			newest = path
		}
		return err
	})
	if err != nil || newest == "" {
		t.Fatalf("no snapshot under %s: %v", stateDir, err)
	}
	data, err := os.ReadFile(newest)
	if err != nil {
		t.Fatal(err)
	}
	var doc struct {
		Scan facts.Scan `json:"scan"`
	}
	if err := json.Unmarshal(data, &doc); err != nil {
		t.Fatal(err)
	}
	return doc.Scan.Changes.Changes
}

// TestSC609ChangeNamed (spec SC-609, FR-610): a change entry is named by the item's own name, or by
// its kind label where the item has none, in the terminal, the HTML, the JSON and the saved snapshot,
// so the name is filled before the snapshot is saved.
func TestSC609ChangeNamed(t *testing.T) {
	cases := []struct {
		name, kind, label, want string
		change                  facts.ChangeKind
		edit                    func(hm *home)
	}{
		{"beta", facts.KindMCPServer, "MCP server", "beta", facts.ChangeKindAdded, func(hm *home) {
			hm.state = `{"mcpServers": {"alpha": {"command": "/usr/local/bin/alpha"}, "beta": {"command": "/usr/local/bin/beta"}}}`
		}},
		{"kind-label", facts.KindSandbox, "Sandbox", "Sandbox", facts.ChangeKindChanged, func(hm *home) { hm.sandbox()["enabled"] = true }},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			hm := newHome()
			scan, terminal, page, stateDir := scanPairState(t,
				func(t *testing.T, h *harness) { hm.write(t, h) },
				func(t *testing.T, h *harness) { tc.edit(hm); hm.write(t, h) })
			reported, saved := 0, 0
			for _, ch := range scan.Changes.Changes {
				if ch.Kind != tc.kind {
					continue
				}
				reported++
				if ch.Name != tc.want || ch.Subject == "" {
					t.Errorf("JSON entry name %q subject %q, want name %q beside a subject", ch.Name, ch.Subject, tc.want)
				}
			}
			for _, ch := range newestSnapshotChanges(t, stateDir) {
				if ch.Kind != tc.kind {
					continue
				}
				saved++
				if ch.Name != tc.want {
					t.Errorf("saved entry name %q, want %q", ch.Name, tc.want)
				}
			}
			if reported != sessions || saved != sessions {
				t.Errorf("%d reported and %d saved %s entries, want %d each", reported, saved, tc.kind, sessions)
			}
			line := fmt.Sprintf("    %s %s: %s (", tc.change, tc.label, tc.want)
			if n := strings.Count(terminal, "\n"+line); n != sessions {
				t.Errorf("the terminal names the entry %d times as %q, want %d", n, line, sessions)
			}
			cell := fmt.Sprintf("<td>%s</td><td>%s</td><td>%s</td>", tc.change, tc.label, html.EscapeString(tc.want))
			if n := strings.Count(changesSection(t, page), cell); n != sessions {
				t.Errorf("the HTML names the entry %d times as %q, want %d", n, cell, sessions)
			}
		})
	}
}

// changesSection is the part of the HTML report that holds the changes.
func changesSection(t *testing.T, page string) string {
	t.Helper()
	_, rest, ok := strings.Cut(page, `<h2 id="changes">`)
	if !ok {
		t.Fatal("the HTML report has no changes section")
	}
	section, _, _ := strings.Cut(rest, "</section>")
	return section
}

func readString(path string) (string, error) {
	data, err := os.ReadFile(path)
	return string(data), err
}

// TestSC501ScriptedChanges (spec SC-501, FR-507, FR-508): each scripted change gives exactly its
// expected entries with their directions, in the JSON, the terminal report and the HTML report.
func TestSC501ScriptedChanges(t *testing.T) {
	for _, sc := range scriptedChanges() {
		t.Run(sc.name, func(t *testing.T) {
			scan, terminal, page := scanTwice(t, sc)
			c := scan.Changes
			if c.Comparable != facts.ComparableYes {
				t.Fatalf("comparable = %s (%s)", c.Comparable, c.Reason)
			}
			total := 0
			got := map[string][]facts.Change{}
			for _, ch := range c.Changes {
				w := want{change: ch.Change, kind: ch.Kind, direction: ch.Direction}
				got[w.key()] = append(got[w.key()], ch)
				total++
			}
			wantTotal := 0
			for _, w := range sc.want {
				wantTotal += w.n
				entries := got[w.key()]
				if len(entries) != w.n {
					t.Errorf("%s: %d entries, want %d", w.key(), len(entries), w.n)
				}
				for _, ch := range entries {
					if !strings.Contains(ch.DirectionReason, w.reason) {
						t.Errorf("%s: reason %q does not say %q", w.key(), ch.DirectionReason, w.reason)
					}
				}
				delete(got, w.key())
			}
			for key, entries := range got {
				t.Errorf("unexpected entries: %d of %s (%q)", len(entries), key, entries[0].DirectionReason)
			}
			if total != wantTotal {
				t.Errorf("%d entries, want %d", total, wantTotal)
			}

			sentence := fmt.Sprintf("%d changes since the scan of 2026-11-01 09:00:00 UTC.", wantTotal)
			switch wantTotal {
			case 0:
				sentence = "Nothing changed since the scan of 2026-11-01 09:00:00 UTC."
			case 1:
				sentence = "1 change since the scan of 2026-11-01 09:00:00 UTC."
			}
			if !strings.Contains(terminal, "\n  "+sentence+"\n") {
				t.Errorf("the terminal report lacks %q", sentence)
			}
			if !strings.Contains(page, "<p>"+sentence+"</p>") {
				t.Errorf("the HTML report lacks %q", sentence)
			}
			for _, w := range sc.want {
				line := fmt.Sprintf("    %s %s: ", w.change, w.label)
				if n := strings.Count(terminal, "\n"+line); n != w.n {
					t.Errorf("the terminal report holds %d lines %q, want %d", n, line, w.n)
				}
				row := fmt.Sprintf("<tr><td>%s</td><td>%s</td>", w.change, w.label)
				if n := strings.Count(page, row); n != w.n {
					t.Errorf("the HTML report holds %d rows %q, want %d", n, row, w.n)
				}
			}
			terminalEntries := 0
			for _, l := range strings.Split(terminal, "\n") {
				for _, word := range []string{"added", "removed", "changed"} {
					if strings.HasPrefix(l, "    "+word+" ") {
						terminalEntries++
					}
				}
			}
			if terminalEntries != wantTotal {
				t.Errorf("the terminal report lists %d entries, want %d", terminalEntries, wantTotal)
			}
			if rows := strings.Count(changesSection(t, page), "<tr><td>"); rows != wantTotal {
				t.Errorf("the HTML report lists %d rows, want %d", rows, wantTotal)
			}
		})
	}
}

// TestSC501NamesAreDistinct keeps the case names unique and the table at the size the spec asks.
func TestSC501NamesAreDistinct(t *testing.T) {
	var names []string
	for _, sc := range scriptedChanges() {
		names = append(names, sc.name)
	}
	if len(names) < 13 {
		t.Errorf("%d scripted changes, SC-501 asks for 10 single changes, an unchanged rescan and two double changes", len(names))
	}
	sorted := slices.Clone(names)
	slices.Sort(sorted)
	if len(slices.Compact(sorted)) != len(names) {
		t.Error("two scripted changes share a name")
	}
}

// wantVersion is one version change a scripted pair must report.
type wantVersion struct {
	kind  string
	class facts.VersionClass
	// from and to are the versions as the report shows them.
	from, to string
	reason   string
}

type versionCase struct {
	name          string
	first, second func(t *testing.T, h *harness)
	want          []wantVersion
}

// layClaude puts a Claude Code launcher at the version, replacing an earlier one.
func layClaude(t *testing.T, h *harness, version string) {
	t.Helper()
	versions := filepath.Join(h.home, ".local", "share", "claude", "versions")
	bin := filepath.Join(h.home, ".local", "bin")
	for _, dir := range []string{versions, bin} {
		if err := os.MkdirAll(dir, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.WriteFile(filepath.Join(versions, version), []byte("binary"), 0o755); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(bin, "claude")
	_ = os.Remove(link)
	if err := os.Symlink(filepath.Join("..", "share", "claude", "versions", version), link); err != nil {
		t.Fatal(err)
	}
}

// layPlugin installs the plugin `tool` with a skill; an empty version records none.
func layPlugin(t *testing.T, h *harness, version, skill string) {
	t.Helper()
	install := filepath.Join(h.home, ".claude", "plugins", "cache", "tool")
	manifest, record := `{}`, `{"scope": "user", "installPath": "`+install+`"}`
	if version != "" {
		manifest = `{"version": "` + version + `"}`
		record = `{"scope": "user", "installPath": "` + install + `", "version": "` + version + `"}`
	}
	h.settings(t, `{"enabledPlugins": {"tool@market": true}}`)
	h.putFile(t, ".claude/plugins/cache/tool/.claude-plugin/plugin.json", manifest)
	h.putFile(t, ".claude/plugins/cache/tool/skills/review/SKILL.md", skill)
	h.putFile(t, ".claude/plugins/installed_plugins.json", `{"plugins": {"tool@market": [`+record+`]}}`)
	h.putFile(t, ".claude/plugins/known_marketplaces.json", `{"market": {"source": {"source": "github", "repo": "o/r"}}}`)
}

// layServer configures the MCP server `srv`, run by a package runner at an exact version.
func layServer(t *testing.T, h *harness, pkg, env string) {
	t.Helper()
	h.settings(t, settingsText)
	h.putFile(t, ".claude.json", `{"mcpServers": {"srv": {"command": "npx", "args": ["-y", "`+pkg+`"], "env": {"MODE": "`+env+`"}}}}`)
}

func versionCases() []versionCase {
	const (
		agent, component = facts.KindAgentVersion, facts.KindComponentVersion
		up, down         = facts.VersionClassUpgraded, facts.VersionClassDowngraded
	)
	claude := func(from, to string) versionCase {
		return versionCase{
			name:   "Claude Code " + from + " to " + to,
			first:  func(t *testing.T, h *harness) { h.settings(t, settingsText); layClaude(t, h, from) },
			second: func(t *testing.T, h *harness) { layClaude(t, h, to) },
		}
	}
	plugin := func(name, from, to string, class facts.VersionClass, reason string) versionCase {
		return versionCase{
			name:   name,
			first:  func(t *testing.T, h *harness) { layPlugin(t, h, from, "review body") },
			second: func(t *testing.T, h *harness) { layPlugin(t, h, to, "review body") },
			want:   []wantVersion{{component, class, from, to, reason}},
		}
	}
	server := func(name, from, to string, class facts.VersionClass) versionCase {
		return versionCase{
			name:   name,
			first:  func(t *testing.T, h *harness) { layServer(t, h, "@acme/tool@"+from, "a") },
			second: func(t *testing.T, h *harness) { layServer(t, h, "@acme/tool@"+to, "a") },
			want:   []wantVersion{{component, class, "@acme/tool@" + from, "@acme/tool@" + to, ""}},
		}
	}
	// A version that is not known is shown as "unknown".
	unknownVersion := func(c versionCase) versionCase {
		for i, w := range c.want {
			if w.from == "" {
				c.want[i].from = "unknown"
			}
			if w.to == "" {
				c.want[i].to = "unknown"
			}
		}
		return c
	}
	upgraded, downgraded := claude("2.1.300", "2.1.301"), claude("2.1.301", "2.1.300")
	upgraded.want = []wantVersion{{agent, up, "2.1.300", "2.1.301", ""}}
	downgraded.want = []wantVersion{{agent, down, "2.1.301", "2.1.300", ""}}
	contentChange := plugin("a plugin with the same version and new content", "1.0.0", "1.0.0", facts.VersionClassSameVersionNew, "")
	contentChange.second = func(t *testing.T, h *harness) { layPlugin(t, h, "1.0.0", "a different review body") }
	return []versionCase{
		upgraded, downgraded,
		plugin("a plugin upgraded", "1.0.0", "1.1.0", up, ""),
		plugin("a plugin downgraded", "1.1.0", "1.0.0", down, ""),
		server("an MCP server upgraded", "1.2.3", "1.3.0", up),
		server("an MCP server downgraded", "1.3.0", "1.2.3", down),
		plugin("a version that cannot be ordered", "release-a", "release-b", facts.VersionClassChangedOrderUnknown, facts.VersionReasonNotComparable),
		unknownVersion(plugin("a version that became unknown", "1.0.0", "", facts.VersionClassBecameUnknown, "")),
		unknownVersion(plugin("a version that became known", "", "1.0.0", facts.VersionClassBecameKnown, "")),
		plugin("equal precedence, build metadata", "1.2.3+a", "1.2.3+b", facts.VersionClassChangedOrderUnknown, facts.VersionReasonEqualPrecedence),
		plugin("equal precedence, trailing zero", "1.2", "1.2.0", facts.VersionClassChangedOrderUnknown, facts.VersionReasonEqualPrecedence),
		contentChange,
		{
			name:   "an MCP server that changes without a new version",
			first:  func(t *testing.T, h *harness) { layServer(t, h, "@acme/tool@1.2.3", "a") },
			second: func(t *testing.T, h *harness) { layServer(t, h, "@acme/tool@1.2.3", "b") },
		},
	}
}

// classText is how the reports say each version class.
var classText = map[facts.VersionClass]string{
	facts.VersionClassUpgraded:            "upgraded",
	facts.VersionClassDowngraded:          "downgraded",
	facts.VersionClassChangedOrderUnknown: "changed, and Abri cannot tell which is newer",
	facts.VersionClassSameVersionNew:      "same version, new content",
	facts.VersionClassBecameUnknown:       "the version is no longer known",
	facts.VersionClassBecameKnown:         "the version is now known",
}

// TestSC502VersionChanges (spec SC-502, FR-509): upgrades and downgrades of Claude Code, a plugin
// and an MCP server, a version that cannot be ordered, one that became unknown or known, equal
// precedence, and a plugin whose content changed under the same version each give their class in
// the three formats; an MCP server that changes without a new version gives no entry and the
// standing limitation.
func TestSC502VersionChanges(t *testing.T) {
	for _, tc := range versionCases() {
		t.Run(tc.name, func(t *testing.T) {
			scan, terminal, page := scanPair(t, tc.first, tc.second)
			var got []wantVersion
			for _, ch := range scan.Changes.Changes {
				if v := ch.Version; v != nil {
					got = append(got, wantVersion{ch.Kind, v.Class, v.From, v.To, v.Reason})
				}
			}
			// A component's version record exists once per context; Claude Code's once per home.
			var expected []wantVersion
			for _, w := range tc.want {
				copies := sessions
				if w.kind == facts.KindAgentVersion {
					copies = 1
				}
				for range copies {
					expected = append(expected, w)
				}
			}
			if len(got) != len(expected) {
				t.Fatalf("version changes = %+v, want %+v", got, expected)
			}
			for i, w := range expected {
				if got[i] != w {
					t.Errorf("version change %d = %+v, want %+v", i, got[i], w)
				}
			}
			for _, w := range tc.want {
				line := fmt.Sprintf("version %s, from %s to %s", classText[w.class], w.from, w.to)
				if w.reason != "" {
					line += " (" + map[string]string{facts.VersionReasonEqualPrecedence: "the two versions rank equal", facts.VersionReasonNotComparable: "a version is not in a form Abri can order"}[w.reason] + ")"
				}
				for format, out := range map[string]string{"terminal": terminal, "html": page} {
					want := line
					if format == "html" {
						// html/template also writes a plus sign as a numeric reference.
						want = strings.ReplaceAll(html.EscapeString(line), "+", "&#43;")
					}
					if !strings.Contains(out, want) {
						t.Errorf("the %s report lacks %q", format, want)
					}
				}
			}
			if len(tc.want) == 0 {
				for _, ch := range scan.Changes.Changes {
					if ch.Kind == facts.KindMCPServer || ch.Kind == facts.KindComponentVersion {
						t.Errorf("an MCP server that kept its version gave an entry: %s %s", ch.Kind, ch.Subject)
					}
				}
			}
			for format, out := range map[string]string{"terminal": terminal, "html": page} {
				if !strings.Contains(out, "A change to Claude Code or to an MCP server that keeps the same version cannot be seen") {
					t.Errorf("the %s report lacks the standing limitation", format)
				}
			}
		})
	}
}

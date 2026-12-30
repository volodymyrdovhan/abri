package collect

import (
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/volodymyrdovhan/abri/internal/agents/claudecode"
	"github.com/volodymyrdovhan/abri/internal/facts"
	"github.com/volodymyrdovhan/abri/internal/platform"
	"github.com/volodymyrdovhan/abri/internal/platform/fake"
	"github.com/volodymyrdovhan/abri/internal/safefs"
)

// managedBed is a fixture tree (system/, managed-prefs/, user/.claude) with a collector over it.
type managedBed struct {
	root string
	home string
	dir  string
	c    *collector
	row  claudecode.Table
	seen []string
}

func TestManagedMCPReducedPolicies(t *testing.T) {
	s := decode(facts.ScopeManaged, `{"managedMcpServers":{"admin":{"type":"http","url":"https://admin.example/hidden"}},"allowManagedMcpServersOnly":true,"allowedMcpServers":[{"serverName":"admin"}],"deniedMcpServers":[{"serverCommand":["npx","--token","secret-value"]}]}`)
	if len(s.MCPServers.Servers) != 1 || s.MCPServers.Servers[0].Key != "managedMcpServers.admin" {
		t.Fatalf("managed server source key: %+v", s.MCPServers.Servers)
	}
	if len(s.MCPServers.Servers) != 1 || s.MCPServers.Servers[0].Endpoint.Host != "admin.example" || !s.MCPManagedOnly.Bool || len(s.MCPAllowed.Items) != 1 || s.MCPAllowed.Items[0].Name != "admin" {
		t.Fatalf("managed MCP settings: %+v", s)
	}
	if len(s.MCPDenied.Items) != 1 || s.MCPDenied.Items[0].State != facts.StateUnknown || strings.Contains(s.MCPDenied.Items[0].Command, "secret-value") {
		t.Fatalf("command policy reduction: %+v", s.MCPDenied)
	}
	merged, _ := mergeSettings(newSettings(""), s)
	if len(merged.MCPServers.Servers) != 1 || len(merged.MCPAllowed.Items) != 1 {
		t.Fatalf("managed merge lost MCP data: %+v", merged)
	}
}

func newBed(t *testing.T, files map[string]string) *managedBed {
	t.Helper()
	b := &managedBed{root: tempDir(t)}
	b.home = filepath.Join(b.root, "user", ".claude")
	b.dir = filepath.Join(b.root, "system", "ClaudeCode")
	b.row, _ = claudecode.For(platform.MacOS)
	for p, content := range files {
		writeFile(t, filepath.Join(b.root, p), content)
	}
	opts := safefs.Options{Observe: func(op safefs.Op, path string) { b.seen = append(b.seen, string(op)+" "+path) }}
	b.c = &collector{
		anchors: fake.New(b.root, platform.MacOS),
		data:    facts.PackData{CredentialNames: []string{"*TOKEN*"}, UpdateVariables: []string{"DISABLE_AUTOUPDATER", "DISABLE_UPDATES"}},
		fs:      safefs.New([]string{b.home}, nil, opts),
		opts:    opts,
	}
	return b
}

func (b *managedBed) symlink(t *testing.T, target, link string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(filepath.Join(b.root, link)), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(target, filepath.Join(b.root, link)); err != nil {
		t.Fatal(err)
	}
}

// run decides the managed tier for the bed's home.
func (b *managedBed) run() claudecode.Managed {
	files := b.c.readManagedFiles(b.row)
	profile := b.c.readProfile(b.row)
	return b.c.managedForHome(b.home, files, profile)
}

const (
	denyBash    = `{"permissions": {"deny": ["Bash"]}}`
	managedMain = "system/ClaudeCode/managed-settings.json"
	managedDrop = "system/ClaudeCode/managed-settings.d/"
	cacheFile   = "user/.claude/remote-settings.json"
	profile     = "managed-prefs/com.anthropic.claudecode.plist"
)

func TestSupplierChoice(t *testing.T) {
	tests := []struct {
		name     string
		files    map[string]string
		state    facts.State
		reason   facts.Reason
		supplier claudecode.Supplier
	}{
		{"nothing managed", nil, facts.StateNotFound, "", claudecode.SupplierNone},
		{"the main file", map[string]string{managedMain: denyBash}, facts.StatePresent, "", claudecode.SupplierFiles},
		{"a drop-in alone", map[string]string{managedDrop + "10.json": denyBash}, facts.StatePresent, "", claudecode.SupplierFiles},
		{"an empty file is not a policy source", map[string]string{managedMain: `{}`}, facts.StatePresent, "", claudecode.SupplierNone},
		{"only combining keys are not a policy", map[string]string{managedMain: `{"managedSourcesBehavior": "first-wins", "wslInheritsWindowsSettings": true}`}, facts.StatePresent, "", claudecode.SupplierNone},
		{"a null key is not a policy", map[string]string{managedMain: `{"permissions": null}`}, facts.StatePresent, "", claudecode.SupplierNone},
		{"the profile alone", map[string]string{profile: ""}, facts.StateUnknown, facts.ReasonManagedProfile, claudecode.SupplierNone},
		{"the profile outranks the files", map[string]string{profile: "", managedMain: denyBash}, facts.StateUnknown, facts.ReasonManagedProfile, claudecode.SupplierNone},
		{"the cache outranks the files", map[string]string{cacheFile: `{"permissions": {"allow": ["Read"]}}`, managedMain: denyBash}, facts.StatePresent, "", claudecode.SupplierCache},
		{"the cache outranks the profile", map[string]string{cacheFile: `{"permissions": {"allow": ["Read"]}}`, profile: ""}, facts.StatePresent, "", claudecode.SupplierCache},
		{"an empty cache does not supply", map[string]string{cacheFile: `{}`, managedMain: denyBash}, facts.StatePresent, "", claudecode.SupplierFiles},
		{"an empty cache leaves the profile", map[string]string{cacheFile: `{}`, profile: ""}, facts.StateUnknown, facts.ReasonManagedProfile, claudecode.SupplierNone},
		{"a malformed cache", map[string]string{cacheFile: `{`, managedMain: denyBash}, facts.StateUnknown, facts.ReasonMalformed, claudecode.SupplierNone},
		{"an empty cache alone", map[string]string{cacheFile: `{}`}, facts.StatePresent, "", claudecode.SupplierNone},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			m := newBed(t, tt.files).run()
			if m.State != tt.state || m.Reason != tt.reason || m.Supplier != tt.supplier {
				t.Fatalf("managed = %s %q %s, want %s %q %s", m.State, m.Reason, m.Supplier, tt.state, tt.reason, tt.supplier)
			}
		})
	}

	t.Run("the cache notes the lower tiers", func(t *testing.T) {
		m := newBed(t, map[string]string{cacheFile: `{"permissions": {"allow": ["Read"]}}`, managedMain: denyBash, profile: ""}).run()
		if len(m.Lower) != 2 || len(m.Limitations) < 2 {
			t.Errorf("lower = %v, limitations = %v; want the files and the profile noted", m.Lower, m.Limitations)
		}
		if slices.Contains(m.Lower, m.Settings.Source) {
			t.Error("the supplier is not a lower tier")
		}
	})
}

func TestBehaviourValues(t *testing.T) {
	tests := []struct {
		value  string
		state  facts.State
		reason facts.Reason
	}{
		{`"first-wins"`, facts.StatePresent, ""},
		{`null`, facts.StatePresent, ""},
		{`"merge"`, facts.StateUnknown, facts.ReasonManagedMerge},
		{`"last-wins"`, facts.StateUnknown, facts.ReasonManagedBehaviourInvalid},
		{`""`, facts.StateUnknown, facts.ReasonManagedBehaviourInvalid},
		{`3`, facts.StateUnknown, facts.ReasonManagedBehaviourInvalid},
		{`["merge"]`, facts.StateUnknown, facts.ReasonManagedBehaviourInvalid},
	}
	for _, tt := range tests {
		for name, path := range map[string]string{"files": managedMain, "cache": cacheFile} {
			t.Run(name+" "+tt.value, func(t *testing.T) {
				doc := `{"permissions": {"deny": ["Bash"]}, "managedSourcesBehavior": ` + tt.value + `}`
				m := newBed(t, map[string]string{path: doc}).run()
				if m.State != tt.state || m.Reason != tt.reason {
					t.Fatalf("managed = %s %q, want %s %q", m.State, m.Reason, tt.state, tt.reason)
				}
			})
		}
	}
	t.Run("read from the supplier's document only", func(t *testing.T) {
		m := newBed(t, map[string]string{cacheFile: denyBash, managedMain: `{"managedSourcesBehavior": "merge", "permissions": {"allow": ["x"]}}`}).run()
		if m.State != facts.StatePresent || m.Supplier != claudecode.SupplierCache {
			t.Fatalf("managed = %s %q %s; the lower file's behaviour must not apply", m.State, m.Reason, m.Supplier)
		}
	})
}

func TestManagedStates(t *testing.T) {
	t.Run("malformed main file", func(t *testing.T) {
		m := newBed(t, map[string]string{managedMain: `{"a": 1,}`}).run()
		if m.State != facts.StateUnknown || m.Reason != facts.ReasonMalformed {
			t.Fatalf("managed = %s %q", m.State, m.Reason)
		}
		if !slices.ContainsFunc(m.Limitations, func(l string) bool { return strings.Contains(l, "refuses to start") }) {
			t.Errorf("limitations = %v, want the refuse-to-start statement", m.Limitations)
		}
	})
	t.Run("a top level that is not an object", func(t *testing.T) {
		if m := newBed(t, map[string]string{managedDrop + "10.json": `[1]`}).run(); m.Reason != facts.ReasonMalformed {
			t.Fatalf("reason = %q", m.Reason)
		}
	})
	t.Run("a malformed drop-in after a good file", func(t *testing.T) {
		b := newBed(t, map[string]string{managedMain: denyBash, managedDrop + "10.json": `{`, managedDrop + "20.json": denyBash})
		m := b.run()
		if m.State != facts.StateUnknown || m.Reason != facts.ReasonMalformed {
			t.Fatalf("managed = %s %q", m.State, m.Reason)
		}
		states := map[string]facts.State{}
		for _, s := range b.c.sources {
			states[filepath.Base(s.Path)] = s.State
		}
		if states["10.json"] != facts.StateUnknown || states["20.json"] != facts.StatePresent || states["managed-settings.json"] != facts.StatePresent {
			t.Errorf("each file records its own state: %v", states)
		}
	})
	t.Run("an unreadable file", func(t *testing.T) {
		if os.Geteuid() == 0 {
			t.Skip("root reads everything")
		}
		b := newBed(t, map[string]string{managedMain: denyBash})
		if err := os.Chmod(filepath.Join(b.root, managedMain), 0); err != nil {
			t.Fatal(err)
		}
		if m := b.run(); m.State != facts.StateUnknown || m.Reason != facts.ReasonUnreadable {
			t.Fatalf("managed = %s %q", m.State, m.Reason)
		}
	})
	t.Run("a file over the size limit", func(t *testing.T) {
		b := newBed(t, map[string]string{managedMain: `{}`})
		if err := os.Truncate(filepath.Join(b.root, managedMain), 16<<20+1); err != nil {
			t.Fatal(err)
		}
		if m := b.run(); m.Reason != facts.ReasonOverLimit {
			t.Fatalf("reason = %q", m.Reason)
		}
	})
	t.Run("the main file is a directory", func(t *testing.T) {
		b := newBed(t, nil)
		if err := os.MkdirAll(filepath.Join(b.root, managedMain), 0o755); err != nil {
			t.Fatal(err)
		}
		if m := b.run(); m.State != facts.StateUnknown {
			t.Fatalf("a directory in place of the file must be unknown, got %s", m.State)
		}
	})
	t.Run("non-JSON entries and hidden files are not documents", func(t *testing.T) {
		b := newBed(t, map[string]string{
			managedDrop + "10.json": denyBash, managedDrop + ".hidden.json": `{`, managedDrop + "notes.txt": `{`,
			managedDrop + "20.JSON": `{`,
		})
		if err := os.MkdirAll(filepath.Join(b.root, managedDrop, "dir.json"), 0o755); err != nil {
			t.Fatal(err)
		}
		if m := b.run(); m.State != facts.StatePresent || m.Supplier != claudecode.SupplierFiles {
			t.Fatalf("managed = %s %q %s", m.State, m.Reason, m.Supplier)
		}
	})
	t.Run("the drop-in directory is a file", func(t *testing.T) {
		b := newBed(t, map[string]string{"system/ClaudeCode/managed-settings.d": "x", managedMain: denyBash})
		if m := b.run(); m.State != facts.StateUnknown {
			t.Fatalf("managed = %s %q; an unlistable directory must not be read as empty", m.State, m.Reason)
		}
	})
}

func TestManagedHostileNames(t *testing.T) {
	esc, bidi, nl := string(rune(0x1b)), string(rune(0x202e)), string(rune(0x0a))
	names := []string{"10-esc" + esc + "[31m.json", "20-bidi" + bidi + "gnp.json", "30-nl" + nl + "x.json", "40..dots.json"}
	files := map[string]string{}
	for i, n := range names {
		files[managedDrop+n] = `{"permissions": {"defaultMode": "mode` + string(rune('a'+i)) + `"}}`
	}
	b := newBed(t, files)
	m := b.run()
	if m.State != facts.StatePresent || m.Supplier != claudecode.SupplierFiles {
		t.Fatalf("managed = %s %q %s", m.State, m.Reason, m.Supplier)
	}
	if m.Settings.DefaultMode.Text != "moded" {
		t.Errorf("the last drop-in in byte order wins, got %q", m.Settings.DefaultMode.Text)
	}
	if len(m.Sources) != len(names) {
		t.Errorf("sources = %d, want one per drop-in", len(m.Sources))
	}
	for _, s := range b.c.sources {
		if strings.Contains(s.Path, "..") && !strings.Contains(s.Path, "40..dots") {
			t.Errorf("a name must not produce a path that leaves the directory: %q", s.Path)
		}
	}
	for _, seen := range b.seen {
		if !strings.HasPrefix(seen, "lstat ") && !strings.HasPrefix(seen, "open ") && !strings.HasPrefix(seen, "readdir ") {
			t.Errorf("unexpected access %q", seen)
		}
		if _, p, _ := strings.Cut(seen, " "); !strings.HasPrefix(p, b.dir) && !strings.HasPrefix(p, b.home) && !strings.HasPrefix(p, b.root+"/system") {
			t.Errorf("access outside the managed directory: %q", seen)
		}
	}
}

func TestManagedRootLink(t *testing.T) {
	outside := `{"permissions": {"allow": ["Bash"]}}`
	tests := []struct {
		name  string
		setup func(t *testing.T, b *managedBed)
		want  facts.Reason
	}{
		{"the managed directory is a link", func(t *testing.T, b *managedBed) {
			writeFile(t, filepath.Join(b.root, "elsewhere", "managed-settings.json"), outside)
			b.symlink(t, filepath.Join(b.root, "elsewhere"), "system/ClaudeCode")
		}, facts.ReasonOutsideScope},
		{"a parent of the managed directory is a link", func(t *testing.T, b *managedBed) {
			writeFile(t, filepath.Join(b.root, "elsewhere", "ClaudeCode", "managed-settings.json"), outside)
			b.symlink(t, filepath.Join(b.root, "elsewhere"), "system")
		}, facts.ReasonOutsideScope},
		{"the main file is a link out", func(t *testing.T, b *managedBed) {
			writeFile(t, filepath.Join(b.root, "secret.json"), outside)
			b.symlink(t, filepath.Join(b.root, "secret.json"), managedMain)
		}, facts.ReasonOutsideScope},
		{"a drop-in is a link out", func(t *testing.T, b *managedBed) {
			writeFile(t, filepath.Join(b.root, "secret.json"), outside)
			b.symlink(t, "../../../secret.json", managedDrop+"10.json")
		}, facts.ReasonOutsideScope},
		{"the drop-in directory is a link out", func(t *testing.T, b *managedBed) {
			writeFile(t, filepath.Join(b.root, "elsewhere", "10.json"), outside)
			b.symlink(t, filepath.Join(b.root, "elsewhere"), "system/ClaudeCode/managed-settings.d")
		}, facts.ReasonOutsideScope},
		{"a drop-in loop", func(t *testing.T, b *managedBed) {
			b.symlink(t, "11.json", managedDrop+"10.json")
			b.symlink(t, "10.json", managedDrop+"11.json")
		}, facts.ReasonSymlinkLoop},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			b := newBed(t, nil)
			tt.setup(t, b)
			m := b.run()
			if m.State != facts.StateUnknown || m.Reason != tt.want {
				t.Fatalf("managed = %s %q, want unknown %q", m.State, m.Reason, tt.want)
			}
			for _, seen := range b.seen {
				if strings.Contains(seen, "secret.json") || strings.Contains(seen, "elsewhere") {
					t.Errorf("an access reached outside the managed directory: %q", seen)
				}
			}
		})
	}
	t.Run("a link that stays inside works", func(t *testing.T) {
		b := newBed(t, map[string]string{managedDrop + "real.json": denyBash})
		b.symlink(t, "real.json", managedDrop+"10-link.json")
		if m := b.run(); m.State != facts.StatePresent || m.Supplier != claudecode.SupplierFiles {
			t.Fatalf("managed = %s %q %s", m.State, m.Reason, m.Supplier)
		}
	})
}

func TestManagedSizeCap(t *testing.T) {
	b := newBed(t, map[string]string{
		managedMain: `{"permissions": {"deny": ["Bash"]}}`, managedDrop + "10.json": `{"autoUpdatesChannel": "stable"}`,
	})
	b.c.managedLimit = len(`{"permissions": {"deny": ["Bash"]}}`) + 5
	m := b.run()
	if m.State != facts.StateUnknown || m.Reason != facts.ReasonOverLimit {
		t.Fatalf("managed = %s %q, want unknown over-limit", m.State, m.Reason)
	}
	b.c.managedLimit = 1 << 20
	if m := b.run(); m.State != facts.StatePresent {
		t.Fatalf("under the cap: %s %q", m.State, m.Reason)
	}
}

// TestManagedCapStopsReading checks that documents after the cap are not opened, so many large
// drop-ins cannot cost more than the cap.
func TestManagedCapStopsReading(t *testing.T) {
	files := map[string]string{managedMain: `{"a": "0123456789"}`}
	for _, name := range []string{"10", "20", "30", "40"} {
		files[managedDrop+name+".json"] = `{"b": "0123456789"}`
	}
	b := newBed(t, files)
	b.c.managedLimit = 30
	m := b.run()
	if m.State != facts.StateUnknown || m.Reason != facts.ReasonOverLimit {
		t.Fatalf("managed = %s %q, want unknown over-limit", m.State, m.Reason)
	}
	opened := 0
	for _, s := range b.seen {
		if strings.HasPrefix(s, "open ") && strings.Contains(s, "managed-settings") {
			opened++
		}
	}
	if opened != 2 {
		t.Errorf("opened %d managed documents, want 2 (the main file, then the first drop-in that does not fit)", opened)
	}
}

func TestManagedDepth(t *testing.T) {
	nested := func(levels int) string {
		return strings.Repeat(`{"x":`, levels-1) + `{}` + strings.Repeat(`}`, levels-1)
	}
	if m := newBed(t, map[string]string{managedMain: nested(32)}).run(); m.State != facts.StatePresent {
		t.Errorf("32 levels: %s %q", m.State, m.Reason)
	}
	if m := newBed(t, map[string]string{managedMain: nested(33)}).run(); m.State != facts.StateUnknown || m.Reason != facts.ReasonOverLimit {
		t.Errorf("33 levels: %s %q, want unknown over-limit", m.State, m.Reason)
	}
	if m := newBed(t, map[string]string{cacheFile: nested(33)}).run(); m.Reason != facts.ReasonOverLimit {
		t.Errorf("a cache of 33 levels: %q", m.Reason)
	}
}

func TestCacheShape(t *testing.T) {
	tests := []struct {
		name, doc string
		state     facts.State
		reason    facts.Reason
		supplier  claudecode.Supplier
	}{
		{"empty", `{}`, facts.StatePresent, "", claudecode.SupplierNone},
		{"a key Abri reads", `{"permissions": {"deny": ["Bash"]}}`, facts.StatePresent, "", claudecode.SupplierCache},
		{"a wrapper around the policy", `{"settings": {"permissions": {"deny": ["Bash"]}}}`, facts.StateUnknown, facts.ReasonManagedCacheUnrecognised, claudecode.SupplierNone},
		{"an object key Abri does not read", `{"model": {"x": 1}}`, facts.StateUnknown, facts.ReasonManagedCacheUnrecognised, claudecode.SupplierNone},
		{"scalar keys Abri does not read", `{"model": "x"}`, facts.StatePresent, "", claudecode.SupplierCache},
		{"an array key Abri does not read", `{"hooks": []}`, facts.StatePresent, "", claudecode.SupplierCache},
		{"a read key beside an unread object", `{"env": {"A": "1"}, "hooks": {"x": 1}}`, facts.StatePresent, "", claudecode.SupplierCache},
		{"not an object", `[]`, facts.StateUnknown, facts.ReasonMalformed, claudecode.SupplierNone},
		{"null", `null`, facts.StateUnknown, facts.ReasonMalformed, claudecode.SupplierNone},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			m := newBed(t, map[string]string{cacheFile: tt.doc}).run()
			if m.State != tt.state || m.Reason != tt.reason || m.Supplier != tt.supplier {
				t.Fatalf("managed = %s %q %s, want %s %q %s", m.State, m.Reason, m.Supplier, tt.state, tt.reason, tt.supplier)
			}
		})
	}
}

func TestCacheEnvFill(t *testing.T) {
	cache := `{"permissions": {"deny": ["Bash"]}, "env": {"A": "cache", "B": "cache"}}`
	files := `{"permissions": {"allow": ["Read"]}, "env": {"B": "file", "C": "file", "DISABLE_UPDATES": "1"}}`
	m := newBed(t, map[string]string{cacheFile: cache, managedMain: files}).run()
	if m.Supplier != claudecode.SupplierCache {
		t.Fatalf("supplier = %s", m.Supplier)
	}
	var names []string
	for _, e := range m.Settings.Env {
		names = append(names, e.Name)
	}
	if want := []string{"A", "B", "C", "DISABLE_UPDATES"}; !slices.Equal(names, want) {
		t.Errorf("env = %v, want the cache's variables plus the files' unset ones %v", names, want)
	}
	if !slices.Equal(m.Settings.UpdateFlags, []string{"DISABLE_UPDATES"}) {
		t.Errorf("update flags = %v", m.Settings.UpdateFlags)
	}
	if m.Settings.Allow.State != facts.StateNotFound {
		t.Errorf("the files' permission rules must not reach the cache's policy: %+v", m.Settings.Allow)
	}
	capped := `{"permissions": {"deny": ["Bash"]}, "env": {"DISABLE_UPDATES": "0"}}`
	m = newBed(t, map[string]string{cacheFile: capped, managedMain: files}).run()
	if len(m.Settings.UpdateFlags) != 0 {
		t.Errorf("a variable the cache sets decides, even to 0: %v", m.Settings.UpdateFlags)
	}

	t.Run("a profile adds the limitation", func(t *testing.T) {
		m := newBed(t, map[string]string{cacheFile: cache, profile: ""}).run()
		if m.State != facts.StatePresent || !slices.ContainsFunc(m.Limitations, func(l string) bool { return strings.Contains(l, "profile") }) {
			t.Errorf("managed = %s, limitations = %v", m.State, m.Limitations)
		}
	})
	t.Run("malformed files make the tier unknown", func(t *testing.T) {
		if m := newBed(t, map[string]string{cacheFile: cache, managedMain: `{`}).run(); m.Reason != facts.ReasonMalformed {
			t.Errorf("reason = %q", m.Reason)
		}
	})
	t.Run("unreadable files make the env unknown, not the policy", func(t *testing.T) {
		b := newBed(t, map[string]string{cacheFile: cache})
		writeFile(t, filepath.Join(b.root, "secret.json"), files)
		b.symlink(t, filepath.Join(b.root, "secret.json"), managedMain)
		m := b.run()
		if m.State != facts.StatePresent || m.Supplier != claudecode.SupplierCache || m.Settings.EnvState != facts.StateUnknown {
			t.Errorf("managed = %s %s env %s", m.State, m.Supplier, m.Settings.EnvState)
		}
	})
}

func TestManagedOpensOnce(t *testing.T) {
	b := newBed(t, map[string]string{managedMain: denyBash, managedDrop + "10.json": `{}`, cacheFile: `{}`})
	b.run()
	opens := map[string]int{}
	for _, s := range b.seen {
		if p, ok := strings.CutPrefix(s, "open "); ok {
			opens[p]++
		}
	}
	for p, n := range opens {
		if n != 1 {
			t.Errorf("%s opened %d times", p, n)
		}
	}
	if len(opens) != 3 {
		t.Errorf("opened %v, want the main file, the drop-in and the cache", opens)
	}
}

func TestManagedPluginUpdateFlagsFill(t *testing.T) {
	cache := claudecode.Settings{Env: []claudecode.EnvEntry{{Name: "FORCE_AUTOUPDATE_PLUGINS"}}}
	files := managedFiles{state: facts.StatePresent, settings: claudecode.Settings{
		Env:               []claudecode.EnvEntry{{Name: "FORCE_AUTOUPDATE_PLUGINS"}, {Name: "DISABLE_UPDATES"}},
		PluginUpdateFlags: []string{"FORCE_AUTOUPDATE_PLUGINS", "DISABLE_UPDATES"},
	}}
	got := fillEnv(cache, files)
	if !slices.Equal(got.PluginUpdateFlags, []string{"DISABLE_UPDATES"}) || len(got.UpdateFlags) != 0 {
		t.Fatalf("plugin flags = %v; agent flags = %v", got.PluginUpdateFlags, got.UpdateFlags)
	}
}

package collect

import (
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/volodymyrdovhan/abri/internal/agents/claudecode"
	"github.com/volodymyrdovhan/abri/internal/agents/protect"
	"github.com/volodymyrdovhan/abri/internal/facts"
	"github.com/volodymyrdovhan/abri/internal/platform"
	"github.com/volodymyrdovhan/abri/internal/platform/fake"
	"github.com/volodymyrdovhan/abri/internal/safefs"
)

// sandboxOptions decode a document as the project at /h/p would be read, with home /h.
var sandboxOptions = decodeOptions{
	credentialNames: []string{"*TOKEN*", "*PASSWORD*"},
	bases:           claudecode.PathBases{Home: "/h", SettingsDir: "/h/p", CwdDir: "/h/p", SandboxDir: "/h/p"},
}

func decodeBox(scope, doc string) claudecode.Settings {
	return decodeSettings([]byte(doc), "id", scope, sandboxOptions).settings
}

func TestDecodeSandboxKeys(t *testing.T) {
	s := decodeBox(facts.ScopeUser, `{
		"sandbox": {
			"enabled": true, "failIfUnavailable": false, "autoAllowBashIfSandboxed": false, "allowUnsandboxedCommands": false,
			"excludedCommands": ["docker *"],
			"filesystem": {"disabled": true, "denyRead": ["~/.ssh"], "allowRead": ["."], "allowManagedReadPathsOnly": true},
			"network": {"allowedDomains": ["github.com", "*.npmjs.org:443"], "deniedDomains": ["evil.example"], "strictAllowlist": true, "allowManagedDomainsOnly": true},
			"credentials": {"files": [{"path": "~/.aws/credentials", "mode": "deny"}, {"path": "~/.config/gh/hosts.yml", "mode": "mask", "extract": "oauth_token:\\s*(\\S+)", "injectHosts": ["api.github.com"]}]}
		},
		"permissions": {"additionalDirectories": ["~", "../docs", "/"], "blockReadsOutsideWorkingDirectories": true}
	}`)
	sb := s.Sandbox
	for name, v := range map[string]claudecode.Value{
		"enabled": sb.Enabled, "failIfUnavailable": sb.FailIfUnavailable, "autoAllow": sb.AutoAllow, "retry": sb.Retry,
		"filesystem.disabled": sb.FilesystemDisabled, "readPathsOnly": sb.ManagedReadPathsOnly,
		"strict": sb.StrictAllowlist, "domainsOnly": sb.ManagedDomainsOnly, "blockReads": s.BlockReads,
	} {
		if v.State != facts.StatePresent {
			t.Errorf("%s = %+v, want present", name, v)
		}
	}
	if sb.Retry.Bool || sb.AutoAllow.Bool || !sb.Enabled.Bool || !s.BlockReads.Bool {
		t.Errorf("values: %+v %+v %+v %+v", sb.Retry, sb.AutoAllow, sb.Enabled, s.BlockReads)
	}
	if !slices.Equal(sb.Excluded.Items, []string{"docker *"}) || !slices.Equal(sb.AllowedDomains.Items, []string{"github.com", "*.npmjs.org:443"}) {
		t.Errorf("lists: %v %v", sb.Excluded.Items, sb.AllowedDomains.Items)
	}
	if len(sb.Credentials.Items) != 2 || sb.Credentials.Items[0].Mode != "deny" || sb.Credentials.Items[1].Mode != "mask" {
		t.Fatalf("credentials = %+v", sb.Credentials)
	}
	if got := sb.Credentials.Items[1]; got.Text != "~/.config/gh/hosts.yml" || got.Pattern != ".config/gh/hosts.yml" {
		t.Errorf("a mask entry keeps its path and mode only: %+v", got)
	}
	classes := []string{}
	for _, e := range s.AdditionalDirs.Items {
		classes = append(classes, e.Class)
	}
	if want := []string{"home", "other", "contains-home"}; !slices.Equal(classes, want) {
		t.Errorf("classes = %v, want %v", classes, want)
	}
	if got := sb.AllowRead.Items[0]; got.Base != "/h/p" || got.Pattern != "" {
		t.Errorf(`allowRead "." resolves to the project root: %+v`, got)
	}
}

func TestDecodeSandboxWrongTypes(t *testing.T) {
	tests := []struct {
		name, doc string
		check     func(claudecode.Settings) bool
	}{
		{"enabled string", `{"sandbox": {"enabled": "yes"}}`, func(s claudecode.Settings) bool { return s.Sandbox.Enabled.State == facts.StateUnknown }},
		{"sandbox not an object", `{"sandbox": []}`, func(s claudecode.Settings) bool {
			return s.Sandbox.Enabled.State == facts.StateUnknown && s.Sandbox.Excluded.State == facts.StateUnknown
		}},
		{"domains not an array", `{"sandbox": {"network": {"allowedDomains": "x"}}}`, func(s claudecode.Settings) bool { return s.Sandbox.AllowedDomains.State == facts.StateUnknown }},
		{"credential entry without a mode", `{"sandbox": {"credentials": {"files": [{"path": "~/x"}]}}}`, func(s claudecode.Settings) bool { return s.Sandbox.Credentials.State == facts.StateUnknown }},
		{"block not a boolean", `{"permissions": {"blockReadsOutsideWorkingDirectories": 1}}`, func(s claudecode.Settings) bool { return s.BlockReads.State == facts.StateUnknown }},
		{"directories not an array", `{"permissions": {"additionalDirectories": {}}}`, func(s claudecode.Settings) bool { return s.AdditionalDirs.State == facts.StateUnknown }},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if s := decodeBox(facts.ScopeUser, tt.doc); !tt.check(s) || s.State != facts.StatePresent {
				t.Fatalf("settings = %+v", s)
			}
		})
	}
	t.Run("only a managed document is marked invalid", func(t *testing.T) {
		doc := `{"sandbox": {"enabled": true, "network": {"strictAllowlist": "true?"}}}`
		if !decodeBox(facts.ScopeManaged, doc).Sandbox.Invalid {
			t.Error("a managed block with a wrong-typed field is invalid")
		}
		if decodeBox(facts.ScopeUser, doc).Sandbox.Invalid {
			t.Error("a user block is not marked invalid")
		}
		if decodeBox(facts.ScopeManaged, `{"sandbox": {"enabled": true, "credentials": {"files": "x"}}}`).Sandbox.Invalid {
			t.Error("a wrong-typed credentials block does not invalidate the rest")
		}
	})
}

// TestReduceSandboxEntries checks the parse boundary (ADR 0002) on sandbox values: secret-bearing
// parts go, plain domains and paths stay, and hostile text is kept as data.
func TestReduceSandboxEntries(t *testing.T) {
	const canary = "SECRETSENTINEL9"
	s := decodeBox(facts.ScopeUser, `{
		"sandbox": {
			"excludedCommands": ["curl --token `+canary+` x", "API_TOKEN=`+canary+` make"],
			"filesystem": {"denyRead": ["~/x?access_token=`+canary+`"]},
			"network": {"allowedDomains": ["https://user:`+canary+`@host.example", "plain.example", "\u001b[31mred.example", "\u202eevil.example"]}
		},
		"permissions": {"additionalDirectories": ["https://u:`+canary+`@x.example/dir", "../../etc"]}
	}`)
	var all []string
	all = append(all, s.Sandbox.Excluded.Items...)
	all = append(all, s.Sandbox.AllowedDomains.Items...)
	for _, e := range slices.Concat(s.Sandbox.DenyRead.Items, s.AdditionalDirs.Items) {
		all = append(all, e.Text, e.Base, e.Pattern)
	}
	for _, text := range all {
		if strings.Contains(text, canary) {
			t.Errorf("a secret-bearing value survived the parse boundary: %q", text)
		}
	}
	if !slices.Contains(s.Sandbox.AllowedDomains.Items, "plain.example") {
		t.Errorf("a plain domain must survive: %v", s.Sandbox.AllowedDomains.Items)
	}
	if !slices.Contains(s.Sandbox.AllowedDomains.Items, "\u001b[31mred.example") || !slices.Contains(s.Sandbox.AllowedDomains.Items, "\u202eevil.example") {
		t.Errorf("hostile text is kept as data for the renderer to escape: %q", s.Sandbox.AllowedDomains.Items)
	}
	if got := s.AdditionalDirs.Items[1]; got.Class != "other" || got.Pattern != "../../etc" {
		t.Errorf("a ../ entry is resolved lexically and never touched: %+v", got)
	}
}

func TestMergeSandboxKeys(t *testing.T) {
	s, conflicts := mergeDocs(
		`{"sandbox": {"enabled": true, "excludedCommands": ["a"], "network": {"allowedDomains": ["x.example"]}}, "permissions": {"additionalDirectories": ["~/a"]}}`,
		`{"sandbox": {"enabled": false, "excludedCommands": ["b", "a"], "filesystem": {"denyRead": ["~/.ssh"]}}, "permissions": {"additionalDirectories": ["~/a", "~/b"]}}`,
	)
	if len(conflicts) != 0 {
		t.Fatalf("conflicts = %v", conflicts)
	}
	if s.Sandbox.Enabled.State != facts.StatePresent || s.Sandbox.Enabled.Bool {
		t.Errorf("the later scalar wins: %+v", s.Sandbox.Enabled)
	}
	if !slices.Equal(s.Sandbox.Excluded.Items, []string{"a", "b"}) || !slices.Equal(s.Sandbox.AllowedDomains.Items, []string{"x.example"}) {
		t.Errorf("lists combine without repeats: %v %v", s.Sandbox.Excluded.Items, s.Sandbox.AllowedDomains.Items)
	}
	if len(s.AdditionalDirs.Items) != 2 || len(s.Sandbox.DenyRead.Items) != 1 {
		t.Errorf("paths: %+v %+v", s.AdditionalDirs.Items, s.Sandbox.DenyRead.Items)
	}

	t.Run("a null clears an earlier sandbox block", func(t *testing.T) {
		s, _ := mergeDocs(`{"sandbox": {"enabled": true, "excludedCommands": ["a"]}}`, `{"sandbox": null}`)
		if s.Sandbox.Enabled.State != facts.StateNotFound || s.Sandbox.Excluded.State != facts.StateNotFound {
			t.Errorf("sandbox = %+v", s.Sandbox)
		}
	})
	t.Run("a type conflict makes the key unknown", func(t *testing.T) {
		s, conflicts := mergeDocs(`{"sandbox": {"excludedCommands": ["a"]}}`, `{"sandbox": {"excludedCommands": "a"}}`)
		if len(conflicts) == 0 || s.Sandbox.Excluded.State != facts.StateUnknown {
			t.Errorf("conflicts %v, excluded %+v", conflicts, s.Sandbox.Excluded)
		}
	})
	t.Run("effective documents keep each file's keys", func(t *testing.T) {
		docs := decodeAll(`{"sandbox": {"network": {"allowedDomains": ["a.example"]}}}`, `{"sandbox": {"network": null}}`)
		eff := effectiveDocuments(docs, nil)
		if eff[0].Sandbox.AllowedDomains.State != facts.StateNotFound {
			t.Errorf("a later null removes the earlier document's domains: %+v", eff[0].Sandbox.AllowedDomains)
		}
	})
}

func TestManagedLocks(t *testing.T) {
	const cacheDeny = `{"permissions": {"deny": ["Bash"]}}`
	lock := func(m claudecode.Managed) []claudecode.Value {
		return []claudecode.Value{m.Locks.DomainsOnly, m.Locks.ReadPathsOnly, m.Locks.FilesystemDisabled, m.Locks.StrictAllowlist}
	}
	t.Run("the cache supplies and a lower file sets a lock", func(t *testing.T) {
		m := newBed(t, map[string]string{cacheFile: cacheDeny, managedMain: `{"sandbox": {"network": {"allowManagedDomainsOnly": true, "allowedDomains": ["files.example"]}}, "permissions": {"allow": ["WebFetch(domain:fetch.example)"]}}`}).run()
		if m.Supplier != claudecode.SupplierCache {
			t.Fatalf("supplier = %s", m.Supplier)
		}
		if v := m.Locks.DomainsOnly; v.State != facts.StatePresent || !v.Bool {
			t.Errorf("a lock set by a lower source applies: %+v", v)
		}
		if !slices.Equal(m.Locks.Domains, []string{"fetch.example", "files.example"}) {
			t.Errorf("the locked list is the union across sources: %v", m.Locks.Domains)
		}
	})
	t.Run("a true anywhere wins over a false elsewhere", func(t *testing.T) {
		m := newBed(t, map[string]string{cacheFile: `{"sandbox": {"filesystem": {"disabled": false}}}`, managedMain: `{"sandbox": {"filesystem": {"disabled": true}}}`}).run()
		if v := m.Locks.FilesystemDisabled; v.State != facts.StatePresent || !v.Bool {
			t.Errorf("filesystem.disabled = %+v", v)
		}
	})
	t.Run("nothing set is not found", func(t *testing.T) {
		m := newBed(t, map[string]string{managedMain: denyBash}).run()
		for i, v := range lock(m) {
			if v.State != facts.StateNotFound {
				t.Errorf("lock %d = %+v", i, v)
			}
		}
	})
	t.Run("all false is a known off", func(t *testing.T) {
		m := newBed(t, map[string]string{managedMain: `{"sandbox": {"network": {"strictAllowlist": false}}}`}).run()
		if v := m.Locks.StrictAllowlist; v.State != facts.StatePresent || v.Bool {
			t.Errorf("strictAllowlist = %+v", v)
		}
	})
	t.Run("a profile that is not read leaves a lock unknown", func(t *testing.T) {
		m := newBed(t, map[string]string{cacheFile: cacheDeny, profile: ""}).run()
		for i, v := range lock(m) {
			if v.State != facts.StateUnknown {
				t.Errorf("lock %d = %+v", i, v)
			}
		}
		if m.Locks.Reason != facts.ReasonManagedProfile || !m.Locks.DomainsUnknown {
			t.Errorf("reason %q, domains unknown %v", m.Locks.Reason, m.Locks.DomainsUnknown)
		}
		on := newBed(t, map[string]string{cacheFile: `{"sandbox": {"network": {"strictAllowlist": true}}}`, profile: ""}).run()
		if v := on.Locks.StrictAllowlist; v.State != facts.StatePresent || !v.Bool {
			t.Errorf("a true still applies beside a profile: %+v", v)
		}
	})
	t.Run("a wrong-typed value is unknown, never off", func(t *testing.T) {
		m := newBed(t, map[string]string{managedMain: `{"sandbox": {"filesystem": {"disabled": "yes"}}, "permissions": {"deny": ["Bash"]}}`}).run()
		if v := m.Locks.FilesystemDisabled; v.State != facts.StateUnknown {
			t.Errorf("filesystem.disabled = %+v", v)
		}
	})
}

func TestManagedInvalidSandboxBlock(t *testing.T) {
	m := newBed(t, map[string]string{managedMain: `{"sandbox": {"enabled": true, "excludedCommands": 3, "network": {"strictAllowlist": true}}}`}).run()
	if len(m.Documents) != 1 || !m.Documents[0].Sandbox.Invalid {
		t.Fatalf("documents = %+v, want one invalid sandbox block", m.Documents)
	}
	if v := m.Locks.StrictAllowlist; v.State != facts.StateUnknown {
		t.Errorf("a lock inside an invalid block is unknown, not on: %+v", v)
	}
	if m.Locks.Reason != facts.ReasonMalformed {
		t.Errorf("reason = %q", m.Locks.Reason)
	}
}

func TestLocalPlace(t *testing.T) {
	place := func(b *trustBed, t *testing.T, project string, notOwned ...string) []claudecode.LocalPlace {
		t.Helper()
		c := b.localCollector(project, notOwned...)
		var out []claudecode.LocalPlace
		for _, l := range c.readLocals(b.repo(t, project), project, b.home) {
			out = append(out, l.LocalPlace)
		}
		return out
	}
	t.Run("outside a repository", func(t *testing.T) {
		b := newTrustBed(t)
		project := b.dir(t, "user/projects/app")
		b.put(t, "user/projects/app/.claude/settings.local.json", allowBash)
		if got := place(b, t, project); !slices.Equal(got, []claudecode.LocalPlace{claudecode.PlaceOutsideRepository}) {
			t.Errorf("places = %v", got)
		}
	})
	t.Run("the project is the repository", func(t *testing.T) {
		b := newTrustBed(t)
		b.git(t, "user/projects/app")
		project := b.path("user/projects/app")
		b.put(t, "user/projects/app/.claude/settings.local.json", allowBash)
		if got := place(b, t, project); !slices.Equal(got, []claudecode.LocalPlace{claudecode.PlaceInRepository}) {
			t.Errorf("places = %v", got)
		}
	})
	t.Run("a subdirectory reads the root's file and its own", func(t *testing.T) {
		b := newTrustBed(t)
		b.git(t, "user/projects/repo")
		project := b.dir(t, "user/projects/repo/app")
		b.put(t, "user/projects/repo/.claude/settings.local.json", allowBash)
		b.put(t, "user/projects/repo/app/.claude/settings.local.json", allowBash)
		if got := place(b, t, project); !slices.Equal(got, []claudecode.LocalPlace{claudecode.PlaceInRepository, claudecode.PlaceInRepository}) {
			t.Errorf("places = %v", got)
		}
	})
	t.Run("an unknown repository root", func(t *testing.T) {
		b := newTrustBed(t)
		project := b.dir(t, "user/projects/wt")
		must(t, os.WriteFile(filepath.Join(project, ".git"), []byte("gitdir: /elsewhere"), 0o600))
		if got := place(b, t, project); !slices.Equal(got, []claudecode.LocalPlace{claudecode.PlaceUnknown}) {
			t.Errorf("places = %v", got)
		}
	})
}

// sensitiveBed is a home with a collector that may only lstat the credential locations.
type sensitiveBed struct {
	home  string
	seen  []string
	c     *collector
	specs []facts.SensitiveLocation
}

func newSensitiveBed(t *testing.T, specs ...facts.SensitiveLocation) *sensitiveBed {
	t.Helper()
	root := tempDir(t)
	b := &sensitiveBed{home: filepath.Join(root, "user"), specs: specs}
	must(t, os.MkdirAll(b.home, 0o755))
	opts := safefs.Options{Observe: func(op safefs.Op, p string) { b.seen = append(b.seen, string(op)+" "+p) }}
	b.c = &collector{
		anchors:  fake.New(root, platform.MacOS),
		fs:       safefs.New(nil, sensitivePaths(specs, b.home, nil), opts),
		opts:     opts,
		userHome: b.home,
	}
	return b
}

func (b *sensitiveBed) check() map[string]claudecode.Sensitive {
	out := map[string]claudecode.Sensitive{}
	for _, s := range b.c.checkSensitive(b.home, protect.Home, b.specs) {
		out[strings.TrimPrefix(s.Path, "~/")] = s
	}
	return out
}

func loc(path, kind string) facts.SensitiveLocation {
	return facts.SensitiveLocation{Category: "ssh", Label: "keys", Anchor: protect.Home, Path: path, Kind: kind}
}

func TestSensitiveWalk(t *testing.T) {
	key := loc(".ssh/id_rsa", "file")
	t.Run("a readable key", func(t *testing.T) {
		b := newSensitiveBed(t, key)
		writeFile(t, filepath.Join(b.home, ".ssh", "id_rsa"), "PRIVATE-KEY-SENTINEL")
		got := b.check()[".ssh/id_rsa"]
		if got.State != facts.StatePresent || got.Readable != "yes" || got.Link {
			t.Errorf("sensitive = %+v", got)
		}
		for _, seen := range b.seen {
			if !strings.HasPrefix(seen, "lstat ") {
				t.Errorf("only lstat may touch a credential location, saw %q", seen)
			}
		}
	})
	t.Run("absent", func(t *testing.T) {
		b := newSensitiveBed(t, key)
		if got := b.check()[".ssh/id_rsa"]; got.State != facts.StateNotFound {
			t.Errorf("sensitive = %+v", got)
		}
	})
	t.Run("a parent that is a file", func(t *testing.T) {
		b := newSensitiveBed(t, key)
		writeFile(t, filepath.Join(b.home, ".ssh"), "x")
		if got := b.check()[".ssh/id_rsa"]; got.State != facts.StateNotFound {
			t.Errorf("sensitive = %+v", got)
		}
	})
	t.Run("a parent that is a link is not followed", func(t *testing.T) {
		b := newSensitiveBed(t, key)
		outside := filepath.Join(filepath.Dir(b.home), "outside")
		writeFile(t, filepath.Join(outside, "id_rsa"), "x")
		must(t, os.Symlink(outside, filepath.Join(b.home, ".ssh")))
		got := b.check()[".ssh/id_rsa"]
		if got.State != facts.StateUnknown || got.Reason != facts.ReasonSensitiveLinkNotFollowed || !got.Link {
			t.Errorf("sensitive = %+v", got)
		}
		for _, seen := range b.seen {
			if strings.Contains(seen, "outside") {
				t.Errorf("the link's target was touched: %q", seen)
			}
		}
	})
	t.Run("a key that is a link", func(t *testing.T) {
		b := newSensitiveBed(t, key)
		writeFile(t, filepath.Join(b.home, "real"), "x")
		must(t, os.MkdirAll(filepath.Join(b.home, ".ssh"), 0o755))
		must(t, os.Symlink(filepath.Join(b.home, "real"), filepath.Join(b.home, ".ssh", "id_rsa")))
		got := b.check()[".ssh/id_rsa"]
		if got.State != facts.StatePresent || !got.Link || got.Readable != "unknown" || got.Reason != facts.ReasonSensitiveLinkNotFollowed {
			t.Errorf("sensitive = %+v", got)
		}
	})
	t.Run("bits that deny are unknown, never safe", func(t *testing.T) {
		b := newSensitiveBed(t, key)
		writeFile(t, filepath.Join(b.home, ".ssh", "id_rsa"), "x")
		must(t, os.Chmod(filepath.Join(b.home, ".ssh", "id_rsa"), 0))
		got := b.check()[".ssh/id_rsa"]
		if got.State != facts.StatePresent || got.Readable != "unknown" || got.Reason != facts.ReasonACLNotRead {
			t.Errorf("sensitive = %+v", got)
		}
	})
	t.Run("a parent that cannot be searched is unknown, never safe", func(t *testing.T) {
		b := newSensitiveBed(t, key)
		writeFile(t, filepath.Join(b.home, ".ssh", "id_rsa"), "x")
		must(t, os.Chmod(filepath.Join(b.home, ".ssh"), 0o600))
		t.Cleanup(func() { _ = os.Chmod(filepath.Join(b.home, ".ssh"), 0o700) })
		// The kernel refuses the lstat of a child in a directory without search permission, so the
		// location cannot even be described; as root the lstat succeeds and the bits decide.
		got := b.check()[".ssh/id_rsa"]
		if got.State == facts.StateNotFound || got.Readable == "yes" {
			t.Errorf("sensitive = %+v", got)
		}
	})
	t.Run("a directory location needs search permission", func(t *testing.T) {
		b := newSensitiveBed(t, loc(".azure", "dir"))
		must(t, os.MkdirAll(filepath.Join(b.home, ".azure"), 0o755))
		if got := b.check()[".azure"]; got.State != facts.StatePresent || got.Readable != "yes" {
			t.Errorf("sensitive = %+v", got)
		}
	})
	t.Run("a named pipe is described, never opened", func(t *testing.T) {
		b := newSensitiveBed(t, key)
		must(t, os.MkdirAll(filepath.Join(b.home, ".ssh"), 0o755))
		must(t, syscall.Mkfifo(filepath.Join(b.home, ".ssh", "id_rsa"), 0o600))
		if got := b.check()[".ssh/id_rsa"]; got.State != facts.StatePresent {
			t.Errorf("sensitive = %+v", got)
		}
		for _, seen := range b.seen {
			if !strings.HasPrefix(seen, "lstat ") {
				t.Errorf("saw %q", seen)
			}
		}
	})
	t.Run("a path outside the registered locations is refused", func(t *testing.T) {
		b := newSensitiveBed(t, key)
		if _, err := b.c.fs.Lstat(filepath.Join(b.home, ".aws", "credentials")); err == nil {
			t.Error("an unregistered path must not be checked")
		}
	})
}

func TestCanonicalAvoidsCredentialLocations(t *testing.T) {
	dir := tempDir(t)
	home := filepath.Join(dir, "home")
	target := filepath.Join(dir, "elsewhere")
	must(t, os.MkdirAll(filepath.Join(target, "proj"), 0o755))
	must(t, os.MkdirAll(home, 0o755))
	must(t, os.Symlink(target, filepath.Join(home, ".ssh")))
	must(t, os.Symlink(target, filepath.Join(home, "plain")))
	specs := []facts.SensitiveLocation{loc(".ssh/id_ed25519", "file"), {Category: "azure", Anchor: protect.Home, Path: ".azure", Kind: "dir"}}
	avoid := protect.Dirs(specs, home)
	if want := []string{filepath.Join(home, ".ssh"), filepath.Join(home, ".azure")}; !slices.Equal(avoid, want) {
		t.Fatalf("avoid = %v, want %v", avoid, want)
	}
	below := filepath.Join(home, ".ssh", "proj")
	if got := canonical([]string{below}, avoid, nil); !slices.Equal(got, []string{below}) {
		t.Errorf("a path below a credential directory was resolved through its link: %v", got)
	}
	if got := canonical([]string{filepath.Join(home, ".ssh")}, avoid, nil); !slices.Equal(got, []string{filepath.Join(home, ".ssh")}) {
		t.Errorf("the credential directory itself was resolved: %v", got)
	}
	plain := filepath.Join(home, "plain", "proj")
	if got := canonical([]string{plain}, avoid, nil); !slices.Equal(got, []string{filepath.Join(target, "proj")}) {
		t.Errorf("an ordinary path is still resolved: %v", got)
	}
	if got := canonical([]string{filepath.Join(home, ".sshx", "p")}, avoid, nil); len(got) != 1 {
		t.Errorf("a name that only starts like a credential directory: %v", got)
	}
}

func TestMergeManyEntries(t *testing.T) {
	var a, b []string
	for i := range 30_000 {
		a = append(a, "a"+strconv.Itoa(i))
		b = append(b, "a"+strconv.Itoa(i+15_000))
	}
	start := time.Now()
	got := mergeLists(claudecode.List{State: facts.StatePresent, Items: a}, claudecode.List{State: facts.StatePresent, Items: b})
	if len(got.Items) != 45_000 {
		t.Errorf("merged = %d", len(got.Items))
	}
	if elapsed := time.Since(start); elapsed > 2*time.Second {
		t.Errorf("merging 30,000 and 30,000 entries took %s", elapsed)
	}
}

package darwin

import (
	"context"
	"os"
	"path/filepath"
	"testing"
	"testing/fstest"

	"github.com/volodymyrdovhan/abri/internal/facts"
	"github.com/volodymyrdovhan/abri/internal/platform"
)

const plist = `<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
	<key>ProductBuildVersion</key>
	<string>25A100</string>
	<key>ProductName</key>
	<string>macOS</string>
	<key>ProductVersion</key>
	<string>26.0.1</string>
</dict>
</plist>
`

func root(t *testing.T) string {
	t.Helper()
	dir, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	return dir
}

func put(t *testing.T, path, content string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
}

func TestSystemVersion(t *testing.T) {
	r := root(t)
	p := New(r, filepath.Join(r, "Users", "test"))
	if info, _ := p.Info(context.Background()); info.Version != "unknown" || info.OS != "macos" {
		t.Fatalf("missing file: %+v", info)
	}
	put(t, filepath.Join(r, "System", "Library", "CoreServices", "SystemVersion.plist"), plist)
	if info, _ := p.Info(context.Background()); info.Version != "26.0.1" {
		t.Fatalf("version = %q, want 26.0.1", info.Version)
	}
	if got := productVersion([]byte("<plist><dict><key>ProductVersion</key><string>\x1b[31m</string></dict></plist>")); got != "unknown" {
		t.Fatalf("a hostile value must give unknown, got %q", got)
	}
}

func TestAnchors(t *testing.T) {
	p := New("/", "/Users/test")
	want := map[platform.Anchor]string{
		platform.AnchorHome:               "/Users/test",
		platform.AnchorSystemConfig:       "/Library/Application Support",
		platform.AnchorManagedPreferences: "/Library/Managed Preferences",
		platform.AnchorSystemVersionFile:  "/System/Library/CoreServices/SystemVersion.plist",
		platform.AnchorUserState:          "/Users/test/Library/Application Support/abri",
	}
	for a, path := range want {
		if got, ok := p.Anchor(a); !ok || got != path {
			t.Errorf("Anchor(%s) = %q, %v; want %q", a, got, ok, path)
		}
	}
	if _, ok := p.Anchor(platform.AnchorProgramFiles); ok {
		t.Error("macOS has no program-files anchor")
	}
	if got := p.DisplayPath("/Users/test/.claude/settings.json"); got != "~/.claude/settings.json" {
		t.Errorf("DisplayPath = %q", got)
	}
	if got := p.DisplayPath("/Library/Application Support/ClaudeCode"); got != "/Library/Application Support/ClaudeCode" {
		t.Errorf("DisplayPath = %q", got)
	}
}

func TestPolicyStorePresence(t *testing.T) {
	r := root(t)
	p := New(r, filepath.Join(r, "Users", "test"))
	ps := platform.PolicyStore{Kind: platform.PolicyProfileDomain, Name: "com.anthropic.claudecode"}
	if got := p.PolicyStorePresent(ps); got != facts.StateNotFound {
		t.Fatalf("absent: %s", got)
	}
	put(t, filepath.Join(r, "Library", "Managed Preferences", "com.anthropic.claudecode.plist"), "")
	if got := p.PolicyStorePresent(ps); got != facts.StatePresent {
		t.Fatalf("present: %s", got)
	}
	if got := p.PolicyStorePresent(platform.PolicyStore{Kind: platform.PolicyRegistryKey}); got != facts.StateNotFound {
		t.Fatalf("other kinds: %s", got)
	}
}

func TestAnchorRoot(t *testing.T) {
	if got, ok := New("/", "/Users/test").Anchor(platform.AnchorRoot); !ok || got != "/" {
		t.Errorf("Anchor(root) = %q, %v; want /", got, ok)
	}
	r := root(t)
	if got, _ := New(r, filepath.Join(r, "home")).Anchor(platform.AnchorRoot); got != r {
		t.Errorf("Anchor(root) = %q, want the injected root %q", got, r)
	}
}

func TestOwnedByUser(t *testing.T) {
	r := root(t)
	p := New(r, filepath.Join(r, "home"))
	file := filepath.Join(r, "owned")
	put(t, file, "")
	info, err := os.Lstat(file)
	if err != nil {
		t.Fatal(err)
	}
	if !p.OwnedByUser(info) {
		t.Error("a file the test just created must be owned by the running user")
	}
	noOwner, err := fstest.MapFS{"x": {Data: nil}}.Stat("x")
	if err != nil {
		t.Fatal(err)
	}
	if p.OwnedByUser(noOwner) {
		t.Error("metadata without an owner must not count as owned")
	}
}

func TestUserAccess(t *testing.T) {
	cases := []struct {
		name         string
		perm         os.FileMode
		owner, group uint32
		wantR, wantX bool
		uid, gid     uint32
		groups       []uint32
	}{
		{"owner reads", 0o600, 501, 20, true, false, 501, 20, nil},
		{"owner class wins over a more open group", 0o070, 501, 20, false, false, 501, 20, nil},
		{"group member reads", 0o040, 0, 80, true, false, 501, 20, []uint32{80}},
		{"other reads", 0o004, 0, 80, true, false, 501, 20, nil},
		{"no bits", 0o000, 501, 20, false, false, 501, 20, nil},
		{"directory searched by owner", 0o700, 501, 20, true, true, 501, 20, nil},
		{"search-only directory", 0o100, 501, 20, false, true, 501, 20, nil},
		{"super-user", 0o000, 501, 20, true, true, 0, 0, nil},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			r, x := bitsAccess(c.perm, c.owner, c.group, c.uid, c.gid, c.groups)
			if r != c.wantR || x != c.wantX {
				t.Errorf("bitsAccess = (%v, %v), want (%v, %v)", r, x, c.wantR, c.wantX)
			}
		})
	}
}

// TestUserAccessNative checks the real file: a file this process creates is readable by it, and a
// file with no bits is not. It runs on the host the tests run on (macOS in make test-darwin).
func TestUserAccessNative(t *testing.T) {
	dir := root(t)
	file := filepath.Join(dir, "f")
	put(t, file, "x")
	info, err := os.Lstat(file)
	if err != nil {
		t.Fatal(err)
	}
	if r, _ := New(dir, dir).UserAccess(info); !r {
		t.Error("an own 0600 file must be readable")
	}
	if os.Getuid() == 0 {
		t.Skip("the super-user reads everything")
	}
	if err := os.Chmod(file, 0); err != nil {
		t.Fatal(err)
	}
	info, _ = os.Lstat(file)
	if r, _ := New(dir, dir).UserAccess(info); r {
		t.Error("a file with no bits must not be readable")
	}
}

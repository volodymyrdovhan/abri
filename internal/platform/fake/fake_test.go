package fake

import (
	"os"
	"path/filepath"
	"testing"
	"testing/fstest"

	"github.com/volodymyrdovhan/abri/internal/facts"
	"github.com/volodymyrdovhan/abri/internal/platform"
)

func TestFixtureAnchors(t *testing.T) {
	root := t.TempDir()
	p := New(root, platform.MacOS)
	if home, _ := p.Anchor(platform.AnchorHome); home != filepath.Join(root, "user") {
		t.Errorf("home = %q", home)
	}
	if got := p.DisplayPath(filepath.Join(root, "user", ".claude")); got != "~/.claude" {
		t.Errorf("DisplayPath(home) = %q", got)
	}
	if got := p.DisplayPath(filepath.Join(root, "system", "ClaudeCode")); got != "/system/ClaudeCode" {
		t.Errorf("DisplayPath(system) = %q", got)
	}
	if state, ok := p.Anchor(platform.AnchorUserState); !ok || state != filepath.Join(root, "abri-state") {
		t.Errorf("state = %q, %v: the state directory must sit outside the simulated home", state, ok)
	}
	ps := platform.PolicyStore{Kind: platform.PolicyProfileDomain, Name: "com.anthropic.claudecode"}
	if p.PolicyStorePresent(ps) != facts.StateNotFound {
		t.Error("policy store must be absent")
	}
	if err := os.MkdirAll(filepath.Join(root, "managed-prefs"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(root, "managed-prefs", "com.anthropic.claudecode.plist"), nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if p.PolicyStorePresent(ps) != facts.StatePresent {
		t.Error("policy store must be present")
	}
}

func TestAnchorRoot(t *testing.T) {
	root := t.TempDir()
	if got, ok := New(root, platform.MacOS).Anchor(platform.AnchorRoot); !ok || got != filepath.Clean(root) {
		t.Errorf("Anchor(root) = %q, %v; want %q", got, ok, root)
	}
}

func TestOwnedByUser(t *testing.T) {
	p := New(t.TempDir(), platform.MacOS)
	p.NotOwned = []string{"shared"}
	files := fstest.MapFS{"mine": {}, "shared": {}}
	owned, _ := files.Stat("mine")
	shared, _ := files.Stat("shared")
	if !p.OwnedByUser(owned) {
		t.Error("an unlisted name is owned")
	}
	if p.OwnedByUser(shared) {
		t.Error("a name listed in NotOwned is not owned")
	}
}

func TestFakeUserAccess(t *testing.T) {
	root := t.TempDir()
	write := func(name string, mode os.FileMode) os.FileInfo {
		path := filepath.Join(root, name)
		if err := os.WriteFile(path, nil, 0o600); err != nil {
			t.Fatal(err)
		}
		if err := os.Chmod(path, mode); err != nil {
			t.Fatal(err)
		}
		info, err := os.Lstat(path)
		if err != nil {
			t.Fatal(err)
		}
		return info
	}
	p := New(root, platform.MacOS)
	p.NotOwned = []string{"theirs"}
	if r, x := p.UserAccess(write("mine", 0o600)); !r || x {
		t.Errorf("owned 0600 = (%v, %v)", r, x)
	}
	if r, x := p.UserAccess(write("none", 0o000)); r || x {
		t.Errorf("owned 0000 = (%v, %v)", r, x)
	}
	if r, x := p.UserAccess(write("dir", 0o100)); r || !x {
		t.Errorf("owned 0100 = (%v, %v)", r, x)
	}
	if r, _ := p.UserAccess(write("theirs", 0o600)); r {
		t.Error("a file the user does not own and whose other bits are closed must not be readable")
	}
}

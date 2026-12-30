//go:build darwin

package safefs

import (
	"errors"
	"os"
	"path/filepath"
	"testing"
)

// TestAPFSNames checks that names APFS treats as the same file (case variants and Unicode
// normalisation forms) resolve as the operating system resolves them and stay inside the root.
func TestAPFSNames(t *testing.T) {
	root := filepath.Join(tempRoot(t), "root")
	composed := filepath.Join(root, "café", "Settings.json")
	write(t, composed, "{}")
	f := New([]string{root}, nil, Options{})

	variants := map[string]string{
		"case variant":       filepath.Join(root, "café", "settings.json"),
		"decomposed variant": filepath.Join(root, "café", "Settings.json"),
	}
	for name, path := range variants {
		t.Run(name, func(t *testing.T) {
			if _, err := os.Stat(path); err != nil {
				t.Skipf("this volume does not treat the names as equal: %v", err)
			}
			if _, err := f.ReadFile(path); err != nil {
				t.Fatalf("ReadFile(%q) = %v, want the file", path, err)
			}
		})
	}
}

// TestEvalSymlinksSpelling checks that a path comes back as it is spelled on disk, whatever letter
// case or Unicode form it was given in.
func TestEvalSymlinksSpelling(t *testing.T) {
	root := tempRoot(t)
	want := filepath.Join(root, "Work", "caf\u00e9", "App")
	write(t, filepath.Join(want, "f"), "")
	if err := os.Symlink("WORK/cafe\u0301", filepath.Join(root, "Link")); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(filepath.Join(root, "WORK")); err != nil {
		t.Skipf("this volume tells letter case apart: %v", err)
	}
	for _, given := range []string{"Work/caf\u00e9/App", "work/CAF\u00c9/app", "WORK/cafe\u0301/APP", "Link/app", "LINK/APP"} {
		var ops []Op
		got, err := EvalSymlinks(filepath.Join(root, given), func(op Op, _ string) { ops = append(ops, op) })
		if err != nil || got != want {
			t.Errorf("EvalSymlinks(%q) = %q, %v, want %q", given, got, err, want)
		}
		for _, op := range ops {
			if op != OpLstat && op != OpReadlink {
				t.Errorf("%q: %s is more than a metadata check", given, op)
			}
		}
	}
}

// TestDenySeesTheNameOnDisk checks that both readers show Deny the real name of a file reached under
// a Unicode variant of it, and so do not open it.
func TestDenySeesTheNameOnDisk(t *testing.T) {
	root := tempRoot(t)
	secret := filepath.Join(root, ".aws", "caf\u00e9")
	write(t, secret, "CANARY")
	variant := filepath.Join(".aw\u017f", "cafe\u0301")
	if _, err := os.Stat(filepath.Join(root, variant)); err != nil {
		t.Skipf("this volume tells the names apart: %v", err)
	}
	if err := os.Symlink(variant, filepath.Join(root, "AGENTS.md")); err != nil {
		t.Fatal(err)
	}
	opt := Options{
		Deny: func(path string, _ os.FileInfo) bool { return path == secret },
		Observe: func(op Op, p string) {
			if op == OpOpen {
				t.Errorf("opened %s", p)
			}
		},
	}
	verified, err := OpenVerifiedRoot(filepath.Dir(root), filepath.Base(root), opt)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = verified.Close() }()
	for _, name := range []string{"AGENTS.md", variant} {
		if _, err := New([]string{root}, nil, opt).ReadFile(filepath.Join(root, name)); !errors.Is(err, ErrProtected) {
			t.Errorf("FS %q: %v", name, err)
		}
		if _, err := verified.ReadFile(name); !errors.Is(err, ErrProtected) {
			t.Errorf("VerifiedRoot %q: %v", name, err)
		}
		if got, err := verified.Resolve(name); err != nil || got.Path() != secret {
			t.Errorf("Resolve(%q) = %q, %v", name, got.Path(), err)
		}
	}
}

// OnDisk spells every component as it is on disk and keeps links and what does not exist.
func TestOnDisk(t *testing.T) {
	root := tempRoot(t)
	write(t, filepath.Join(root, "Users", "ann", "file"), "x")
	symlink(t, "ann", filepath.Join(root, "Users", "link"))
	if _, err := os.Stat(filepath.Join(root, "USERS")); err != nil {
		t.Skipf("this volume tells letter case apart: %v", err)
	}
	for name, want := range map[string]string{
		"USERS/Ann/FILE": "Users/ann/file", "users/LINK/FILE": "Users/link/file", "users/Ann/Gone/Deep": "Users/ann/Gone/Deep",
	} {
		if got := OnDisk(filepath.Join(root, name), nil); got != filepath.Join(root, want) {
			t.Errorf("OnDisk(%s) = %s, want %s", name, got, want)
		}
	}
}

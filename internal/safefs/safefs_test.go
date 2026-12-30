package safefs

import (
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"syscall"
	"testing"
)

// tempRoot returns a temporary directory with its own symbolic links resolved, so lexical
// containment checks compare like with like (macOS puts temporary directories behind /var).
func tempRoot(t *testing.T) string {
	t.Helper()
	dir, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	return dir
}

func write(t *testing.T, path, content string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
}

func symlink(t *testing.T, target, link string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(link), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(target, link); err != nil {
		t.Fatal(err)
	}
}

func TestRootsAndLimits(t *testing.T) {
	base := tempRoot(t)
	root := filepath.Join(base, "root")
	write(t, filepath.Join(root, "ok.json"), "{}")
	write(t, filepath.Join(root, "ten.txt"), "0123456789")
	write(t, filepath.Join(root, "eleven.txt"), "0123456789A")
	write(t, filepath.Join(base, "outside.json"), "{}")

	small := New([]string{root}, nil, Options{Limits: Limits{MaxFileBytes: 10, MaxHops: 8}})
	tests := []struct {
		name string
		path string
		want error
	}{
		{"inside a root", filepath.Join(root, "ok.json"), nil},
		{"at the size limit", filepath.Join(root, "ten.txt"), nil},
		{"one byte over the limit", filepath.Join(root, "eleven.txt"), ErrOverLimit},
		{"outside every root", filepath.Join(base, "outside.json"), ErrOutsideScope},
		{"dot-dot out of the root", filepath.Join(root, "..", "outside.json"), ErrOutsideScope},
		{"relative path", "ok.json", ErrOutsideScope},
		{"missing file", filepath.Join(root, "missing.json"), ErrNotFound},
		{"a directory", root, ErrNotRegular},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			_, err := small.ReadFile(tt.path)
			if !errors.Is(err, tt.want) && (err != nil || tt.want != nil) {
				t.Fatalf("ReadFile(%s) error = %v, want %v", tt.path, err, tt.want)
			}
		})
	}

	t.Run("default limit is 16 MiB", func(t *testing.T) {
		big := filepath.Join(root, "big.json")
		write(t, big, "")
		if err := os.Truncate(big, 16<<20); err != nil {
			t.Fatal(err)
		}
		if _, err := New([]string{root}, nil, Options{}).ReadFile(big); err != nil {
			t.Fatalf("at 16 MiB: %v", err)
		}
		if err := os.Truncate(big, 16<<20+1); err != nil {
			t.Fatal(err)
		}
		if _, err := New([]string{root}, nil, Options{}).ReadFile(big); !errors.Is(err, ErrOverLimit) {
			t.Fatalf("error = %v, want ErrOverLimit", err)
		}
	})

	t.Run("relative roots are ignored", func(t *testing.T) {
		if _, err := New([]string{"root"}, nil, Options{}).ReadFile(filepath.Join(root, "ok.json")); !errors.Is(err, ErrOutsideScope) {
			t.Fatalf("error = %v, want ErrOutsideScope", err)
		}
	})

	t.Run("a single-file root", func(t *testing.T) {
		file := filepath.Join(root, "ok.json")
		if _, err := New([]string{file}, nil, Options{}).ReadFile(file); err != nil {
			t.Fatalf("error = %v", err)
		}
	})
}

func TestHostilePaths(t *testing.T) {
	base := tempRoot(t)
	root := filepath.Join(base, "root")
	write(t, filepath.Join(root, "real.json"), "{}")
	write(t, filepath.Join(base, "secret.json"), "{}")
	symlink(t, "real.json", filepath.Join(root, "inside-link.json"))
	symlink(t, filepath.Join(base, "secret.json"), filepath.Join(root, "out-link.json"))
	symlink(t, "../secret.json", filepath.Join(root, "out-relative.json"))
	symlink(t, base, filepath.Join(root, "out-dir"))
	symlink(t, "loop-b", filepath.Join(root, "loop-a"))
	symlink(t, "loop-a", filepath.Join(root, "loop-b"))
	// A chain of n links ending at real.json: hop1 -> hop2 -> ... -> hopN -> real.json.
	chain := func(prefix string, n int) string {
		next := "real.json"
		for i := n; i >= 1; i-- {
			name := prefix + string(rune('0'+i))
			symlink(t, next, filepath.Join(root, name))
			next = name
		}
		return filepath.Join(root, next)
	}
	eight := chain("e", 8)
	nine := chain("n", 9)

	f := New([]string{root}, nil, Options{})
	tests := []struct {
		name string
		path string
		want error
	}{
		{"link inside the root", filepath.Join(root, "inside-link.json"), nil},
		{"absolute link out of the root", filepath.Join(root, "out-link.json"), ErrOutsideScope},
		{"relative link out of the root", filepath.Join(root, "out-relative.json"), ErrOutsideScope},
		{"directory link out of the root", filepath.Join(root, "out-dir", "secret.json"), ErrOutsideScope},
		{"symlink loop", filepath.Join(root, "loop-a"), ErrSymlinkLoop},
		{"eight hops", eight, nil},
		{"nine hops", nine, ErrSymlinkLoop},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			_, err := f.ReadFile(tt.path)
			if !errors.Is(err, tt.want) && (err != nil || tt.want != nil) {
				t.Fatalf("ReadFile error = %v, want %v", err, tt.want)
			}
		})
	}

	t.Run("named pipe", func(t *testing.T) {
		fifo := filepath.Join(root, "pipe.json")
		if err := syscall.Mkfifo(fifo, 0o600); err != nil {
			t.Skipf("mkfifo: %v", err)
		}
		if _, err := f.ReadFile(fifo); !errors.Is(err, ErrNotRegular) {
			t.Fatalf("error = %v, want ErrNotRegular", err)
		}
	})

	t.Run("unreadable file", func(t *testing.T) {
		if os.Geteuid() == 0 {
			t.Skip("root reads everything")
		}
		locked := filepath.Join(root, "locked.json")
		write(t, locked, "{}")
		if err := os.Chmod(locked, 0); err != nil {
			t.Fatal(err)
		}
		if _, err := f.ReadFile(locked); !errors.Is(err, ErrUnreadable) {
			t.Fatalf("error = %v, want ErrUnreadable", err)
		}
	})
}

func TestLstat(t *testing.T) {
	base := tempRoot(t)
	root := filepath.Join(base, "root")
	write(t, filepath.Join(root, "a.json"), "{}")
	meta := filepath.Join(base, "prefs", "domain.plist")
	write(t, meta, "")
	write(t, filepath.Join(base, "prefs", "other.plist"), "")

	var seen []string
	f := New([]string{root}, []string{meta}, Options{Observe: func(op Op, path string) {
		seen = append(seen, string(op)+" "+path)
	}})
	if _, err := f.Lstat(filepath.Join(root, "a.json")); err != nil {
		t.Errorf("inside root: %v", err)
	}
	if _, err := f.Lstat(meta); err != nil {
		t.Errorf("metadata path: %v", err)
	}
	if _, err := f.Lstat(filepath.Join(base, "prefs", "other.plist")); !errors.Is(err, ErrOutsideScope) {
		t.Errorf("unregistered path: error = %v, want ErrOutsideScope", err)
	}
	if _, err := f.Lstat(filepath.Join(root, "missing")); !errors.Is(err, ErrNotFound) {
		t.Errorf("missing: error = %v, want ErrNotFound", err)
	}
	if len(seen) != 3 {
		t.Errorf("observed %d checks, want 3: %v", len(seen), seen)
	}
}

func TestReadlink(t *testing.T) {
	base := tempRoot(t)
	link := filepath.Join(base, "bin", "claude")
	symlink(t, "../share/versions/2.1.292", link)
	write(t, filepath.Join(base, "bin", "plain"), "")
	other := filepath.Join(base, "other", "claude")
	symlink(t, "x", other)

	var seen []string
	f := New(nil, []string{link, filepath.Join(base, "bin", "plain"), filepath.Join(base, "bin", "missing")}, Options{Observe: func(op Op, path string) {
		seen = append(seen, string(op)+" "+path)
	}})

	target, err := f.Readlink(link)
	if err != nil || target != "../share/versions/2.1.292" {
		t.Fatalf("Readlink = %q, %v; want the link text, which is not followed (its target does not exist)", target, err)
	}
	if len(seen) != 1 || seen[0] != "readlink "+link {
		t.Errorf("observed %v, want one readlink", seen)
	}
	if _, err := f.Readlink(other); !errors.Is(err, ErrOutsideScope) {
		t.Errorf("unregistered path: error = %v, want ErrOutsideScope", err)
	}
	if _, err := f.Readlink("bin/claude"); !errors.Is(err, ErrOutsideScope) {
		t.Errorf("relative path: error = %v, want ErrOutsideScope", err)
	}
	if _, err := f.Readlink(filepath.Join(base, "bin", "plain")); err == nil {
		t.Error("a file that is not a link must fail")
	}
	if _, err := f.Readlink(filepath.Join(base, "bin", "missing")); !errors.Is(err, ErrNotFound) {
		t.Errorf("missing: error = %v, want ErrNotFound", err)
	}
}

func TestOpenVerifiedRoot(t *testing.T) {
	base := tempRoot(t)
	write(t, filepath.Join(base, "lib", "support", "managed", "managed-settings.json"), `{"a":1}`)
	write(t, filepath.Join(base, "elsewhere", "support", "managed", "managed-settings.json"), `{"b":2}`)
	write(t, filepath.Join(base, "afile"), "")
	symlink(t, filepath.Join(base, "lib", "support", "managed"), filepath.Join(base, "lib", "support", "managed-link"))
	symlink(t, filepath.Join(base, "elsewhere"), filepath.Join(base, "linked-parent"))
	rel := filepath.Join("lib", "support", "managed")

	t.Run("a real directory", func(t *testing.T) {
		v, err := OpenVerifiedRoot(base, rel, Options{})
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = v.Close() }()
		data, err := v.ReadFile("managed-settings.json")
		if err != nil || string(data) != `{"a":1}` {
			t.Fatalf("ReadFile = %q, %v", data, err)
		}
	})

	refused := []struct {
		name, root, rel string
		want            error
	}{
		{"the directory is a symbolic link", base, filepath.Join("lib", "support", "managed-link"), ErrOutsideScope},
		{"a parent is a symbolic link", base, filepath.Join("linked-parent", "support", "managed"), ErrOutsideScope},
		{"a file, not a directory", base, "afile", ErrOutsideScope},
		{"missing", base, filepath.Join("lib", "none"), ErrNotFound},
		{"dot-dot", base, filepath.Join("lib", "..", "..", "etc"), ErrOutsideScope},
		{"absolute", base, base, ErrOutsideScope},
		{"empty path", base, "", ErrOutsideScope},
		{"relative platform root", "base", rel, ErrOutsideScope},
	}
	for _, tt := range refused {
		t.Run(tt.name, func(t *testing.T) {
			if v, err := OpenVerifiedRoot(tt.root, tt.rel, Options{}); !errors.Is(err, tt.want) {
				if v != nil {
					_ = v.Close()
				}
				t.Fatalf("error = %v, want %v", err, tt.want)
			}
		})
	}

	swaps := []struct {
		name string
		swap func(t *testing.T, base string)
	}{
		{"the directory becomes a link", func(t *testing.T, base string) {
			dir := filepath.Join(base, "lib", "support", "managed")
			must(t, os.Rename(dir, dir+".old"))
			symlink(t, filepath.Join(base, "elsewhere", "support", "managed"), dir)
		}},
		{"the directory is replaced by another one", func(t *testing.T, base string) {
			dir := filepath.Join(base, "lib", "support", "managed")
			must(t, os.Rename(dir, dir+".old"))
			write(t, filepath.Join(dir, "managed-settings.json"), `{"c":3}`)
		}},
		{"a parent becomes a link", func(t *testing.T, base string) {
			dir := filepath.Join(base, "lib", "support")
			must(t, os.Rename(dir, dir+".old"))
			symlink(t, filepath.Join(base, "elsewhere", "support"), dir)
		}},
	}
	for _, tt := range swaps {
		t.Run("swap: "+tt.name, func(t *testing.T) {
			fresh := tempRoot(t)
			write(t, filepath.Join(fresh, "lib", "support", "managed", "managed-settings.json"), `{"a":1}`)
			write(t, filepath.Join(fresh, "elsewhere", "support", "managed", "managed-settings.json"), `{"b":2}`)
			v, err := OpenVerifiedRoot(fresh, rel, Options{AfterValidate: func() { tt.swap(t, fresh) }})
			if err == nil {
				_ = v.Close()
			}
			if !errors.Is(err, ErrOutsideScope) {
				t.Fatalf("error = %v, want ErrOutsideScope", err)
			}
		})
	}

	t.Run("reads stay in the verified directory after a later swap", func(t *testing.T) {
		fresh := tempRoot(t)
		dir := filepath.Join(fresh, "managed")
		write(t, filepath.Join(dir, "managed-settings.json"), `{"a":1}`)
		v, err := OpenVerifiedRoot(fresh, "managed", Options{})
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = v.Close() }()
		must(t, os.Rename(dir, dir+".old"))
		write(t, filepath.Join(dir, "managed-settings.json"), `{"hostile":true}`)
		data, err := v.ReadFile("managed-settings.json")
		if err != nil || string(data) != `{"a":1}` {
			t.Fatalf("ReadFile = %q, %v; want the original directory's file", data, err)
		}
	})
}

func must(t *testing.T, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}

func TestHostileNewOps(t *testing.T) {
	base := tempRoot(t)
	dir := filepath.Join(base, "managed")
	write(t, filepath.Join(dir, "real.json"), "{}")
	write(t, filepath.Join(base, "secret.json"), "{}")
	write(t, filepath.Join(dir, "sub", "inner.json"), "{}")
	symlink(t, "real.json", filepath.Join(dir, "inside.json"))
	symlink(t, filepath.Join(dir, "real.json"), filepath.Join(dir, "inside-absolute.json"))
	symlink(t, filepath.Join(base, "secret.json"), filepath.Join(dir, "out-absolute.json"))
	symlink(t, "../secret.json", filepath.Join(dir, "out-relative.json"))
	symlink(t, base, filepath.Join(dir, "out-dir"))
	symlink(t, "sub", filepath.Join(dir, "in-dir"))
	symlink(t, "loop-b", filepath.Join(dir, "loop-a"))
	symlink(t, "loop-a", filepath.Join(dir, "loop-b"))
	next := "real.json"
	for i := 9; i >= 1; i-- {
		name := "hop" + string(rune('0'+i))
		symlink(t, next, filepath.Join(dir, name))
		next = name
	}
	must(t, syscall.Mkfifo(filepath.Join(dir, "pipe.json"), 0o600))
	write(t, filepath.Join(dir, "big.json"), "0123456789A")

	var seen []string
	opt := Options{
		Limits:  Limits{MaxFileBytes: 10, MaxHops: 8, MaxEntries: 1000},
		Observe: func(op Op, path string) { seen = append(seen, string(op)+" "+path) },
	}
	v, err := OpenVerifiedRoot(base, "managed", opt)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = v.Close() }()

	reads := []struct {
		name, rel string
		want      error
	}{
		{"link inside", "inside.json", nil},
		{"absolute link inside", "inside-absolute.json", nil},
		{"link through an inside directory", "in-dir/inner.json", nil},
		{"absolute link out", "out-absolute.json", ErrOutsideScope},
		{"relative link out", "out-relative.json", ErrOutsideScope},
		{"directory link out", "out-dir/secret.json", ErrOutsideScope},
		{"dot-dot out", "../secret.json", ErrOutsideScope},
		{"absolute name", filepath.Join(base, "secret.json"), ErrOutsideScope},
		{"loop", "loop-a", ErrSymlinkLoop},
		{"eight hops", "hop2", nil},
		{"nine hops", "hop1", ErrSymlinkLoop},
		{"named pipe", "pipe.json", ErrNotRegular},
		{"a directory", "sub", ErrNotRegular},
		{"over the size limit", "big.json", ErrOverLimit},
		{"missing", "none.json", ErrNotFound},
	}
	for _, tt := range reads {
		t.Run("read "+tt.name, func(t *testing.T) {
			if _, err := v.ReadFile(tt.rel); !errors.Is(err, tt.want) && (err != nil || tt.want != nil) {
				t.Fatalf("ReadFile(%s) error = %v, want %v", tt.rel, err, tt.want)
			}
		})
	}

	t.Run("listing", func(t *testing.T) {
		seen = nil
		entries, err := v.ReadDir(".")
		if err != nil {
			t.Fatal(err)
		}
		var links, dirs int
		for i, e := range entries {
			if i > 0 && entries[i-1].Name() >= e.Name() {
				t.Fatalf("entries are not in byte order at %q", e.Name())
			}
			if e.Type()&os.ModeSymlink != 0 {
				links++
			}
			if e.IsDir() {
				dirs++
			}
		}
		if links == 0 || dirs != 1 {
			t.Errorf("entry types lost: %d links, %d directories", links, dirs)
		}
		if len(seen) != 1 || seen[0] != "readdir "+dir {
			t.Errorf("observed %v, want one readdir and no open", seen)
		}
		if _, err := v.ReadDir("in-dir"); err != nil {
			t.Errorf("a link to an inside directory: %v", err)
		}
		if _, err := v.ReadDir("out-dir"); !errors.Is(err, ErrOutsideScope) {
			t.Errorf("a link to an outside directory: error = %v, want ErrOutsideScope", err)
		}
		if _, err := v.ReadDir("real.json"); !errors.Is(err, ErrNotDirectory) {
			t.Errorf("a file: error = %v, want ErrNotDirectory", err)
		}
	})
}

func TestReadDirLimit(t *testing.T) {
	base := tempRoot(t)
	dir := filepath.Join(base, "d")
	must(t, os.MkdirAll(dir, 0o755))
	create := func(from, to int) {
		for i := from; i < to; i++ {
			f, err := os.Create(filepath.Join(dir, "f"+strconv.Itoa(i)+".json"))
			must(t, err)
			must(t, f.Close())
		}
	}
	// Names with control and bidirectional characters are only names; the characters are written
	// as code points.
	hostile := []string{
		"a" + string(rune(0x1b)) + "[31m.json",
		"b" + string(rune(0x0a)) + "c.json",
		"d" + string(rune(0x202e)) + ".json",
	}
	for _, name := range hostile {
		write(t, filepath.Join(dir, name), "")
	}
	create(0, DefaultLimits.MaxEntries-3)
	v, err := OpenVerifiedRoot(base, "d", Options{})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = v.Close() }()
	entries, err := v.ReadDir(".")
	if err != nil || len(entries) != DefaultLimits.MaxEntries {
		t.Fatalf("10,000 entries: got %d, %v; want them all", len(entries), err)
	}
	var names []string
	for _, e := range entries {
		names = append(names, e.Name())
	}
	for _, want := range hostile {
		if !slices.Contains(names, want) {
			t.Errorf("name %q was altered or lost", want)
		}
	}
	create(DefaultLimits.MaxEntries-3, DefaultLimits.MaxEntries-2)
	if _, err := v.ReadDir("."); !errors.Is(err, ErrOverLimit) {
		t.Fatalf("10,001 entries: error = %v, want ErrOverLimit", err)
	}
}

func TestObserverSeesLinkResolution(t *testing.T) {
	base := tempRoot(t)
	root := filepath.Join(base, "root")
	write(t, filepath.Join(root, "real.json"), "{}")
	symlink(t, "real.json", filepath.Join(root, "link.json"))
	var seen []string
	f := New([]string{root}, nil, Options{Observe: func(op Op, path string) { seen = append(seen, string(op)+" "+path) }})
	if _, err := f.ReadFile(filepath.Join(root, "link.json")); err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{
		"lstat " + filepath.Join(root, "link.json"), "readlink " + filepath.Join(root, "link.json"),
		"lstat " + filepath.Join(root, "real.json"), "open " + filepath.Join(root, "real.json"),
	} {
		if !slices.Contains(seen, want) {
			t.Errorf("the observer did not see %q; saw %v", want, seen)
		}
	}
}

func TestVerifiedRootDirectoryDepth(t *testing.T) {
	base := tempRoot(t)
	depth8 := filepath.Join("a", "b", "c", "d", "e", "f", "g", "h")
	depth9 := filepath.Join(depth8, "i")
	write(t, filepath.Join(base, "plugin", depth8, "file.json"), "{}")
	write(t, filepath.Join(base, "plugin", depth9, "file.json"), "{}")
	symlink(t, depth9, filepath.Join(base, "plugin", "deep-link"))
	symlink(t, "../sibling", filepath.Join(base, "plugin", "sibling"))
	write(t, filepath.Join(base, "sibling", "file.json"), "{}")
	v, err := OpenVerifiedRoot(base, "plugin", Options{Limits: Limits{MaxDepth: 8}})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = v.Close() }()
	if _, err := v.ReadDir(depth8); err != nil {
		t.Fatalf("at limit: %v", err)
	}
	if _, err := v.ReadFile(filepath.Join(depth8, "file.json")); err != nil {
		t.Fatalf("file at limit: %v", err)
	}
	if _, err := v.ReadDir(depth9); !errors.Is(err, ErrOverLimit) {
		t.Fatalf("over limit: %v", err)
	}
	if _, err := v.ReadFile(filepath.Join(depth9, "file.json")); !errors.Is(err, ErrOverLimit) {
		t.Fatalf("file over limit: %v", err)
	}
	if _, err := v.ReadDir("deep-link"); !errors.Is(err, ErrOverLimit) {
		t.Fatalf("link over limit: %v", err)
	}
	if _, err := v.ReadFile(filepath.Join("sibling", "file.json")); !errors.Is(err, ErrOutsideScope) {
		t.Fatalf("sibling escape: %v", err)
	}
}

func TestFR3C08GuardedRead(t *testing.T) {
	open := func(t *testing.T, base, rel string, limits Limits, ops *[]string) *VerifiedRoot {
		t.Helper()
		opt := Options{Limits: limits}
		if ops != nil {
			opt.Observe = func(op Op, path string) { *ops = append(*ops, string(op)+" "+path) }
		}
		v, err := OpenVerifiedRoot(base, rel, opt)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = v.Close() })
		return v
	}

	t.Run("resolves links to one canonical path and opens nothing", func(t *testing.T) {
		base := tempRoot(t)
		write(t, filepath.Join(base, "p", "real", "a.md"), "body")
		symlink(t, "real/a.md", filepath.Join(base, "p", "alias.md"))
		symlink(t, filepath.Join(base, "p", "real", "a.md"), filepath.Join(base, "p", "absolute.md"))
		var ops []string
		v := open(t, base, "p", Limits{}, &ops)
		want := filepath.Join(base, "p", "real", "a.md")
		for _, name := range []string{"real/a.md", "alias.md", "absolute.md"} {
			r, err := v.Resolve(name)
			if err != nil || r.Path() != want {
				t.Fatalf("Resolve(%q) = %q, %v; want %q", name, r.Path(), err, want)
			}
		}
		if slices.ContainsFunc(ops, func(o string) bool { return strings.HasPrefix(o, string(OpOpen)) }) {
			t.Fatalf("Resolve opened a file: %v", ops)
		}
		r, err := v.Resolve("alias.md")
		if err != nil {
			t.Fatal(err)
		}
		if data, err := v.ReadResolved(r); err != nil || string(data) != "body" {
			t.Fatalf("ReadResolved = %q, %v", data, err)
		}
	})

	t.Run("refusals", func(t *testing.T) {
		base := tempRoot(t)
		write(t, filepath.Join(base, "p", "dir", "x"), "")
		write(t, filepath.Join(base, "outside", "secret"), "s")
		symlink(t, filepath.Join(base, "outside", "secret"), filepath.Join(base, "p", "escape"))
		symlink(t, "../outside/secret", filepath.Join(base, "p", "relative-escape"))
		v := open(t, base, "p", Limits{}, nil)
		for name, want := range map[string]error{
			"escape": ErrOutsideScope, "relative-escape": ErrOutsideScope, "missing": ErrNotFound,
			"dir": ErrNotRegular, "../outside/secret": ErrOutsideScope,
		} {
			if _, err := v.Resolve(name); !errors.Is(err, want) {
				t.Errorf("Resolve(%q) = %v, want %v", name, err, want)
			}
		}
	})

	t.Run("sixteen mebibytes and one byte over", func(t *testing.T) {
		base := tempRoot(t)
		must(t, os.Mkdir(filepath.Join(base, "p"), 0o755))
		limit := DefaultLimits.MaxFileBytes
		for name, size := range map[string]int64{"at.md": limit, "over.md": limit + 1} {
			f, err := os.Create(filepath.Join(base, "p", name))
			if err != nil {
				t.Fatal(err)
			}
			must(t, f.Truncate(size))
			must(t, f.Close())
		}
		v := open(t, base, "p", Limits{}, nil)
		r, err := v.Resolve("at.md")
		if err != nil {
			t.Fatal(err)
		}
		if data, err := v.ReadResolved(r); err != nil || int64(len(data)) != limit {
			t.Fatalf("at the limit: %d bytes, %v", len(data), err)
		}
		r, err = v.Resolve("over.md")
		if err != nil {
			t.Fatal(err)
		}
		if _, err := v.ReadResolved(r); !errors.Is(err, ErrOverLimit) {
			t.Fatalf("one byte over: %v", err)
		}
	})

	t.Run("eight hops and nine", func(t *testing.T) {
		base := tempRoot(t)
		write(t, filepath.Join(base, "p", "target.md"), "t")
		chain := func(n int) string {
			prev := "target.md"
			for i := n; i >= 1; i-- {
				name := "l" + strconv.Itoa(n) + "-" + strconv.Itoa(i)
				symlink(t, prev, filepath.Join(base, "p", name))
				prev = name
			}
			return prev
		}
		v := open(t, base, "p", Limits{}, nil)
		if _, err := v.Resolve(chain(8)); err != nil {
			t.Fatalf("eight hops: %v", err)
		}
		if _, err := v.Resolve(chain(9)); !errors.Is(err, ErrSymlinkLoop) {
			t.Fatalf("nine hops: %v", err)
		}
	})

	t.Run("directory depth eight and nine", func(t *testing.T) {
		base := tempRoot(t)
		depth8 := filepath.Join("a", "b", "c", "d", "e", "f", "g", "h")
		write(t, filepath.Join(base, "p", depth8, "f.md"), "")
		write(t, filepath.Join(base, "p", depth8, "i", "f.md"), "")
		v := open(t, base, "p", Limits{MaxDepth: 8}, nil)
		if _, err := v.Resolve(filepath.Join(depth8, "f.md")); err != nil {
			t.Fatalf("depth eight: %v", err)
		}
		if _, err := v.Resolve(filepath.Join(depth8, "i", "f.md")); !errors.Is(err, ErrOverLimit) {
			t.Fatalf("depth nine: %v", err)
		}
	})

	swaps := []struct {
		name string
		swap func(t *testing.T, p string)
	}{
		{"the file becomes a link to another file in the root", func(t *testing.T, p string) {
			must(t, os.Remove(filepath.Join(p, "d", "f.md")))
			symlink(t, filepath.Join(p, "other.md"), filepath.Join(p, "d", "f.md"))
		}},
		{"the file is replaced by another file", func(t *testing.T, p string) {
			// The original is renamed, not deleted: a freed inode number can be reused by the
			// replacement, which would make the two files indistinguishable.
			must(t, os.Rename(filepath.Join(p, "d", "f.md"), filepath.Join(p, "d", "f.md.old")))
			write(t, filepath.Join(p, "d", "f.md"), "substituted")
		}},
		{"the folder becomes a link to another folder in the root", func(t *testing.T, p string) {
			must(t, os.Rename(filepath.Join(p, "d"), filepath.Join(p, "d.old")))
			symlink(t, "e", filepath.Join(p, "d"))
		}},
		{"the folder becomes a link out of the root", func(t *testing.T, p string) {
			must(t, os.Rename(filepath.Join(p, "d"), filepath.Join(p, "d.old")))
			symlink(t, filepath.Join(filepath.Dir(p), "outside"), filepath.Join(p, "d"))
		}},
	}
	for _, tt := range swaps {
		t.Run(tt.name, func(t *testing.T) {
			base := tempRoot(t)
			p := filepath.Join(base, "p")
			write(t, filepath.Join(p, "d", "f.md"), "approved")
			write(t, filepath.Join(p, "e", "f.md"), "substituted")
			write(t, filepath.Join(p, "other.md"), "substituted")
			write(t, filepath.Join(base, "outside", "f.md"), "substituted")
			v := open(t, base, "p", Limits{}, nil)
			r, err := v.Resolve("d/f.md")
			if err != nil {
				t.Fatal(err)
			}
			tt.swap(t, p)
			data, err := v.ReadResolved(r)
			if err == nil || strings.Contains(string(data), "substituted") {
				t.Fatalf("read %q, %v after the swap", data, err)
			}
			if !errors.Is(err, ErrChanged) && !errors.Is(err, ErrOutsideScope) {
				t.Fatalf("error = %v, want changed or outside the read boundary", err)
			}
		})
	}
}

// openedLog records what Opened is told.
type openedLog struct{ got map[string]fs.FileInfo }

func (o *openedLog) record(path string, info fs.FileInfo) {
	if o.got == nil {
		o.got = map[string]fs.FileInfo{}
	}
	o.got[path] = info
}

func (o *openedLog) sameFile(t *testing.T, path, target string) {
	t.Helper()
	want, err := os.Stat(target)
	if err != nil {
		t.Fatal(err)
	}
	info, ok := o.got[path]
	if !ok {
		t.Fatalf("Opened was not told about %s; it saw %v", path, o.got)
	}
	if !os.SameFile(info, want) {
		t.Errorf("Opened reported a different file for %s than %s", path, target)
	}
}

func TestOpenedReportsHandle(t *testing.T) {
	base := tempRoot(t)
	root := filepath.Join(base, "root")
	write(t, filepath.Join(root, "real.json"), "{}")
	write(t, filepath.Join(root, "sub", "inner.json"), "{}")
	symlink(t, "real.json", filepath.Join(root, "link.json"))

	var fsLog openedLog
	f := New([]string{root}, nil, Options{Opened: fsLog.record})
	if _, err := f.ReadFile(filepath.Join(root, "link.json")); err != nil {
		t.Fatal(err)
	}
	// The handle that was opened is the link's target, reported under the link-free path.
	fsLog.sameFile(t, filepath.Join(root, "real.json"), filepath.Join(root, "real.json"))

	var vrLog openedLog
	v, err := OpenVerifiedRoot(base, "root", Options{Opened: vrLog.record})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = v.Close() }()
	vrLog.sameFile(t, root, root)
	if _, err := v.ReadFile("link.json"); err != nil {
		t.Fatal(err)
	}
	vrLog.sameFile(t, filepath.Join(root, "real.json"), filepath.Join(root, "real.json"))
	if _, err := v.ReadDir("sub"); err != nil {
		t.Fatal(err)
	}
	vrLog.sameFile(t, filepath.Join(root, "sub"), filepath.Join(root, "sub"))
	resolved, err := v.Resolve("sub/inner.json")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := v.ReadResolved(resolved); err != nil {
		t.Fatal(err)
	}
	vrLog.sameFile(t, filepath.Join(root, "sub", "inner.json"), filepath.Join(root, "sub", "inner.json"))
}

// TestOpenedSeesASwap shows the point of Opened: a name swapped for another file between the check
// and the open is caught by the identity of the handle that was opened.
func TestOpenedSeesASwap(t *testing.T) {
	base := tempRoot(t)
	root := filepath.Join(base, "root")
	write(t, filepath.Join(root, "a.json"), "{}")
	write(t, filepath.Join(base, "secret.json"), "{}")
	var log openedLog
	swapped := false
	f := New([]string{root}, nil, Options{
		Opened: log.record,
		Observe: func(op Op, path string) {
			if op == OpOpen && !swapped {
				swapped = true
				// A hard link to a file outside the root takes the place of the checked name.
				if err := os.Remove(path); err != nil {
					t.Fatal(err)
				}
				if err := os.Link(filepath.Join(base, "secret.json"), path); err != nil {
					t.Fatal(err)
				}
			}
		},
	})
	if _, err := f.ReadFile(filepath.Join(root, "a.json")); err != nil {
		t.Fatal(err)
	}
	log.sameFile(t, filepath.Join(root, "a.json"), filepath.Join(base, "secret.json"))
}

func TestObservedEvalSymlinks(t *testing.T) {
	base := tempRoot(t)
	write(t, filepath.Join(base, "real", "file.txt"), "x")
	symlink(t, "real", filepath.Join(base, "one"))
	symlink(t, filepath.Join(base, "one"), filepath.Join(base, "two"))
	var seen []string
	observe := func(op Op, path string) { seen = append(seen, string(op)+" "+path) }

	got, err := EvalSymlinks(filepath.Join(base, "two", "file.txt"), observe)
	if err != nil {
		t.Fatal(err)
	}
	if want := filepath.Join(base, "real", "file.txt"); got != want {
		t.Errorf("EvalSymlinks = %s, want %s", got, want)
	}
	for _, want := range []string{
		"lstat " + filepath.Join(base, "two"), "readlink " + filepath.Join(base, "two"),
		"lstat " + filepath.Join(base, "one"), "readlink " + filepath.Join(base, "one"),
		"lstat " + filepath.Join(base, "real"), "lstat " + filepath.Join(base, "real", "file.txt"),
	} {
		if !slices.Contains(seen, want) {
			t.Errorf("the observer did not see %q; saw %v", want, seen)
		}
	}

	if _, err := EvalSymlinks(filepath.Join(base, "missing", "x"), nil); !errors.Is(err, ErrNotFound) {
		t.Errorf("a missing path: error = %v, want ErrNotFound", err)
	}
	if _, err := EvalSymlinks("relative/path", nil); !errors.Is(err, ErrOutsideScope) {
		t.Errorf("a relative path: error = %v, want ErrOutsideScope", err)
	}
	symlink(t, "loop-b", filepath.Join(base, "loop-a"))
	symlink(t, "loop-a", filepath.Join(base, "loop-b"))
	if _, err := EvalSymlinks(filepath.Join(base, "loop-a"), nil); !errors.Is(err, ErrSymlinkLoop) {
		t.Errorf("a link loop: error = %v, want ErrSymlinkLoop", err)
	}
	want, err := filepath.EvalSymlinks(filepath.Join(base, "two", "file.txt"))
	if err != nil || got != want {
		t.Errorf("EvalSymlinks %s differs from filepath.EvalSymlinks %s (%v)", got, want, err)
	}
}

// A link target that goes up with .. after another link is resolved from where that link points,
// not from the folder holding it, as the operating system does.
func TestEvalSymlinksDotDotAfterLink(t *testing.T) {
	base := tempRoot(t)
	write(t, filepath.Join(base, "target", "sub", "keep"), "x")
	write(t, filepath.Join(base, "target", "marker"), "physical")
	write(t, filepath.Join(base, "marker"), "lexical")
	symlink(t, filepath.Join("target", "sub"), filepath.Join(base, "hop"))
	// Not filepath.Join: it would clean the .. away before the link is made.
	symlink(t, "hop/../marker", filepath.Join(base, "up"))

	got, err := EvalSymlinks(filepath.Join(base, "up"), nil)
	if err != nil {
		t.Fatal(err)
	}
	want, err := filepath.EvalSymlinks(filepath.Join(base, "up"))
	if err != nil {
		t.Fatal(err)
	}
	if got != want {
		t.Errorf("EvalSymlinks = %s, want %s", got, want)
	}
}

// A denied file is never opened and a denied directory never listed, by its own name, through a
// link or through a hard link (spec v0.1-8 NFR-002).
func TestDeny(t *testing.T) {
	dir := tempRoot(t)
	secret := filepath.Join(dir, "auth.json")
	write(t, secret, "{}")
	write(t, filepath.Join(dir, "closed", "file"), "x")
	symlink(t, secret, filepath.Join(dir, "linked"))
	if err := os.Link(secret, filepath.Join(dir, "hard")); err != nil {
		t.Fatal(err)
	}
	info, err := os.Lstat(secret)
	if err != nil {
		t.Fatal(err)
	}
	var touched []string
	opt := Options{
		Deny: func(path string, i fs.FileInfo) bool {
			return os.SameFile(info, i) || filepath.Base(path) == "closed"
		},
		Observe: func(op Op, p string) {
			if op == OpOpen || op == OpReadDir {
				touched = append(touched, p)
			}
		},
	}
	root, err := OpenVerifiedRoot(filepath.Dir(dir), filepath.Base(dir), opt)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = root.Close() }()
	for _, name := range []string{"auth.json", "linked", "hard"} {
		if _, err := New([]string{dir}, nil, opt).ReadFile(filepath.Join(dir, name)); !errors.Is(err, ErrProtected) {
			t.Errorf("ReadFile %s: %v", name, err)
		}
		if _, err := root.ReadFile(name); !errors.Is(err, ErrProtected) {
			t.Errorf("verified ReadFile %s: %v", name, err)
		}
		resolved, err := root.Resolve(name)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := root.ReadResolved(resolved); !errors.Is(err, ErrProtected) {
			t.Errorf("ReadResolved %s: %v", name, err)
		}
	}
	if _, err := root.ReadDir("closed"); !errors.Is(err, ErrProtected) {
		t.Errorf("ReadDir: %v", err)
	}
	if len(touched) != 0 {
		t.Errorf("opened or listed: %v", touched)
	}
}

func TestResolveDir(t *testing.T) {
	root := tempRoot(t)
	write(t, filepath.Join(root, "top/real/file"), "x")
	write(t, filepath.Join(root, "outside/file"), "x")
	symlink(t, "real", filepath.Join(root, "top/link"))
	symlink(t, "real/file", filepath.Join(root, "top/toFile"))
	symlink(t, "../outside", filepath.Join(root, "top/out"))
	symlink(t, "loop", filepath.Join(root, "top/loop"))
	symlink(t, "nowhere", filepath.Join(root, "top/broken"))
	v, err := OpenVerifiedRoot(root, "top", Options{Observe: func(op Op, path string) {
		if op == OpOpen || op == OpReadDir {
			t.Errorf("%s %s", op, path)
		}
	}})
	must(t, err)
	defer func() { _ = v.Close() }()
	for name, want := range map[string]struct {
		path string
		err  error
	}{
		"real": {"real", nil}, "link": {"real", nil}, "toFile": {"", ErrNotDirectory}, "out": {"", ErrOutsideScope},
		"loop": {"", ErrSymlinkLoop}, "broken": {"", ErrNotFound},
	} {
		if got, err := v.ResolveDir(name); got != want.path || !errors.Is(err, want.err) {
			t.Errorf("ResolveDir(%q) = %q, %v", name, got, err)
		}
	}
}

// With SingleName a file with a second name on disk is refused by every reader, and never opened.
func TestSingleName(t *testing.T) {
	dir := tempRoot(t)
	write(t, filepath.Join(dir, "secret"), "x")
	write(t, filepath.Join(dir, "plain"), "x")
	if err := os.Link(filepath.Join(dir, "secret"), filepath.Join(dir, "hard")); err != nil {
		t.Fatal(err)
	}
	var opened []string
	opt := Options{SingleName: true, Observe: func(op Op, p string) {
		if op == OpOpen {
			opened = append(opened, filepath.Base(p))
		}
	}}
	root, err := OpenVerifiedRoot(filepath.Dir(dir), filepath.Base(dir), opt)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = root.Close() }()
	fsys := New([]string{dir}, nil, opt)
	if _, err := fsys.ReadFile(filepath.Join(dir, "hard")); !errors.Is(err, ErrHardLinked) {
		t.Errorf("ReadFile: %v", err)
	}
	if _, err := root.ReadFile("hard"); !errors.Is(err, ErrHardLinked) {
		t.Errorf("verified ReadFile: %v", err)
	}
	if slices.Contains(opened, "hard") {
		t.Errorf("opened %v", opened)
	}
	if _, err := fsys.ReadFile(filepath.Join(dir, "plain")); err != nil {
		t.Errorf("an ordinary file: %v", err)
	}
	if _, err := root.ReadDir("."); err != nil {
		t.Errorf("a folder: %v", err)
	}
}

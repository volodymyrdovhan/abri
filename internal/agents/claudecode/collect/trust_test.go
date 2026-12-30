package collect

import (
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/volodymyrdovhan/abri/internal/agents/claudecode"
	"github.com/volodymyrdovhan/abri/internal/facts"
	"github.com/volodymyrdovhan/abri/internal/safefs"
)

// trustBed is a platform root with a home directory and helpers to lay repositories under it.
type trustBed struct {
	root string
	home string
	seen []string
}

func newTrustBed(t *testing.T) *trustBed {
	t.Helper()
	b := &trustBed{root: tempDir(t)}
	b.home = filepath.Join(b.root, "user")
	must(t, os.MkdirAll(b.home, 0o755))
	return b
}

func (b *trustBed) path(rel string) string { return filepath.Join(b.root, filepath.FromSlash(rel)) }

func (b *trustBed) dir(t *testing.T, rel string) string {
	t.Helper()
	must(t, os.MkdirAll(b.path(rel), 0o755))
	return b.path(rel)
}

func (b *trustBed) git(t *testing.T, rel string) {
	t.Helper()
	b.dir(t, rel+"/.git")
}

func (b *trustBed) repo(t *testing.T, project string) repoResult {
	t.Helper()
	fsys := safefs.New(nil, ancestorPaths(b.root, project), safefs.Options{Observe: func(op safefs.Op, p string) {
		b.seen = append(b.seen, string(op)+" "+p)
	}})
	return findRepository(fsys, b.root, project)
}

func stateOf(keys map[string]bool) stateRead {
	return stateRead{state: facts.StatePresent, projects: keys}
}

func identity(p string) string { return p }

func TestRepositoryRoot(t *testing.T) {
	t.Run("no repository", func(t *testing.T) {
		b := newTrustBed(t)
		project := b.dir(t, "user/projects/app")
		if got := b.repo(t, project); got.found || got.unknown {
			t.Fatalf("repo = %+v, want none", got)
		}
	})
	t.Run("the project is the root", func(t *testing.T) {
		b := newTrustBed(t)
		b.git(t, "user/projects/app")
		project := b.path("user/projects/app")
		if got := b.repo(t, project); !got.found || got.root != project || got.levels != 0 {
			t.Fatalf("repo = %+v", got)
		}
	})
	t.Run("a subdirectory of a repository", func(t *testing.T) {
		b := newTrustBed(t)
		b.git(t, "user/projects/repo")
		project := b.dir(t, "user/projects/repo/packages/app")
		if got := b.repo(t, project); !got.found || got.root != b.path("user/projects/repo") || got.levels != 2 {
			t.Fatalf("repo = %+v", got)
		}
	})
	t.Run("the nearest repository wins", func(t *testing.T) {
		b := newTrustBed(t)
		b.git(t, "user/projects/outer")
		b.git(t, "user/projects/outer/vendor/inner")
		project := b.dir(t, "user/projects/outer/vendor/inner/src")
		if got := b.repo(t, project); got.root != b.path("user/projects/outer/vendor/inner") {
			t.Fatalf("repo = %+v", got)
		}
	})
	t.Run("the home directory can be the root", func(t *testing.T) {
		b := newTrustBed(t)
		b.git(t, "user")
		if got := b.repo(t, b.dir(t, "user/projects/app")); got.root != b.home {
			t.Fatalf("repo = %+v", got)
		}
	})
	t.Run("a repository at the platform root", func(t *testing.T) {
		b := newTrustBed(t)
		b.git(t, "")
		if got := b.repo(t, b.dir(t, "user/app")); got.root != b.root {
			t.Fatalf("repo = %+v, want the platform root", got)
		}
	})
}

func TestGitFileUnknown(t *testing.T) {
	tests := []struct {
		name  string
		setup func(t *testing.T, b *trustBed, project string)
		// reason is why trust is not decided: a .git file is the worktree or submodule case, which
		// may keep its trust in a main checkout (ADR 0015); the other cases stay as ADR 0005 has them.
		reason facts.Reason
	}{
		{"a worktree or submodule file", func(t *testing.T, _ *trustBed, project string) {
			must(t, os.WriteFile(filepath.Join(project, ".git"), []byte("gitdir: /elsewhere"), 0o600))
		}, facts.ReasonGitfileMainCheckout},
		{"a symbolic link", func(t *testing.T, b *trustBed, project string) {
			must(t, os.Symlink(b.dir(t, "elsewhere/.git"), filepath.Join(project, ".git")))
		}, facts.ReasonRepositoryRootUnknown},
		{"a dangling symbolic link", func(t *testing.T, b *trustBed, project string) {
			must(t, os.Symlink(b.path("nowhere"), filepath.Join(project, ".git")))
		}, facts.ReasonRepositoryRootUnknown},
		{"a file above the project hides a directory above it", func(t *testing.T, b *trustBed, project string) {
			b.git(t, "user")
			must(t, os.WriteFile(filepath.Join(filepath.Dir(project), ".git"), nil, 0o600))
		}, facts.ReasonGitfileMainCheckout},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			b := newTrustBed(t)
			project := b.dir(t, "user/projects/app")
			tt.setup(t, b, project)
			got := b.repo(t, project)
			if !got.unknown || got.found {
				t.Fatalf("repo = %+v, want unknown", got)
			}
			trust := resolveTrust(got, stateOf(map[string]bool{project: true}), project, project, b.home, identity)
			if trust.State != claudecode.TrustUnknown || trust.Reason != tt.reason {
				t.Fatalf("trust = %+v, want unknown with %s; a flag must not decide when the root is unknown", trust, tt.reason)
			}
		})
	}
	t.Run("an unreadable entry", func(t *testing.T) {
		if os.Geteuid() == 0 {
			t.Skip("root reads everything")
		}
		b := newTrustBed(t)
		project := b.dir(t, "user/projects/app")
		must(t, os.Chmod(project, 0))
		defer func() { _ = os.Chmod(project, 0o755) }()
		if got := b.repo(t, project); !got.unknown {
			t.Fatalf("repo = %+v, want unknown", got)
		}
	})
}

func TestDepthCap(t *testing.T) {
	nest := func(levels int) string { return strings.Repeat("d/", levels-1) + "d" }
	// The platform root is the 64th directory checked when the project is 63 levels below it.
	b := newTrustBed(t)
	b.git(t, "")
	atCap := b.dir(t, nest(63))
	if got := b.repo(t, atCap); !got.found || got.root != b.root {
		t.Errorf("63 levels below the root: %+v, want the root found", got)
	}
	b = newTrustBed(t)
	b.git(t, "")
	past := b.dir(t, nest(64))
	got := b.repo(t, past)
	if !got.unknown || got.found {
		t.Errorf("64 levels below the root: %+v, want unknown (a repository above the cap is not 'no repository')", got)
	}
	trust := resolveTrust(got, stateOf(map[string]bool{past: true, b.root: true}), past, past, b.home, identity)
	if trust.State != claudecode.TrustUnknown || trust.Reason != facts.ReasonRepositoryRootUnknown {
		t.Errorf("trust = %+v", trust)
	}
	b = newTrustBed(t)
	deep := b.dir(t, nest(70))
	if got := b.repo(t, deep); !got.unknown {
		t.Errorf("a deep project with no repository: %+v, want unknown, not none", got)
	}
}

func TestWalkStopsAtRoot(t *testing.T) {
	outer := tempDir(t)
	must(t, os.MkdirAll(filepath.Join(outer, ".git"), 0o755))
	root := filepath.Join(outer, "platform")
	project := filepath.Join(root, "user", "app")
	must(t, os.MkdirAll(project, 0o755))
	var seen []string
	fsys := safefs.New(nil, ancestorPaths(root, project), safefs.Options{Observe: func(_ safefs.Op, p string) { seen = append(seen, p) }})
	if got := findRepository(fsys, root, project); got.found || got.unknown {
		t.Fatalf("repo = %+v; a repository above the platform root must not be seen", got)
	}
	for _, p := range seen {
		if !strings.HasPrefix(p, root+string(filepath.Separator)) {
			t.Errorf("lstat outside the platform root: %q", p)
		}
	}
	if want := []string{
		filepath.Join(project, ".git"), filepath.Join(root, "user", ".git"), filepath.Join(root, ".git"),
	}; !slices.Equal(seen, want) {
		t.Errorf("checked %v, want %v", seen, want)
	}
}

func TestTrustKey(t *testing.T) {
	b := newTrustBed(t)
	b.git(t, "user/projects/repo")
	project := b.dir(t, "user/projects/repo/sub")
	repo := b.repo(t, project)
	root := b.path("user/projects/repo")

	got := resolveTrust(repo, stateOf(map[string]bool{root: true}), project, project, b.home, identity)
	if got.State != claudecode.Trusted || got.Key != root {
		t.Errorf("the repository root's flag decides: %+v", got)
	}
	got = resolveTrust(repo, stateOf(map[string]bool{root: true}), project, project, b.home, func(string) string { return "~/repo" })
	if got.Key != "~/repo" || got.StateKey != root {
		t.Errorf("display and matched state keys differ: %+v", got)
	}
	got = resolveTrust(repo, stateOf(map[string]bool{project: true}), project, project, b.home, identity)
	if got.State != claudecode.NotTrusted {
		t.Errorf("a flag on the subdirectory does not apply inside a repository: %+v", got)
	}

	plain := newTrustBed(t)
	app := plain.dir(t, "user/projects/app")
	none := plain.repo(t, app)
	got = resolveTrust(none, stateOf(map[string]bool{app: true}), app, app, plain.home, identity)
	if got.State != claudecode.Trusted || got.Key != app {
		t.Errorf("without a repository the project itself is the key: %+v", got)
	}

	t.Run("held for one session only", func(t *testing.T) {
		for name, key := range map[string]string{
			"the home directory": plain.home, "the parent of home": plain.root, "an ancestor of home": "/",
		} {
			got := resolveTrust(repoResult{found: true, root: key}, stateOf(map[string]bool{key: true}), key, key, plain.home, identity)
			if got.State != claudecode.TrustUnknown || got.Reason != facts.ReasonTrustNotPersisted {
				t.Errorf("%s: %+v", name, got)
			}
		}
		sibling := plain.dir(t, "usr2")
		got := resolveTrust(repoResult{}, stateOf(map[string]bool{sibling: true}), sibling, sibling, plain.home, identity)
		if got.State != claudecode.Trusted {
			t.Errorf("a directory beside home is persisted: %+v", got)
		}
	})
}

func TestTrustLookup(t *testing.T) {
	project := "/r/user/projects/app"
	tests := []struct {
		name   string
		state  stateRead
		want   claudecode.TrustState
		reason facts.Reason
	}{
		{"true", stateOf(map[string]bool{project: true}), claudecode.Trusted, ""},
		{"false", stateOf(map[string]bool{project: false}), claudecode.NotTrusted, ""},
		{"not listed", stateOf(map[string]bool{"/r/other": true}), claudecode.NotTrusted, ""},
		{"no projects", stateOf(map[string]bool{}), claudecode.NotTrusted, ""},
		{"a parent flag does not apply", stateOf(map[string]bool{"/r/user/projects": true, "/r/user": true}), claudecode.NotTrusted, ""},
		{"a child flag does not apply", stateOf(map[string]bool{project + "/sub": true}), claudecode.NotTrusted, ""},
		{"exact false beside a parent true", stateOf(map[string]bool{project: false, "/r/user/projects": true}), claudecode.NotTrusted, ""},
		{"a prefix that is not a parent", stateOf(map[string]bool{project + "2": true}), claudecode.NotTrusted, ""},
		{"missing state file", stateRead{state: facts.StateNotFound}, claudecode.TrustUnknown, facts.ReasonStateFileNotFound},
		{"malformed state file", stateRead{state: facts.StateUnknown, reason: facts.ReasonMalformed}, claudecode.TrustUnknown, facts.ReasonMalformed},
		{"over-limit state file", stateRead{state: facts.StateUnknown, reason: facts.ReasonOverLimit}, claudecode.TrustUnknown, facts.ReasonOverLimit},
		{"unreadable state file", stateRead{state: facts.StateUnknown, reason: facts.ReasonUnreadable}, claudecode.TrustUnknown, facts.ReasonUnreadable},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := resolveTrust(repoResult{}, tt.state, project, project, "/r/home", identity)
			if got.State != tt.want || got.Reason != tt.reason {
				t.Fatalf("trust = %+v, want %s %q", got, tt.want, tt.reason)
			}
		})
	}
}

func TestTrustKeyForms(t *testing.T) {
	canonical, named := "/r/real/app", "/r/user/link-to-app"
	t.Run("the flag under the canonical form", func(t *testing.T) {
		got := resolveTrust(repoResult{}, stateOf(map[string]bool{canonical: true}), named, canonical, "/r/home", identity)
		if got.State != claudecode.Trusted {
			t.Errorf("%+v", got)
		}
	})
	t.Run("the flag under the form as named", func(t *testing.T) {
		got := resolveTrust(repoResult{}, stateOf(map[string]bool{named: true}), named, canonical, "/r/home", identity)
		if got.State != claudecode.Trusted {
			t.Errorf("%+v", got)
		}
	})
	t.Run("false under one form and true under the other", func(t *testing.T) {
		got := resolveTrust(repoResult{}, stateOf(map[string]bool{canonical: false, named: true}), named, canonical, "/r/home", identity)
		if got.State != claudecode.Trusted {
			t.Errorf("%+v; a true at either exact form is trusted", got)
		}
	})
	t.Run("the repository root reached through the named path", func(t *testing.T) {
		repo := repoResult{found: true, root: "/r/real", levels: 1}
		got := resolveTrust(repo, stateOf(map[string]bool{"/r/user": true}), named, canonical, "/r/home", identity)
		if got.State != claudecode.Trusted {
			t.Errorf("%+v; the named path's directory at the same distance is the other form", got)
		}
		got = resolveTrust(repo, stateOf(map[string]bool{"/r/user/link-to-app": true}), named, canonical, "/r/home", identity)
		if got.State != claudecode.NotTrusted {
			t.Errorf("%+v; the project's own named path is not the repository root's key", got)
		}
	})
	t.Run("a named path too short for the distance", func(t *testing.T) {
		repo := repoResult{found: true, root: "/r/real", levels: 5}
		got := resolveTrust(repo, stateOf(map[string]bool{}), "/a", canonical, "/r/home", identity)
		if got.State != claudecode.NotTrusted {
			t.Errorf("%+v", got)
		}
	})
}

func TestTrustKeyAmbiguous(t *testing.T) {
	project := "/r/user/proj"
	tests := []struct {
		name  string
		keys  map[string]bool
		path  string
		want  claudecode.TrustState
		extra facts.Reason
	}{
		{"a key that differs only in case", map[string]bool{"/r/user/PROJ": true}, project, claudecode.TrustUnknown, facts.ReasonTrustKeyAmbiguous},
		{"exact false beside a case match", map[string]bool{project: false, "/r/user/Proj": true}, project, claudecode.TrustUnknown, facts.ReasonTrustKeyAmbiguous},
		{"exact true beside a case match", map[string]bool{project: true, "/r/user/Proj": false}, project, claudecode.Trusted, ""},
		{"a non-ASCII path with no exact match", map[string]bool{}, "/r/user/café", claudecode.TrustUnknown, facts.ReasonTrustKeyAmbiguous},
		{"a non-ASCII path with an exact true", map[string]bool{"/r/user/café": true}, "/r/user/café", claudecode.Trusted, ""},
		{"a different name is simply not trusted", map[string]bool{"/r/user/proj2": true}, project, claudecode.NotTrusted, ""},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := resolveTrust(repoResult{}, stateOf(tt.keys), tt.path, tt.path, "/r/home", identity)
			if got.State != tt.want || got.Reason != tt.extra {
				t.Fatalf("trust = %+v, want %s %q", got, tt.want, tt.extra)
			}
		})
	}
}

// TestFR415GitfileBound checks the repository search when the nearest .git is a regular file: the
// folder holding it bounds discovery, trust and local settings stay unknown with their own reason,
// and nothing is opened. A link or a folder one level up changes nothing for the other cases.
func TestFR415GitfileBound(t *testing.T) {
	b := newTrustBed(t)
	project := b.dir(t, "user/repo/app")
	must(t, os.WriteFile(b.path("user/repo/.git"), []byte("gitdir: /elsewhere\n"), 0o644))
	got := b.repo(t, project)
	top, ok := got.top()
	if got.found || !got.unknown || !got.gitfile || !ok || top != b.path("user/repo") || got.levels != 1 {
		t.Fatalf("a .git file: %+v, top %q %v", got, top, ok)
	}
	if got.unknownReason() != facts.ReasonGitfileMainCheckout {
		t.Errorf("reason %q, want gitfile-main-checkout", got.unknownReason())
	}
	for _, seen := range b.seen {
		if strings.HasPrefix(seen, "open ") || strings.HasPrefix(seen, "readlink ") || strings.HasPrefix(seen, "readdir ") {
			t.Errorf("the search did more than lstat: %s", seen)
		}
	}

	// A .git file in the project itself bounds at the project.
	own := b.dir(t, "user/own")
	must(t, os.WriteFile(filepath.Join(own, ".git"), []byte("gitdir: x\n"), 0o644))
	if got := b.repo(t, own); !got.gitfile || got.bound != own || got.levels != 0 {
		t.Errorf("a .git file in the project: %+v", got)
	}

	// A link is not a file: the repository stays unknown for the old reason, with no bound.
	linked := b.dir(t, "user/linked/app")
	must(t, os.Symlink(b.dir(t, "user/real-git"), b.path("user/linked/.git")))
	got = b.repo(t, linked)
	if got.gitfile || !got.unknown || got.unknownReason() != facts.ReasonRepositoryRootUnknown {
		t.Errorf("a .git link: %+v", got)
	}
	if _, ok := got.top(); ok {
		t.Error("a .git link must not bound discovery")
	}

	// A .git folder closer to the project than a .git file wins, as the nearest decides.
	nested := b.dir(t, "user/outer/inner/app")
	must(t, os.WriteFile(b.path("user/outer/.git"), []byte("gitdir: x\n"), 0o644))
	b.git(t, "user/outer/inner")
	if got := b.repo(t, nested); !got.found || got.gitfile || got.root != b.path("user/outer/inner") {
		t.Errorf("a nearer .git folder: %+v", got)
	}
}

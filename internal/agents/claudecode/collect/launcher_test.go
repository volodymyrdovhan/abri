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

// launcherBed is a fixture tree with a home and a collector whose metadata paths are the
// launcher candidates of the given directories.
type launcherBed struct {
	root string
	home string
	seen []string
}

func newLauncherBed(t *testing.T) *launcherBed {
	t.Helper()
	b := &launcherBed{root: tempDir(t)}
	b.home = filepath.Join(b.root, "user")
	return b
}

func (b *launcherBed) path(rel string) string { return filepath.Join(b.root, filepath.FromSlash(rel)) }

// version lays a native install: a version file, and a launcher link to it.
func (b *launcherBed) version(t *testing.T, v string) {
	t.Helper()
	writeFile(t, b.path("user/.local/share/claude/versions/"+v), "binary")
}

func (b *launcherBed) link(t *testing.T, target, link string) {
	t.Helper()
	must(t, os.MkdirAll(filepath.Dir(b.path(link)), 0o755))
	must(t, os.Symlink(target, b.path(link)))
}

func (b *launcherBed) run(t *testing.T, env map[string]string) ([]facts.Launcher, claudecode.VersionChoice) {
	t.Helper()
	row, _ := claudecode.For(platform.MacOS)
	anchors := fake.New(b.root, platform.MacOS)
	dirs := launcherDirs(env, anchors, row)
	opts := safefs.Options{Observe: func(op safefs.Op, p string) { b.seen = append(b.seen, string(op)+" "+p) }}
	c := &collector{anchors: anchors, fs: safefs.New(nil, launcherPaths(dirs), opts), opts: opts}
	return c.readLaunchers(dirs)
}

func (b *launcherBed) pathEnv(dirs ...string) map[string]string {
	abs := make([]string, len(dirs))
	for i, d := range dirs {
		abs[i] = b.path(d)
	}
	return map[string]string{"PATH": strings.Join(abs, string(os.PathListSeparator))}
}

func TestLauncherNative(t *testing.T) {
	b := newLauncherBed(t)
	b.version(t, "2.1.292")
	b.link(t, "../share/claude/versions/2.1.292", "user/.local/bin/claude")
	ls, choice := b.run(t, b.pathEnv("user/.local/bin"))
	if len(ls) != 1 || ls[0].Kind != facts.LauncherNative || ls[0].Version != "2.1.292" ||
		ls[0].Source != "link-target" || ls[0].Evidence != facts.EvidenceInferred || ls[0].State != facts.StatePresent {
		t.Fatalf("launchers = %+v", ls)
	}
	if ls[0].Path != "~/.local/bin/claude" {
		t.Errorf("path = %q", ls[0].Path)
	}
	if choice.Version != "2.1.292" || choice.State != facts.StatePresent || choice.Launcher != ls[0].Path {
		t.Errorf("choice = %+v", choice)
	}
	for _, seen := range b.seen {
		if !strings.HasPrefix(seen, "lstat ") && !strings.HasPrefix(seen, "readlink ") {
			t.Errorf("only lstat and readlink are allowed, saw %q", seen)
		}
	}
	// An absolute link target works the same.
	abs := newLauncherBed(t)
	abs.version(t, "2.1.300")
	abs.link(t, abs.path("user/.local/share/claude/versions/2.1.300"), "user/.local/bin/claude")
	if _, choice := abs.run(t, abs.pathEnv("user/.local/bin")); choice.Version != "2.1.300" {
		t.Errorf("absolute target: %+v", choice)
	}
}

func TestLauncherUnmapped(t *testing.T) {
	tests := []struct {
		name   string
		setup  func(t *testing.T, b *launcherBed)
		reason facts.Reason
	}{
		{"another file of the npm package", func(t *testing.T, b *launcherBed) {
			writeFile(t, b.path("usr/local/lib/node_modules/@anthropic-ai/claude-code/cli.js"), "")
			b.link(t, "../lib/node_modules/@anthropic-ai/claude-code/cli.js", "usr/local/bin/claude")
		}, facts.ReasonLauncherUnmapped},
		{"the npm package under another prefix", func(t *testing.T, b *launcherBed) {
			writeFile(t, b.path("opt/lib/node_modules/@anthropic-ai/claude-code/bin/claude.exe"), "")
			b.link(t, b.path("opt/lib/node_modules/@anthropic-ai/claude-code/bin/claude.exe"), "usr/local/bin/claude")
		}, facts.ReasonLauncherUnmapped},
		{"a cask under another prefix", func(t *testing.T, b *launcherBed) {
			writeFile(t, b.path("opt/homebrew/Caskroom/claude-code/2.1.292/claude"), "")
			b.link(t, b.path("opt/homebrew/Caskroom/claude-code/2.1.292/claude"), "usr/local/bin/claude")
		}, facts.ReasonLauncherUnmapped},
		{"another program of a cask version", func(t *testing.T, b *launcherBed) {
			writeFile(t, b.path("usr/local/Caskroom/claude-code/2.1.292/other"), "")
			b.link(t, "../Caskroom/claude-code/2.1.292/other", "usr/local/bin/claude")
		}, facts.ReasonLauncherUnmapped},
		{"a script, not a link", func(t *testing.T, b *launcherBed) {
			writeFile(t, b.path("usr/local/bin/claude"), "#!/bin/sh\nexec real")
		}, facts.ReasonLauncherUnmapped},
		{"a dangling link", func(t *testing.T, b *launcherBed) {
			b.link(t, "../share/claude/versions/2.1.292", "usr/local/bin/claude")
		}, facts.ReasonLauncherUnmapped},
		{"a link to a link is not followed", func(t *testing.T, b *launcherBed) {
			b.version(t, "2.1.292")
			b.link(t, "../share/claude/versions/2.1.292", "user/.local/bin/real")
			b.link(t, b.path("user/.local/bin/real"), "usr/local/bin/claude")
		}, facts.ReasonLauncherUnmapped},
		{"a directory", func(t *testing.T, b *launcherBed) {
			must(t, os.MkdirAll(b.path("usr/local/bin/claude"), 0o755))
		}, facts.ReasonLauncherUnmapped},
		{"the versions directory without a version", func(t *testing.T, b *launcherBed) {
			must(t, os.MkdirAll(b.path("user/.local/share/claude/versions"), 0o755))
			b.link(t, "../../user/.local/share/claude/versions", "usr/local/bin/claude")
		}, facts.ReasonLauncherUnmapped},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			b := newLauncherBed(t)
			tt.setup(t, b)
			ls, choice := b.run(t, b.pathEnv("usr/local/bin"))
			if len(ls) != 1 || ls[0].Kind != facts.LauncherUnmapped || ls[0].Version != "unknown" ||
				ls[0].State != facts.StateUnknown || ls[0].Reason != tt.reason || ls[0].Evidence != facts.EvidenceUnknown {
				t.Fatalf("launchers = %+v", ls)
			}
			if choice.Version != "" || choice.State != facts.StateUnknown || choice.Reason != tt.reason {
				t.Errorf("choice = %+v; no version may be claimed", choice)
			}
		})
	}
	t.Run("no launcher at all", func(t *testing.T) {
		b := newLauncherBed(t)
		ls, choice := b.run(t, b.pathEnv("user/.local/bin"))
		if len(ls) != 0 || choice.Reason != facts.ReasonNoLauncherFound || choice.State != facts.StateUnknown {
			t.Fatalf("launchers %+v, choice %+v", ls, choice)
		}
	})
}

// npmInstall lays a global npm install under usr/local; an empty manifest lays no package.json.
func (b *launcherBed) npmInstall(t *testing.T, manifest string) {
	t.Helper()
	const pkg = "usr/local/lib/node_modules/@anthropic-ai/claude-code/"
	writeFile(t, b.path(pkg+"bin/claude.exe"), "binary")
	if manifest != "" {
		writeFile(t, b.path(pkg+"package.json"), manifest)
	}
	b.link(t, "../lib/node_modules/@anthropic-ai/claude-code/bin/claude.exe", "usr/local/bin/claude")
}

func npmManifest(version string) string {
	return `{"name":"@anthropic-ai/claude-code","version":` + version + `}`
}

func TestLauncherLayouts(t *testing.T) {
	mapped := []struct {
		name, kind, source string
		setup              func(t *testing.T, b *launcherBed)
	}{
		{"a Homebrew cask", facts.LauncherHomebrew, "link-target", func(t *testing.T, b *launcherBed) {
			writeFile(t, b.path("usr/local/Caskroom/claude-code/2.1.345/claude"), "binary")
			b.link(t, b.path("usr/local/Caskroom/claude-code/2.1.345/claude"), "usr/local/bin/claude")
		}},
		{"a global npm install", facts.LauncherNPM, "package-metadata", func(t *testing.T, b *launcherBed) {
			b.npmInstall(t, npmManifest(`"2.1.345"`))
		}},
	}
	for _, tt := range mapped {
		t.Run(tt.name, func(t *testing.T) {
			b := newLauncherBed(t)
			tt.setup(t, b)
			ls, choice := b.run(t, b.pathEnv("usr/local/bin"))
			if len(ls) != 1 || ls[0].Kind != tt.kind || ls[0].Version != "2.1.345" || ls[0].Source != tt.source ||
				ls[0].Evidence != facts.EvidenceInferred || ls[0].State != facts.StatePresent {
				t.Fatalf("launchers = %+v", ls)
			}
			if choice.Version != "2.1.345" || choice.Source != tt.source {
				t.Errorf("choice = %+v", choice)
			}
		})
	}

	esc := string(rune(0x1b))
	unknown := []struct {
		name, kind string
		reason     facts.Reason
		setup      func(t *testing.T, b *launcherBed)
	}{
		{"a dangling cask link", facts.LauncherUnmapped, facts.ReasonLauncherUnmapped, func(t *testing.T, b *launcherBed) {
			b.link(t, "../Caskroom/claude-code/2.1.345/claude", "usr/local/bin/claude")
		}},
		{"a dangling npm link", facts.LauncherUnmapped, facts.ReasonLauncherUnmapped, func(t *testing.T, b *launcherBed) {
			b.link(t, "../lib/node_modules/@anthropic-ai/claude-code/bin/claude.exe", "usr/local/bin/claude")
		}},
		{"a cask folder that is no version", facts.LauncherHomebrew, facts.ReasonUnparseable, func(t *testing.T, b *launcherBed) {
			writeFile(t, b.path("usr/local/Caskroom/claude-code/latest/claude"), "")
			b.link(t, "../Caskroom/claude-code/latest/claude", "usr/local/bin/claude")
		}},
		{"a hostile cask folder", facts.LauncherHomebrew, facts.ReasonUnparseable, func(t *testing.T, b *launcherBed) {
			writeFile(t, b.path("usr/local/Caskroom/claude-code/2.1.345"+esc+"[31m/claude"), "")
			b.link(t, "../Caskroom/claude-code/2.1.345"+esc+"[31m/claude", "usr/local/bin/claude")
		}},
		{"no package.json", facts.LauncherNPM, facts.ReasonVersionNotRecorded, func(t *testing.T, b *launcherBed) {
			b.npmInstall(t, "")
		}},
		{"an oversized package.json", facts.LauncherNPM, facts.ReasonOverLimit, func(t *testing.T, b *launcherBed) {
			b.npmInstall(t, npmManifest(`"2.1.345"`)+strings.Repeat(" ", maxPackageManifest))
		}},
		{"a broken package.json", facts.LauncherNPM, facts.ReasonMalformed, func(t *testing.T, b *launcherBed) {
			b.npmInstall(t, `{"name":`)
		}},
		{"a version that is not a string", facts.LauncherNPM, facts.ReasonMalformed, func(t *testing.T, b *launcherBed) {
			b.npmInstall(t, npmManifest(`2`))
		}},
		{"no version", facts.LauncherNPM, facts.ReasonVersionNotRecorded, func(t *testing.T, b *launcherBed) {
			b.npmInstall(t, `{"name":"@anthropic-ai/claude-code"}`)
		}},
		{"a non-numeric version", facts.LauncherNPM, facts.ReasonUnparseable, func(t *testing.T, b *launcherBed) {
			b.npmInstall(t, npmManifest(`"latest"`))
		}},
		{"a hostile version", facts.LauncherNPM, facts.ReasonUnparseable, func(t *testing.T, b *launcherBed) {
			b.npmInstall(t, npmManifest(`"2.1.345\u001b[31m"`))
		}},
		{"another package's name", facts.LauncherUnmapped, facts.ReasonLauncherUnmapped, func(t *testing.T, b *launcherBed) {
			b.npmInstall(t, `{"name":"other","version":"2.1.345"}`)
		}},
		{"a package.json that leads out of the package", facts.LauncherNPM, facts.ReasonOutsideScope, func(t *testing.T, b *launcherBed) {
			b.npmInstall(t, "")
			writeFile(t, b.path("elsewhere.json"), npmManifest(`"2.1.345"`))
			b.link(t, b.path("elsewhere.json"), "usr/local/lib/node_modules/@anthropic-ai/claude-code/package.json")
		}},
	}
	for _, tt := range unknown {
		t.Run(tt.name, func(t *testing.T) {
			b := newLauncherBed(t)
			tt.setup(t, b)
			ls, choice := b.run(t, b.pathEnv("usr/local/bin"))
			if len(ls) != 1 || ls[0].Kind != tt.kind || ls[0].Version != "unknown" || ls[0].Reason != tt.reason ||
				ls[0].State != facts.StateUnknown || ls[0].Evidence != facts.EvidenceUnknown {
				t.Fatalf("launchers = %+v", ls)
			}
			if choice.Version != "" || choice.Reason != tt.reason {
				t.Errorf("choice = %+v; no version may be claimed", choice)
			}
		})
	}
}

func TestLauncherPath(t *testing.T) {
	b := newLauncherBed(t)
	b.version(t, "2.1.292")
	b.version(t, "2.1.200")
	b.link(t, "../share/claude/versions/2.1.292", "user/.local/bin/claude")
	b.link(t, b.path("user/.local/share/claude/versions/2.1.200"), "opt/homebrew/bin/claude")
	env := b.pathEnv("user/.local/bin", "opt/homebrew/bin")

	t.Run("every launcher is listed in PATH order and the first supplies the version", func(t *testing.T) {
		ls, choice := b.run(t, env)
		if len(ls) != 2 || ls[0].Version != "2.1.292" || ls[1].Version != "2.1.200" || choice.Version != "2.1.292" {
			t.Fatalf("launchers = %+v, choice = %+v", ls, choice)
		}
	})
	t.Run("the order is the PATH order", func(t *testing.T) {
		ls, choice := b.run(t, b.pathEnv("opt/homebrew/bin", "user/.local/bin"))
		if ls[0].Version != "2.1.200" || choice.Version != "2.1.200" {
			t.Fatalf("launchers = %+v, choice = %+v", ls, choice)
		}
	})
	t.Run("relative, empty and repeated entries are ignored", func(t *testing.T) {
		e := map[string]string{"PATH": strings.Join([]string{"", "bin", "./bin", b.path("user/.local/bin"), b.path("user/.local/bin") + "/", ""}, ":")}
		ls, _ := b.run(t, e)
		if len(ls) != 1 {
			t.Fatalf("launchers = %+v", ls)
		}
	})
	t.Run("a PATH with only relative entries finds nothing and does not fall back", func(t *testing.T) {
		ls, choice := b.run(t, map[string]string{"PATH": "bin:./x"})
		if len(ls) != 0 || choice.Reason != facts.ReasonNoLauncherFound {
			t.Fatalf("launchers = %+v, choice = %+v", ls, choice)
		}
	})
	t.Run("no PATH uses the table's directories", func(t *testing.T) {
		ls, _ := b.run(t, nil)
		if len(ls) != 2 || ls[0].Path != "~/.local/bin/claude" || ls[1].Path != "/opt/homebrew/bin/claude" {
			t.Fatalf("launchers = %+v", ls)
		}
	})
	t.Run("an install directory not behind a launcher is ignored", func(t *testing.T) {
		stale := newLauncherBed(t)
		stale.version(t, "2.1.999")
		ls, choice := stale.run(t, stale.pathEnv("user/.local/bin"))
		if len(ls) != 0 || choice.Version != "" {
			t.Fatalf("launchers = %+v, choice = %+v", ls, choice)
		}
	})
}

func TestLauncherDirs(t *testing.T) {
	row, _ := claudecode.For(platform.MacOS)
	anchors := fake.New("/r", platform.MacOS)
	got := launcherDirs(nil, anchors, row)
	want := []string{"/r/user/.local/bin", "/r/opt/homebrew/bin", "/r/usr/local/bin"}
	if !slices.Equal(got, want) {
		t.Errorf("default directories = %v, want %v", got, want)
	}
}

func TestVersionSyntax(t *testing.T) {
	for v, ok := range map[string]bool{
		"2.1.292": true, "2.1": true, "10.20.30.40": true, "2": false, "2.1.2.3.4": false, "2.1.x": false,
		"v2.1.292": false, "2.1.292-beta": false, "": false, "2..1": false, ".2.1": false, "\t2.1.292": false,
		"2.1.292\n": false, "2.1.١": false,
	} {
		if got := versionSyntax.MatchString(v); got != ok {
			t.Errorf("%q: valid = %v, want %v", v, got, ok)
		}
	}
}

func TestHostileTarget(t *testing.T) {
	esc, bidi := string(rune(0x1b)), string(rune(0x202e))
	for name, version := range map[string]string{
		"an escape sequence": "2.1.292" + esc + "[31m", "a bidirectional control": "2.1." + bidi + "292",
		"a newline": "2.1.292\n9.9.9", "text": "latest",
	} {
		t.Run(name, func(t *testing.T) {
			b := newLauncherBed(t)
			b.version(t, version)
			b.link(t, "../share/claude/versions/"+version, "user/.local/bin/claude")
			ls, choice := b.run(t, b.pathEnv("user/.local/bin"))
			if len(ls) != 1 || ls[0].State != facts.StateUnknown || ls[0].Reason != facts.ReasonUnparseable || ls[0].Version != "unknown" {
				t.Fatalf("launchers = %+v", ls)
			}
			if choice.Version != "" || choice.Reason != facts.ReasonUnparseable {
				t.Errorf("choice = %+v; a hostile version must not become a version", choice)
			}
			for _, field := range []string{ls[0].Path, ls[0].Version, string(ls[0].Reason)} {
				if strings.Contains(field, esc) || strings.Contains(field, bidi) {
					t.Errorf("the link text reached a record field: %q", field)
				}
			}
		})
	}
}

func TestLauncherTargetLength(t *testing.T) {
	b := newLauncherBed(t)
	b.version(t, "2.1.292")
	// A short target parses; one over 4,096 bytes does not.
	short := b.path("user/.local/share/claude/versions/2.1.292")
	b.link(t, short, "user/.local/bin/claude")
	if _, choice := b.run(t, b.pathEnv("user/.local/bin")); choice.Version != "2.1.292" {
		t.Fatalf("a short target: %+v", choice)
	}
	long := newLauncherBed(t)
	long.version(t, "2.1.292")
	target := strings.Repeat("/.", maxLinkTarget) + long.path("user/.local/share/claude/versions/2.1.292")
	if len(target) <= maxLinkTarget {
		t.Fatal("test target is not long enough")
	}
	if err := os.MkdirAll(long.path("user/.local/bin"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(target, long.path("user/.local/bin/claude")); err != nil {
		t.Skipf("the file system refuses a long link: %v", err)
	}
	ls, choice := long.run(t, long.pathEnv("user/.local/bin"))
	if len(ls) != 1 || ls[0].Reason != facts.ReasonUnparseable || choice.Version != "" {
		t.Fatalf("a target over 4,096 bytes: %+v, %+v", ls, choice)
	}
}

func TestUpdatePerLauncher(t *testing.T) {
	b := newLauncherBed(t)
	b.version(t, "2.1.292")
	b.link(t, "../share/claude/versions/2.1.292", "user/.local/bin/claude")
	writeFile(t, b.path("usr/local/bin/claude"), "#!/bin/sh")
	ls, _ := b.run(t, b.pathEnv("user/.local/bin", "usr/local/bin"))
	if len(ls) != 2 || ls[0].Kind != facts.LauncherNative || ls[1].Kind != facts.LauncherUnmapped {
		t.Fatalf("each launcher carries its own kind for the update mode: %+v", ls)
	}
}

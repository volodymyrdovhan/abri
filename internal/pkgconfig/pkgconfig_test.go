package pkgconfig

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/volodymyrdovhan/abri/internal/agents/protect"
	"github.com/volodymyrdovhan/abri/internal/facts"
	"github.com/volodymyrdovhan/abri/internal/latest"
	"github.com/volodymyrdovhan/abri/internal/platform"
	"github.com/volodymyrdovhan/abri/internal/safefs"
)

// canary stands for a secret in every file the reader opens. No hold may carry it.
const canary = "CANARY-TOKEN-7f3a"

type fixture struct {
	root, home, project string
	opened              []string
}

func newFixture(t *testing.T) *fixture {
	t.Helper()
	root, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	f := &fixture{root: root, home: filepath.Join(root, "Users", "test"), project: filepath.Join(root, "work", "repo", "app")}
	for _, dir := range []string{f.home, f.project, filepath.Join(root, "work", "repo", ".git")} {
		if err := os.MkdirAll(dir, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	return f
}

func (f *fixture) write(t *testing.T, path, content string) string {
	t.Helper()
	if !filepath.IsAbs(path) {
		path = filepath.Join(f.home, path)
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

func (f *fixture) holds(prefix string) latest.Holds {
	credential := protect.Matcher([]facts.SensitiveLocation{
		{Anchor: protect.Home, Path: ".npmrc", Kind: "file"},
		{Anchor: protect.Home, Path: ".netrc", Kind: "file"},
		{Anchor: protect.Home, Path: ".aws/credentials", Kind: "file"},
	}, f.home)
	return Holds(Request{
		OS: platform.MacOS, Root: f.root, Home: f.home, Projects: []string{f.project}, Prefix: prefix,
		Protected: credential,
		Observe: func(op safefs.Op, path string) {
			if op == safefs.OpOpen {
				f.opened = append(f.opened, path)
			}
		},
	})
}

type want struct {
	npm, scoped, pypi facts.LatestReason
	scopes            []string
}

func check(t *testing.T, got latest.Holds, w want) {
	t.Helper()
	if got.NPM != w.npm || got.Scoped != w.scoped || got.PyPI != w.pypi || len(got.Scopes) != len(w.scopes) {
		t.Fatalf("holds %+v, want %+v", got, w)
	}
	for _, scope := range w.scopes {
		if got.Scopes[scope] == "" {
			t.Fatalf("scope %s is not held: %+v", scope, got)
		}
	}
	for scope := range got.Scopes {
		if strings.Contains(scope, canary) || strings.Contains(scope, "canary") {
			t.Fatalf("a value reached the holds: %+v", got)
		}
	}
}

// TestFR006Files checks each file and key, with public and custom values.
func TestFR006Files(t *testing.T) {
	custom, unreadable, credentials := facts.HeldCustomSource, facts.HeldUnreadableConfig, facts.HeldCredentials
	const pipConf = "Library/Application Support/pip/pip.conf"
	tests := []struct {
		name, path, content string
		want                want
	}{
		{"no files", "", "", want{}},
		{"npm public registry", ".npmrc", "registry=https://registry.npmjs.org/\ncache=/x/" + canary + "\n", want{}},
		{"npm public registry quoted with comment", ".npmrc", "\ufeffregistry = \"https://registry.npmjs.org\"\r\n; registry=https://" + canary + "\n", want{}},
		{"npm custom registry", ".npmrc", "registry=https://" + canary + ".example/\n", want{npm: custom}},
		{"npm registry with no value", ".npmrc", "registry\n", want{npm: custom}},
		{"npm registry from a variable", ".npmrc", "registry=${" + canary + "}\n", want{npm: custom}},
		{"npm key from a variable", ".npmrc", "${X}registry=a\n", want{npm: unreadable}},
		{"npm scope", ".npmrc", "@acme:registry=https://" + canary + "/\n@ok:registry=https://registry.npmjs.org/\n", want{scopes: []string{"@acme"}}},
		{"npm token for the public registry", ".npmrc", "//registry.npmjs.org/:_authToken=" + canary + "\n", want{scoped: credentials}},
		{"npm token for another host", ".npmrc", "//npm.example/:_authToken=" + canary + "\n", want{}},
		{"npm unscoped auth", ".npmrc", "_auth=" + canary + "\n", want{scoped: credentials}},
		{"npm moves its files", ".npmrc", "userconfig=/x/" + canary + "\n", want{npm: custom}},
		{"npm prefix", ".npmrc", "prefix=~/.npm-global\n", want{npm: custom}},
		{"global npmrc", "/usr/local/etc/npmrc", "registry=https://" + canary + "/\n", want{npm: custom}},
		{"homebrew npmrc", "/opt/homebrew/etc/npmrc", "registry=https://" + canary + "/\n", want{npm: custom}},
		{"pip public index", pipConf, "[global]\nindex-url = https://pypi.org/simple/\ntimeout = 60\n", want{}},
		{"pip custom index", pipConf, "[global]\nindex-url = https://u:" + canary + "@pkg.example/simple\n", want{pypi: custom}},
		{"pip underscore and colon", ".config/pip/pip.conf", "[install]\nEXTRA_INDEX_URL: https://" + canary + "/\n", want{pypi: custom}},
		{"pip continuation", ".pip/pip.conf", "[global]\nextra-index-url =\n    https://pypi.org/simple\n    https://" + canary + "/simple\n", want{pypi: custom}},
		{"pip find-links", pipConf, "[global]\nfind-links =\n  /tmp/" + canary + "\n", want{pypi: custom}},
		{"pip no-index", pipConf, "[global]\nno-index = yes\n", want{pypi: custom}},
		{"system pip", "/etc/pip.conf", "[global]\nindex-url=https://" + canary + "/\n", want{pypi: custom}},
		{"uv public", ".config/uv/uv.toml", "[[index]]\nurl = \"https://pypi.org/simple\"\n[pip]\nindex-url='https://pypi.org/simple'\n", want{}},
		{"uv index", ".config/uv/uv.toml", "[[index]]\nname = \"a\"\nurl = \"https://" + canary + "/simple\"\n", want{pypi: custom}},
		{"uv inline index", ".config/uv/uv.toml", "index = [{ url = \"https://" + canary + "\" }]\n", want{pypi: custom}},
		{"uv extra index array", ".config/uv/uv.toml", "extra-index-url = [\"https://pypi.org/simple\", \"https://" + canary + "\"]\n", want{pypi: custom}},
		{"uv default index", "/etc/uv/uv.toml", "default-index = \"https://" + canary + "\"\n", want{pypi: custom}},
		{"uv backslash is not parsed", ".config/uv/uv.toml", "cache-dir = \"C:\\\\" + canary + "\"\n", want{pypi: unreadable}},
		{"uv invalid", ".config/uv/uv.toml", "index-url = " + canary + " ]\n", want{pypi: unreadable}},
		{"npm NUL", ".npmrc", "a=\x00\n", want{npm: unreadable}},
		{"oversized", ".npmrc", strings.Repeat("#"+canary+"\n", 1<<17), want{npm: unreadable}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			f := newFixture(t)
			if tt.path != "" {
				path := tt.path
				if rest, ok := strings.CutPrefix(path, "/"); ok {
					path = filepath.Join(f.root, rest)
				}
				f.write(t, path, tt.content)
			}
			check(t, f.holds(""), tt.want)
		})
	}
}

// TestFR006ProjectAndPrefixFiles checks the project files, the ancestors and PREFIX.
func TestFR006ProjectAndPrefixFiles(t *testing.T) {
	custom, unreadable := facts.HeldCustomSource, facts.HeldUnreadableConfig
	t.Run("repository root npmrc", func(t *testing.T) {
		f := newFixture(t)
		f.write(t, filepath.Join(f.root, "work", "repo", ".npmrc"), "registry=https://"+canary+"/\n")
		check(t, f.holds(""), want{npm: custom})
	})
	t.Run("npmrc above the repository is not read", func(t *testing.T) {
		f := newFixture(t)
		above := f.write(t, filepath.Join(f.root, "work", ".npmrc"), "registry=https://registry.npmjs.org/\n")
		check(t, f.holds(""), want{npm: unreadable})
		for _, p := range f.opened {
			if p == above || p == filepath.Base(above) {
				t.Fatalf("opened %s", p)
			}
		}
	})
	t.Run("pyproject", func(t *testing.T) {
		f := newFixture(t)
		f.write(t, filepath.Join(f.project, "pyproject.toml"), "[project]\nname='x'\n[[tool.uv.index]]\nurl='https://"+canary+"'\n")
		check(t, f.holds(""), want{pypi: custom})
	})
	t.Run("pyproject dotted and inline", func(t *testing.T) {
		f := newFixture(t)
		f.write(t, filepath.Join(f.root, "work", "pyproject.toml"), "tool = { uv = { index-url = 'https://"+canary+"' } }\n")
		check(t, f.holds(""), want{pypi: custom})
	})
	t.Run("pyproject without uv", func(t *testing.T) {
		f := newFixture(t)
		f.write(t, filepath.Join(f.project, "pyproject.toml"), "[tool.ruff]\nexclude = [\"a\\\\b\"]\n")
		check(t, f.holds(""), want{})
	})
	t.Run("project uv.toml", func(t *testing.T) {
		f := newFixture(t)
		f.write(t, filepath.Join(f.project, "uv.toml"), "find-links = ['/x']\n")
		check(t, f.holds(""), want{pypi: custom})
	})
	t.Run("prefix", func(t *testing.T) {
		f := newFixture(t)
		f.write(t, filepath.Join(f.root, "opt", "node", "etc", "npmrc"), "registry=https://"+canary+"/\n")
		check(t, f.holds("/opt/node"), want{npm: custom})
		check(t, f.holds("relative"), want{npm: facts.HeldEnvironment})
	})
}

// TestFR007Protection checks that the one exception covers the .npmrc paths only, and that no
// link leads the reader to a protected file.
func TestFR007Protection(t *testing.T) {
	unreadable := facts.HeldUnreadableConfig
	link := func(t *testing.T, target, path string) {
		t.Helper()
		if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink(target, path); err != nil {
			t.Fatal(err)
		}
	}
	neverOpened := func(t *testing.T, f *fixture, secret string) {
		t.Helper()
		for _, p := range f.opened {
			if strings.HasSuffix(secret, p) {
				t.Fatalf("a protected file was opened: %s", p)
			}
		}
	}
	t.Run("npmrc linked to netrc", func(t *testing.T) {
		f := newFixture(t)
		secret := f.write(t, ".netrc", "password "+canary)
		link(t, secret, filepath.Join(f.home, ".npmrc"))
		check(t, f.holds(""), want{npm: unreadable})
		neverOpened(t, f, secret)
	})
	t.Run("pip.conf linked to a key store", func(t *testing.T) {
		f := newFixture(t)
		secret := f.write(t, ".aws/credentials", canary)
		link(t, secret, filepath.Join(f.home, ".pip", "pip.conf"))
		check(t, f.holds(""), want{pypi: unreadable})
		neverOpened(t, f, secret)
	})
	t.Run("pip.conf linked to npmrc", func(t *testing.T) {
		f := newFixture(t)
		secret := f.write(t, ".npmrc", "cache=x\n")
		link(t, secret, filepath.Join(f.home, ".pip", "pip.conf"))
		check(t, f.holds(""), want{pypi: unreadable})
	})
	t.Run("project npmrc in a key store", func(t *testing.T) {
		f := newFixture(t)
		f.project = filepath.Join(f.home, ".aws")
		f.write(t, filepath.Join(f.project, ".npmrc"), "cache=x\n")
		check(t, f.holds(""), want{npm: unreadable})
	})
	t.Run("hard link", func(t *testing.T) {
		f := newFixture(t)
		secret := f.write(t, ".netrc", "password "+canary)
		if err := os.Link(secret, filepath.Join(f.home, ".npmrc")); err != nil {
			t.Fatal(err)
		}
		check(t, f.holds(""), want{npm: unreadable})
	})
	t.Run("linked folder is followed", func(t *testing.T) {
		f := newFixture(t)
		f.write(t, "dotfiles/pip/pip.conf", "[global]\ntimeout=1\n")
		link(t, filepath.Join(f.home, "dotfiles"), filepath.Join(f.home, ".config"))
		check(t, f.holds(""), want{})
	})
	t.Run("a folder where a file should be", func(t *testing.T) {
		f := newFixture(t)
		if err := os.MkdirAll(filepath.Join(f.home, ".npmrc"), 0o755); err != nil {
			t.Fatal(err)
		}
		check(t, f.holds(""), want{npm: unreadable})
	})
	t.Run("unreadable", func(t *testing.T) {
		if os.Geteuid() == 0 {
			t.Skip("root reads every file")
		}
		f := newFixture(t)
		if err := os.Chmod(f.write(t, ".npmrc", "a=b\n"), 0); err != nil {
			t.Fatal(err)
		}
		check(t, f.holds(""), want{npm: unreadable})
	})
}

func FuzzParsers(f *testing.F) {
	for _, seed := range []string{"registry=x", "[global]\nindex-url = y\n  z", "[[tool.uv.index]]\nurl='a'", "index = [{url=1}]", "a.b.c = {d = [ {e='f'} ]}", "\xff\x00"} {
		f.Add([]byte(seed))
	}
	f.Fuzz(func(_ *testing.T, data []byte) {
		var h latest.Holds
		parseNPMRC(data, &h)
		parsePip(data, &h)
		parseUV(data, &h)
		parsePyproject(data, &h)
	})
}

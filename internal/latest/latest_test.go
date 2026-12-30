package latest

import (
	"fmt"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/volodymyrdovhan/abri/internal/facts"
)

func use(launcher, ref, fixed string) facts.PackageUse {
	return facts.PackageUse{Launcher: launcher, Reference: ref, Fixed: fixed, Lookup: true}
}

func names(s Selection) []string {
	var out []string
	for _, p := range s.Send {
		out = append(out, p.Registry+":"+p.Name)
	}
	return out
}

func reasons(s Selection) map[string]facts.LatestReason {
	out := map[string]facts.LatestReason{}
	for _, p := range s.Report(nil, time.Time{}).Packages {
		out[p.Registry+":"+p.Name] = p.Reason
	}
	return out
}

// TestFR005SendsOnlyValidNames checks the name grammars, normalisation and order.
func TestFR005SendsOnlyValidNames(t *testing.T) {
	got := names(Select([]facts.PackageUse{
		use("npx", "@scope/b@1.0.0", "no"),
		use("npx", "a@latest", "yes"),
		use("npx", "a", "yes"),
		use("uvx", "Zed_Tool.x==1.0", "no"),
		use("pipx run", "zed-tool-x", "yes"),
		use("npx", "..", "yes"),
		use("npx", ".hidden", "yes"),
		use("npx", "_x", "yes"),
		use("npx", "Upper", "yes"),
		use("npx", "<literal>", "yes"),
		use("npx", "<identity>-tool", "yes"),
		use("npx", "pkg-0123abcdef", "yes"),
		use("npx", strings.Repeat("a", 215), "yes"),
		use("npx", "unknown", "unknown"),
	}, nil, Holds{}))
	want := []string{"npm:@scope/b", "npm:a", "pypi:zed-tool-x"}
	if !slices.Equal(got, want) {
		t.Fatalf("send %v, want %v", got, want)
	}
}

// TestFR006HoldBack checks every hold, before duplicates are removed and in both orders.
func TestFR006HoldBack(t *testing.T) {
	base := []facts.PackageUse{use("npx", "a", "yes"), use("npx", "@s/b", "yes"), use("uvx", "c", "yes")}
	all := []string{"npm:@s/b", "npm:a", "pypi:c"}
	tests := []struct {
		name  string
		env   []string
		holds Holds
		extra facts.PackageUse
		want  []string
	}{
		{name: "nothing held", want: all},
		{name: "npm registry variable", env: []string{"npm_config_registry"}, want: []string{"pypi:c"}},
		{name: "upper case npm variable", env: []string{"NPM_CONFIG_@S:REGISTRY"}, want: []string{"pypi:c"}},
		{name: "npm userconfig", env: []string{"NPM_CONFIG_USERCONFIG"}, want: []string{"pypi:c"}},
		{name: "npm token variable", env: []string{"npm_config__authToken"}, want: []string{"npm:a", "pypi:c"}},
		{name: "unrelated npm variable", env: []string{"npm_config_loglevel"}, want: all},
		{name: "pip index", env: []string{"PIP_INDEX_URL"}, want: []string{"npm:@s/b", "npm:a"}},
		{name: "uv named index credentials", env: []string{"UV_INDEX_CORP_PASSWORD"}, want: []string{"npm:@s/b", "npm:a"}},
		{name: "uv strategy is no source", env: []string{"UV_INDEX_STRATEGY"}, want: all},
		{name: "XDG moves files", env: []string{"XDG_CONFIG_HOME"}, want: []string{"npm:@s/b", "npm:a"}},
		{name: "process HOME is not a move", env: []string{"HOME", "PATH"}, want: all},
		{name: "scope", holds: Holds{Scopes: map[string]facts.LatestReason{"@s": facts.HeldCustomSource}}, want: []string{"npm:a", "pypi:c"}},
		{name: "scoped", holds: Holds{Scoped: facts.HeldCredentials}, want: []string{"npm:a", "pypi:c"}},
		{name: "npm", holds: Holds{NPM: facts.HeldCustomSource}, want: []string{"pypi:c"}},
		{name: "pypi", holds: Holds{PyPI: facts.HeldCustomSource}, want: []string{"npm:@s/b", "npm:a"}},
		{name: "entry variable holds the ecosystem", extra: facts.PackageUse{Launcher: "npx", Reference: "z", Fixed: "yes", Lookup: true, EnvNames: []string{"npm_config_registry"}}, want: []string{"pypi:c"}},
		{name: "entry HOME holds its package", extra: facts.PackageUse{Launcher: "npx", Reference: "a", Fixed: "yes", Lookup: true, EnvNames: []string{"HOME"}}, want: []string{"npm:@s/b", "pypi:c"}},
		{name: "working directory", extra: facts.PackageUse{Launcher: "uvx", Reference: "c", Fixed: "yes", Lookup: true, WorkingDirectory: true}, want: []string{"npm:@s/b", "npm:a"}},
		{name: "unread settings", extra: facts.PackageUse{Launcher: "npx", Reference: "a", Fixed: "yes", Lookup: true, UnreadEnvironment: true}, want: []string{"npm:@s/b", "pypi:c"}},
		{name: "another occurrence with options", extra: facts.PackageUse{Launcher: "npx", Words: []string{"npx", "--registry", "u", "a"}}, want: []string{"npm:@s/b", "pypi:c"}},
		{name: "another occurrence not eligible", extra: facts.PackageUse{Launcher: "npx", Reference: "a", Fixed: "yes"}, want: []string{"npm:@s/b", "pypi:c"}},
		{name: "another launcher holds nothing", extra: facts.PackageUse{Launcher: "bunx", Reference: "a", Fixed: "yes", Unsupported: true}, want: all},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			for _, first := range []bool{true, false} {
				uses := slices.Clone(base)
				if tt.extra.Launcher != "" {
					if first {
						uses = append([]facts.PackageUse{tt.extra}, uses...)
					} else {
						uses = append(uses, tt.extra)
					}
				}
				got := names(Select(uses, tt.env, tt.holds))
				// A use added by the case may add a name of its own.
				got = slices.DeleteFunc(got, func(n string) bool { return n == "npm:z" })
				if !slices.Equal(got, tt.want) {
					t.Fatalf("first=%v: send %v, want %v", first, got, tt.want)
				}
			}
		})
	}
}

// TestFR008HeldNamesAreListed checks that a held or unsupported package is reported with a reason.
func TestFR008HeldNamesAreListed(t *testing.T) {
	s := Select([]facts.PackageUse{
		use("npx", "@s/b", "yes"),
		{Launcher: "bunx", Reference: "a", Fixed: "yes", Unsupported: true},
		{Launcher: "docker run", Reference: "img", Fixed: "yes", Unsupported: true},
	}, nil, Holds{Scoped: facts.HeldCredentials})
	got := reasons(s)
	want := map[string]facts.LatestReason{"npm:@s/b": facts.HeldCredentials, "npm:a": facts.HeldLauncher, "docker:img": facts.HeldLauncher}
	for name, reason := range want {
		if got[name] != reason {
			t.Errorf("%s: %q, want %q (%v)", name, got[name], reason, got)
		}
	}
	if r := s.Report(nil, time.Time{}); r.Status != facts.LatestNothingToCheck || r.CheckedAt != nil || r.Hosts != nil {
		t.Errorf("report %+v", r)
	}
}

// TestFR010Limit checks the limit of 100 names, after hold-back and duplicates.
func TestFR010Limit(t *testing.T) {
	var uses []facts.PackageUse
	for i := range 101 {
		uses = append(uses, use("npx", fmt.Sprintf("p%03d", i), "yes"), use("npx", fmt.Sprintf("p%03d", i), "yes"))
	}
	uses = append(uses, use("uvx", "a", "yes"))
	s := Select(uses, nil, Holds{})
	if len(s.Send) != MaxNames || s.Send[0].Name != "p000" || s.Send[99].Name != "p099" {
		t.Fatalf("%d names: %v", len(s.Send), names(s))
	}
	got := reasons(s)
	if got["npm:p100"] != facts.HeldLimit || got["pypi:a"] != facts.HeldLimit {
		t.Fatalf("over the limit: %v", got)
	}
	// A held name takes no place under the limit.
	uses = append(uses, facts.PackageUse{Launcher: "npx", Words: []string{"p000"}})
	if s := Select(uses, nil, Holds{}); len(s.Send) != MaxNames || s.Send[99].Name != "p100" {
		t.Fatalf("%v", names(s))
	}
}

// TestFR012Verdicts checks each comparison and that nothing invalid reads as a match.
func TestFR012Verdicts(t *testing.T) {
	tests := []struct {
		launcher, ref, fixed string
		answer               Answer
		result               facts.LatestResult
		reason               facts.LatestReason
		latest               string
	}{
		{"npx", "a@1.0.0", "no", Answer{Version: "1.0.0"}, facts.ResultMatches, "", "1.0.0"},
		{"npx", "a@1.0.0", "no", Answer{Version: "1.0.0+build.2"}, facts.ResultMatches, "", "1.0.0+build.2"},
		{"npx", "a@1.0.0-rc.1", "no", Answer{Version: "1.0.0"}, facts.ResultOlder, "", "1.0.0"},
		{"npx", "a@1.0.0-rc.2", "no", Answer{Version: "1.0.0-rc.10"}, facts.ResultOlder, "", "1.0.0-rc.10"},
		{"npx", "a@10.0.0", "no", Answer{Version: "9.9.9"}, facts.ResultHigher, "", "9.9.9"},
		{"npx", "a@^1", "yes", Answer{Version: "2.0.0"}, facts.ResultNotFixed, "", "2.0.0"},
		{"npx", "a", "yes", Answer{Version: "2.0.0"}, facts.ResultNotFixed, "", "2.0.0"},
		{"uvx", "a==1.0", "no", Answer{Version: "1.0.0"}, facts.ResultMatches, "", "1.0.0"},
		{"uvx", "a@1.2", "no", Answer{Version: "1.10"}, facts.ResultOlder, "", "1.10"},
		{"uvx", "a==1.0", "no", Answer{Version: "2.0rc1"}, facts.ResultUnknown, facts.FailNotFinal, ""},
		{"npx", "a@1.0.0", "no", Answer{Version: "v1.0.0"}, facts.ResultUnknown, facts.FailMalformed, ""},
		{"npx", "a@1.0.0", "no", Answer{Version: "1.0.0\x1b[2J"}, facts.ResultUnknown, facts.FailMalformed, ""},
		{"npx", "a@1.0.0", "no", Answer{Version: "1.0.0-" + strings.Repeat("a", 64)}, facts.ResultUnknown, facts.FailMalformed, ""},
		{"npx", "a@1.0.0", "no", Answer{}, facts.ResultUnknown, facts.FailMalformed, ""},
		{"npx", "a@1.0.0", "no", Answer{Reason: facts.FailNotFound}, facts.ResultUnknown, facts.FailNotFound, ""},
	}
	at := time.Date(2026, 12, 29, 10, 0, 0, 0, time.UTC)
	for _, tt := range tests {
		s := Select([]facts.PackageUse{use(tt.launcher, tt.ref, tt.fixed)}, nil, Holds{})
		if len(s.Send) != 1 {
			t.Fatalf("%s: send %v", tt.ref, names(s))
		}
		got := s.Report(map[Package]Answer{s.Send[0]: tt.answer}, at)
		row := got.Packages[0]
		if row.Result != tt.result || row.Reason != tt.reason || row.Latest != tt.latest {
			t.Errorf("%s against %+v: %+v", tt.ref, tt.answer, row)
		}
		if got.Status != facts.LatestChecked || got.CheckedAt == nil || len(got.Hosts) != 1 {
			t.Errorf("%+v", got)
		}
	}
}

func FuzzCompareVersions(f *testing.F) {
	for _, v := range []string{"1.0.0", "1.0.0-rc.1", "0.0.0+x", "99999999999999999999.1.1", "1.0", ""} {
		f.Add(v, "1.0.0")
	}
	f.Fuzz(func(t *testing.T, a, b string) {
		for _, registry := range []string{facts.RegistryNPM, facts.RegistryPyPI} {
			x, okx := compareVersions(registry, a, b)
			y, oky := compareVersions(registry, b, a)
			if okx != oky || x != -y {
				t.Fatalf("%q %q: %d %v, %d %v", a, b, x, okx, y, oky)
			}
			if same, ok := compareVersions(registry, a, a); ok && same != 0 {
				t.Fatalf("%q differs from itself", a)
			}
		}
	})
}

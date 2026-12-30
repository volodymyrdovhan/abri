package reduce

import (
	"slices"
	"testing"
)

// TestFR004LookupEligibility checks that nothing before the started command may change the source,
// for each launcher and each position of a source option.
func TestFR004LookupEligibility(t *testing.T) {
	supported := []string{"npx", "uvx", "pipx", "bunx", "pnpm", "yarn", "go", "docker"}
	tests := []struct {
		name    string
		command string
		args    []string
		shell   bool
		found   bool
		lookup  bool
		// hold are words that must hold their names back.
		hold []string
	}{
		{"npx plain", "npx", []string{"a"}, false, true, true, nil},
		{"npx -y scoped pinned", "npx", []string{"-y", "@scope/a@1.0.0"}, false, true, true, nil},
		{"npx --yes --", "/usr/local/bin/npx", []string{"--yes", "--", "a@^1"}, false, true, true, nil},
		{"npx trailing options go to the program", "npx", []string{"-y", "a", "--registry", "u"}, false, true, true, nil},
		{"npx leading registry", "npx", []string{"--registry", "u", "a"}, false, true, false, []string{"a"}},
		{"npx leading equals registry", "npx", []string{"--registry=u", "a"}, false, true, false, []string{"a"}},
		{"npx split package", "npx", []string{"-p", "a", "cmd"}, false, true, false, []string{"a"}},
		{"npx path", "npx", []string{"./a"}, false, true, false, nil},
		{"npx url", "npx", []string{"https://example.com/a.tgz"}, false, true, false, nil},
		{"npx git", "npx", []string{"git+https://example.com/a.git"}, false, true, false, nil},
		{"npx alias", "npx", []string{"a@npm:b"}, false, true, false, []string{"a@npm:b"}},
		{"npx masked", "npx", []string{"<literal>"}, false, true, false, nil},
		{"uvx plain", "uvx", []string{"a"}, false, true, true, nil},
		{"uvx at version", "uvx", []string{"a@1.0", "--index-url", "u"}, false, true, true, nil},
		{"uvx from", "uvx", []string{"--from", "a==1.0", "cmd"}, false, true, true, nil},
		{"uvx from then option", "uvx", []string{"--from", "a==1", "--index-url", "u", "x"}, false, true, false, []string{"a", "x"}},
		{"uvx leading index", "uvx", []string{"--index-url", "u", "a"}, false, true, false, []string{"a"}},
		{"uvx leading equals index", "uvx", []string{"--index-url=u", "a"}, false, true, false, []string{"a"}},
		{"uvx from without a command", "uvx", []string{"--from", "a"}, false, true, false, []string{"a"}},
		{"pipx run", "pipx", []string{"run", "a"}, false, true, true, nil},
		{"pipx spec", "pipx", []string{"run", "--spec", "a==1", "cmd"}, false, true, true, nil},
		{"pipx leading option", "pipx", []string{"run", "--index-url", "u", "a"}, false, true, false, []string{"a"}},
		{"pipx install is no run", "pipx", []string{"install", "a"}, false, true, false, []string{"a"}},
		{"bunx", "bunx", []string{"a"}, false, true, false, nil},
		{"pnpm dlx with options", "pnpm", []string{"dlx", "--registry", "u", "a"}, false, true, false, []string{"a"}},
		{"docker", "docker", []string{"run", "img"}, false, true, false, nil},
		{"env before npx", "env", []string{"npm_config_registry=u", "npx", "a"}, false, true, false, []string{"a"}},
		{"sh -c", "sh", []string{"-c", "cd x && npx a"}, false, true, false, []string{"a"}},
		{"hook plain", "npx -y a@1.0.0 --check", nil, true, true, true, nil},
		{"hook assignment", "npm_config_registry=u npx a", nil, true, true, false, []string{"a"}},
		{"hook pipe", "npx a | tee log", nil, true, true, false, []string{"a"}},
		{"hook cd", "cd x && npx a", nil, true, true, false, []string{"a"}},
		{"hook quoted", `npx "a"`, nil, true, true, false, []string{"a"}},
		{"no runner", "node", []string{"server.js"}, false, false, false, nil},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			use, found := Lookup(tt.command, tt.args, supported, tt.shell)
			if found != tt.found || use.Lookup != tt.lookup {
				t.Fatalf("found %v lookup %v, want %v %v: %+v", found, use.Lookup, tt.found, tt.lookup, use)
			}
			for _, word := range tt.hold {
				if !slices.Contains(use.Words, word) {
					t.Fatalf("%q does not hold %q: %+v", tt.command, word, use)
				}
			}
			if use.Lookup && len(use.Words) > 0 {
				t.Fatalf("an eligible command holds names back: %v", use.Words)
			}
		})
	}
}

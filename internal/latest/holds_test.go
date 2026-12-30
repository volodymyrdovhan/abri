package latest

import (
	"slices"
	"testing"

	"github.com/volodymyrdovhan/abri/internal/agents/reduce"
	"github.com/volodymyrdovhan/abri/internal/facts"
)

func TestFR007OtherToolsAndAttachedOptionsHoldNames(t *testing.T) {
	supported := []string{"npx", "uvx", "pipx"}
	lookup := func(command string, args ...string) facts.PackageUse {
		u, ok := reduce.Lookup(command, args, supported, false)
		if !ok {
			t.Fatalf("%s %v: not read", command, args)
		}
		return u
	}
	plain := []facts.PackageUse{lookup("npx", "@acme/tool"), lookup("uvx", "secretpkg")}
	if got := len(Select(plain, nil, Holds{}).Send); got != 2 {
		t.Fatalf("plain commands send %d names, want 2", got)
	}
	for _, tt := range []struct {
		held string
		use  facts.PackageUse
	}{
		{"@acme/tool", lookup("npm", "exec", "--registry", "https://corp.example", "@acme/tool")},
		{"@acme/tool", lookup("sh", "-c", "npm exec --registry=https://corp.example @acme/tool")},
		{"@acme/tool", lookup("npx", "--registry=https://corp.example", "-p@acme/tool", "cmd")},
		{"@acme/tool", lookup("npx", "--registry=https://corp.example", "alias@npm:@acme/tool@1.0.0")},
		{"secretpkg", lookup("uv", "tool", "run", "--index-url", "https://corp.example", "secretpkg")},
	} {
		send := Select(append([]facts.PackageUse{tt.use}, plain...), nil, Holds{}).Send
		if slices.ContainsFunc(send, func(p Package) bool { return p.Name == tt.held }) {
			t.Errorf("%v: %s is still sent", tt.use.Words, tt.held)
		}
	}
}

func TestFR012ExtrasAreNoPartOfTheVersion(t *testing.T) {
	for spec, want := range map[string]string{"pkg[e]@1.0": "1.0", "pkg[e]==1.0": "1.0", "pkg[a,b]": "", "pkg==1.0": "1.0"} {
		if name, version := cutPython(spec); name != "pkg" || version != want {
			t.Errorf("cutPython(%q) = %q, %q, want pkg, %q", spec, name, version, want)
		}
	}
}

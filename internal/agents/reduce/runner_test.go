package reduce

import (
	"strings"
	"testing"
)

// TestRunnerTargets: a local file name is never kept, and a package whose name only looks like one
// keeps its verdict.
func TestRunnerTargets(t *testing.T) {
	supported := []string{"npx", "bunx", "uvx", "pipx", "go", "docker"}
	for _, line := range []string{
		"pipx run private-CANARY.py", "pipx run private-CANARY.txt", "pipx run private-CANARY.local",
		"pipx run private-CANARY.py==1.0", "pipx run --spec private-CANARY.whl tool",
		"uvx private-CANARY.py", "uvx private-CANARY.PY", "uvx private-CANARY.sh",
		"npx private-CANARY.sh", "npx private-CANARY.tgz", "npx pkg@private-CANARY.tgz",
		"go run private.work/CANARY/main.go",
		"pipx run private-CANARY@local.py", "uvx private-CANARY@local.py", "pipx run private-CANARY@1.local",
	} {
		words := strings.Fields(line)
		if r := PackageRunner(words[0], words[1:], supported); r.Pkg != "unknown" || r.Result != "unknown" {
			t.Errorf("%s: %+v", line, r)
		}
	}
	for line, result := range map[string]string{
		"npx example.js@latest": "yes", "npx highlight.js": "yes", "npx chart.js@4.4.1": "no",
		"npx @acme/tool.sh@1.0.0": "no", "npx @acme/tool.sh": "yes", "npx socket.io": "yes", "uvx ruamel.yaml": "yes",
		"pipx run ruamel.yaml==0.18.6": "no",
	} {
		words := strings.Fields(line)
		if r := PackageRunner(words[0], words[1:], supported); r.Result != result || r.Pkg != words[len(words)-1] {
			t.Errorf("%s: %+v, want %s", line, r, result)
		}
	}
}

package interpret

import (
	"strings"
	"testing"
)

func TestLauncherPinning(t *testing.T) {
	runners := []string{"npx", "bunx", "pnpm", "yarn", "uvx", "pipx", "go", "docker"}
	tests := []struct {
		command string
		args    []string
		want    string
	}{
		{"npx", []string{"-y", "package@latest"}, "yes"},
		{"npx", []string{"@scope/package@1.2.3"}, "no"},
		{"npx", []string{"package@^1.2.3"}, "yes"},
		{"docker", []string{"run", "image:1.2.3"}, "yes"},
		{"docker", []string{"run", "image:1.2.3-alpine"}, "yes"},
		{"docker", []string{"run", "image@sha256:" + strings.Repeat("a", 64)}, "no"},
		{"docker", []string{"run", "--unknown", "image:1.2.3"}, "unknown"},
		{"uvx", []string{"--from", "package==1.0rc1", "tool"}, "unknown"},
		{"pipx", []string{"run", "--spec", "package==1.2.3", "tool"}, "no"},
		{"go", []string{"run", "example.com/tool@v1.2.3"}, "no"},
		{"npx", []string{"package@01.02.03"}, "unknown"},
		{"npx", []string{"package@1.2.3-alpha..1"}, "unknown"},
		{"npx", []string{"package@1.2.3-alpha.01"}, "unknown"},
		{"npx", []string{"package@1.2.3-alpha.1"}, "no"},
		{"npx", []string{"package@next"}, "yes"},
		{"go", []string{"run", "example.com/tool@v01.2.3"}, "unknown"},
		{"go", []string{"run", "."}, "unknown"},
		{"go", []string{"run", "./cmd/server"}, "unknown"},
		{"go", []string{"run", "main.go"}, "unknown"},
		{"pipx", []string{"run", "--spec", "package>=1.0,<2.0", "tool"}, "yes"},
		{"pipx", []string{"run", "--spec", "package<whatever", "tool"}, "unknown"},
	}
	for _, tc := range tests {
		got := packageRunner(tc.command, tc.args, runners)
		if !got.recognised || got.result != tc.want {
			t.Errorf("%s %v: %+v, want %s", tc.command, tc.args, got, tc.want)
		}
	}
}

func TestCompoundHookLauncherIsUnknown(t *testing.T) {
	runners := []string{"npx"}
	for _, command := range []string{"npx safe@1.2.3 && npx unsafe@latest", "echo ready; npx unsafe@latest", "npx 'safe@1.2.3'", "npx safe@1.2.3 $(npx unsafe@latest)"} {
		got := hookPackageRunner(command, nil, runners)
		if !got.recognised || got.result != "unknown" {
			t.Errorf("%q: %+v", command, got)
		}
	}
}

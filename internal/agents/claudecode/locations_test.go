package claudecode

import (
	"testing"

	"github.com/volodymyrdovhan/abri/internal/platform"
)

func TestDarwinRow(t *testing.T) {
	row, ok := For(platform.MacOS)
	if !ok {
		t.Fatal("macOS row must be enabled")
	}
	if row.ManagedDir != (Location{Anchor: platform.AnchorSystemConfig, Path: "ClaudeCode"}) {
		t.Errorf("managed dir = %+v", row.ManagedDir)
	}
	if row.PolicyStore.Name != "com.anthropic.claudecode" || row.PolicyStore.Kind != platform.PolicyProfileDomain {
		t.Errorf("policy store = %+v", row.PolicyStore)
	}
	if row.DefaultHome != (Location{Anchor: platform.AnchorHome, Path: ".claude"}) {
		t.Errorf("default home = %+v", row.DefaultHome)
	}
}

func TestDisabledRows(t *testing.T) {
	for _, os := range []platform.OS{platform.Windows} {
		if _, ok := For(os); ok {
			t.Errorf("%s must not be enabled in V0.1", os)
		}
		found := false
		for _, row := range Locations {
			found = found || row.OS == os
		}
		if !found {
			t.Errorf("%s row missing from the table", os)
		}
	}
}

func TestStateFileRows(t *testing.T) {
	row, _ := For(platform.MacOS)
	if row.StateFile != (Location{Anchor: platform.AnchorHome, Path: ".claude.json"}) {
		t.Errorf("default state file = %+v", row.StateFile)
	}
	if HomeStateFile != ".claude.json" {
		t.Errorf("in-home state file = %q", HomeStateFile)
	}
}

func TestMCPLocations(t *testing.T) {
	if ProjectMCPFile != ".mcp.json" || ManagedMCPFile != "managed-mcp.json" {
		t.Error("MCP files must stay relative to the project and verified managed roots")
	}
}

func TestLauncherDirs(t *testing.T) {
	row, _ := For(platform.MacOS)
	want := []Location{
		{Anchor: platform.AnchorHome, Path: ".local/bin"},
		{Anchor: platform.AnchorRoot, Path: "opt/homebrew/bin"},
		{Anchor: platform.AnchorRoot, Path: "usr/local/bin"},
	}
	if len(row.LauncherDirs) != len(want) {
		t.Fatalf("launcher dirs = %+v", row.LauncherDirs)
	}
	for i, d := range want {
		if row.LauncherDirs[i] != d {
			t.Errorf("launcher dir %d = %+v, want %+v", i, row.LauncherDirs[i], d)
		}
	}
}

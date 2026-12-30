package codex

import (
	"github.com/volodymyrdovhan/abri/internal/facts"
	"github.com/volodymyrdovhan/abri/internal/platform"
)

// The Linux row is added here.
func init() {
	tables[platform.Linux] = Table{
		OS:             platform.Linux,
		DefaultHome:    Location{platform.AnchorHome, ".codex"},
		SystemDir:      Location{platform.AnchorRoot, "etc/codex"},
		SystemDirShown: "/etc/codex",
		LauncherDirs:   []Location{{platform.AnchorHome, ".local/bin"}},
		HostSandbox:    true,
		// Claude Code keeps its sign-in in a file here, which other agents could read.
		Credentials: []facts.SensitiveLocation{{Category: "claude-code", Label: "Claude Code sign-in credentials", Anchor: "home", Path: ".claude/.credentials.json", Kind: "file"}},
	}
}

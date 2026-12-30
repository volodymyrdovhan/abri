package claudecode

import "github.com/volodymyrdovhan/abri/internal/platform"

// The Linux row is enabled here.
func init() {
	for i := range Locations {
		if row := &Locations[i]; row.OS == platform.Linux {
			row.Enabled = true
			row.StateFile = Location{Anchor: platform.AnchorHome, Path: ".claude.json"}
			// Only the native installer's launcher is documented; packages name no path.
			row.LauncherDirs = []Location{{Anchor: platform.AnchorHome, Path: ".local/bin"}}
			row.HostSandbox = true
			row.CredentialFile = ".credentials.json"
		}
	}
}

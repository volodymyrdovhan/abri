// Package platform holds operating-system value types shared by agents and platform
// implementations. It has no interfaces and does no I/O; consumers declare the ports they need.
package platform

// OS is an operating system Abri knows.
type OS string

// Operating systems.
const (
	MacOS   OS = "macos"
	Linux   OS = "linux"
	Windows OS = "windows"
)

// Anchor is a well-known directory or file that a platform resolves to a path. AnchorRoot is the
// platform root: "/" on a real system, the fixture tree in tests.
type Anchor string

// Anchors.
const (
	AnchorRoot Anchor = "root"
	AnchorHome Anchor = "home"
	// AnchorHomeAsNamed is the home directory as the environment names it, whose letter case may
	// differ from the name on disk that AnchorHome gives. Tools write paths in this spelling.
	AnchorHomeAsNamed        Anchor = "home-as-named"
	AnchorSystemConfig       Anchor = "system-config"
	AnchorManagedPreferences Anchor = "managed-preferences"
	AnchorProgramFiles       Anchor = "program-files"
	AnchorSystemVersionFile  Anchor = "system-version-file"
	// AnchorUserState is Abri's own state directory, where snapshots are kept (spec FR-501).
	AnchorUserState Anchor = "user-state"
)

// PolicyStore is a managed policy location that is not a plain file path in an agent's table,
// such as a macOS configuration profile domain or a Windows registry key.
type PolicyStore struct {
	Kind PolicyStoreKind
	Name string
}

// PolicyStoreKind says how a platform finds a policy store.
type PolicyStoreKind string

// Policy store kinds.
const (
	PolicyNone          PolicyStoreKind = ""
	PolicyProfileDomain PolicyStoreKind = "macos-profile-domain"
	PolicyRegistryKey   PolicyStoreKind = "windows-registry-key"
)

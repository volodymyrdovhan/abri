package facts

import "time"

// PackageUse is one launch command that names a package runner, as the opt-in latest version check
// sees it (spec v0.1-12). It is held beside the scan, never inside it: no fact, rule, report
// without the flag or snapshot reads it.
type PackageUse struct {
	// Launcher is the runner found, such as "npx" or "pipx run".
	Launcher string
	// Reference is the reduced package reference as the offline parser kept it, or "".
	Reference string
	// Fixed is the offline parser's verdict: "no" for one fixed version, "yes" for a reference that
	// can change, "unknown" otherwise.
	Fixed string
	// Lookup says nothing before the started command can change where the package comes from.
	Lookup bool
	// Unsupported marks a launcher the check does not cover.
	Unsupported bool
	// Words are the words of a command that is not eligible: any of them may be a package name
	// whose source the command changes.
	Words []string
	// EnvNames are the names, never the values, of the variables the entry and the settings that
	// apply to it set.
	EnvNames []string
	// WorkingDirectory says the entry starts in a folder of its own.
	WorkingDirectory bool
	// UnreadEnvironment says some settings that may set variables for the entry were not read.
	UnreadEnvironment bool
}

// LatestStatus says whether the registries were asked.
type LatestStatus string

// Statuses of the latest version check.
const (
	LatestChecked        LatestStatus = "checked"
	LatestDeclined       LatestStatus = "declined"
	LatestNothingToCheck LatestStatus = "nothing-to-check"
)

// LatestResult compares a referenced version with the latest published one.
type LatestResult string

// Results. None of them says that a package is up to date or secure.
const (
	ResultMatches    LatestResult = "matches"
	ResultOlder      LatestResult = "older"
	ResultHigher     LatestResult = "higher"
	ResultNotFixed   LatestResult = "not-fixed"
	ResultUnknown    LatestResult = "unknown"
	ResultNotChecked LatestResult = "not-checked"
)

// LatestReason says why a package was not checked or its latest version is unknown.
type LatestReason string

// Reasons a package is not checked.
const (
	HeldCustomSource     LatestReason = "custom-source"
	HeldCredentials      LatestReason = "credentials"
	HeldUnreadableConfig LatestReason = "unreadable-configuration"
	HeldEnvironment      LatestReason = "environment"
	HeldLocation         LatestReason = "location"
	HeldUnreadSettings   LatestReason = "unread-settings"
	HeldOptions          LatestReason = "command-form"
	HeldLauncher         LatestReason = "unsupported-launcher"
	HeldLimit            LatestReason = "over-limit"
	HeldNotConfirmed     LatestReason = "not-confirmed"
)

// Reasons the latest version of a package is unknown.
const (
	FailNotFound  LatestReason = "not-found"
	FailStatus    LatestReason = "http-status"
	FailRedirect  LatestReason = "redirect"
	FailTimeout   LatestReason = "timeout"
	FailDeadline  LatestReason = "deadline"
	FailNetwork   LatestReason = "network"
	FailTLS       LatestReason = "tls"
	FailTooLarge  LatestReason = "too-large"
	FailMalformed LatestReason = "malformed"
	FailWrongName LatestReason = "wrong-name"
	FailYanked    LatestReason = "yanked"
	FailNotFinal  LatestReason = "not-final"
)

// LatestStatuses, LatestResults and LatestReasons list every value, for the schema's enums and its
// test.
func LatestStatuses() []LatestStatus {
	return []LatestStatus{LatestChecked, LatestDeclined, LatestNothingToCheck}
}

// LatestResults lists every result.
func LatestResults() []LatestResult {
	return []LatestResult{ResultMatches, ResultOlder, ResultHigher, ResultNotFixed, ResultUnknown, ResultNotChecked}
}

// LatestReasons lists every reason.
func LatestReasons() []LatestReason {
	return []LatestReason{
		HeldCustomSource, HeldCredentials, HeldUnreadableConfig, HeldEnvironment, HeldLocation,
		HeldUnreadSettings, HeldOptions, HeldLauncher, HeldLimit, HeldNotConfirmed,
		FailNotFound, FailStatus, FailRedirect, FailTimeout, FailDeadline, FailNetwork, FailTLS,
		FailTooLarge, FailMalformed, FailWrongName, FailYanked, FailNotFinal,
	}
}

// Registries a package can belong to. Only npm and PyPI are ever asked.
const (
	RegistryNPM    = "npm"
	RegistryPyPI   = "pypi"
	RegistryDocker = "docker"
	RegistryGo     = "go"
)

// LatestPackage is one referenced package and what the check found.
type LatestPackage struct {
	Registry string       `json:"registry"`
	Name     string       `json:"name"`
	Pinned   string       `json:"pinned,omitempty"`
	Latest   string       `json:"latest,omitempty"`
	Result   LatestResult `json:"result"`
	Reason   LatestReason `json:"reason,omitempty"`
}

// LatestReport is the outcome of `scan --check-latest`. It stands beside the scan in the JSON
// report-1 document and in the terminal and HTML reports; it creates no finding and no snapshot
// holds it.
type LatestReport struct {
	Status LatestStatus `json:"status"`
	// CheckedAt and Hosts are set when requests were made.
	CheckedAt *time.Time      `json:"checkedAt,omitempty"`
	Hosts     []string        `json:"hosts,omitempty"`
	Packages  []LatestPackage `json:"packages"`
}

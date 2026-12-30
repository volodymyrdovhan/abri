package latest

import (
	"cmp"
	"regexp"
	"strings"

	"github.com/volodymyrdovhan/abri/internal/facts"
)

var (
	semver = regexp.MustCompile(`^(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)(-([0-9A-Za-z-]+(\.[0-9A-Za-z-]+)*))?(\+[0-9A-Za-z-]+(\.[0-9A-Za-z-]+)*)?$`)
	// release is a final Python release: digits and dots alone.
	release = regexp.MustCompile(`^[0-9]+(\.[0-9]+)*$`)
)

// maxVersion bounds a registry's version string (FR-013).
const maxVersion = 64

// checkVersion says why a registry's version cannot be used, or "".
func checkVersion(registry, v string) facts.LatestReason {
	switch {
	case len(v) > maxVersion:
		return facts.FailMalformed
	case registry == facts.RegistryNPM && semver.MatchString(v):
		return ""
	case registry == facts.RegistryPyPI && release.MatchString(v):
		return ""
	case registry == facts.RegistryPyPI && v != "":
		return facts.FailNotFinal
	}
	return facts.FailMalformed
}

// compareVersions orders two versions: npm by Semantic Versioning precedence, Python by numeric
// release segments. It reports false for a version of another form.
func compareVersions(registry, a, b string) (int, bool) {
	if registry == facts.RegistryPyPI {
		if !release.MatchString(a) || !release.MatchString(b) {
			return 0, false
		}
		x, y := strings.Split(a, "."), strings.Split(b, ".")
		for i := range max(len(x), len(y)) {
			if c := compareNumbers(segment(x, i), segment(y, i)); c != 0 {
				return c, true
			}
		}
		return 0, true
	}
	x, y := semver.FindStringSubmatch(a), semver.FindStringSubmatch(b)
	if x == nil || y == nil {
		return 0, false
	}
	for i := 1; i <= 3; i++ {
		if c := compareNumbers(x[i], y[i]); c != 0 {
			return c, true
		}
	}
	return comparePrerelease(x[5], y[5]), true
}

func segment(parts []string, i int) string {
	if i < len(parts) {
		return parts[i]
	}
	return "0"
}

// compareNumbers orders two strings of digits of any length.
func compareNumbers(a, b string) int {
	a, b = strings.TrimLeft(a, "0"), strings.TrimLeft(b, "0")
	return cmp.Or(cmp.Compare(len(a), len(b)), strings.Compare(a, b))
}

// comparePrerelease follows item 11 of Semantic Versioning: no pre-release is higher than any.
func comparePrerelease(a, b string) int {
	switch {
	case a == b:
		return 0
	case a == "":
		return 1
	case b == "":
		return -1
	}
	x, y := strings.Split(a, "."), strings.Split(b, ".")
	for i := range min(len(x), len(y)) {
		if c := compareIdentifiers(x[i], y[i]); c != 0 {
			return c
		}
	}
	return cmp.Compare(len(x), len(y))
}

func compareIdentifiers(a, b string) int {
	an, bn := digits(a), digits(b)
	switch {
	case an && bn:
		return compareNumbers(a, b)
	case an:
		return -1
	case bn:
		return 1
	}
	return strings.Compare(a, b)
}

func digits(s string) bool {
	return s != "" && strings.Trim(s, "0123456789") == ""
}

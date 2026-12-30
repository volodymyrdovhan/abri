package drift

import (
	"regexp"
	"strconv"
	"strings"

	"github.com/volodymyrdovhan/abri/internal/facts"
)

// versionUnknown is how a record shows a version it does not know.
const versionUnknown = "unknown"

// withheldPlaceholder is ADR 0011's constant for a hash-shaped run in a plugin value. A version
// that holds it is never read as a version, because the placeholder carries neither the length
// nor the equality of what it replaced.
const withheldPlaceholder = "<identity>"

// semver is Semantic Versioning 2.0.0, with the numeric identifiers it allows.
var semver = regexp.MustCompile(`^(0|[1-9]\d*)\.(0|[1-9]\d*)\.(0|[1-9]\d*)` +
	`(?:-((?:0|[1-9]\d*|\d*[a-zA-Z-][0-9a-zA-Z-]*)(?:\.(?:0|[1-9]\d*|\d*[a-zA-Z-][0-9a-zA-Z-]*))*))?` +
	`(?:\+[0-9a-zA-Z-]+(?:\.[0-9a-zA-Z-]+)*)?$`)

// dotted is a dotted-numeric version such as 1, 1.2 or 1.2.3.4.
var dotted = regexp.MustCompile(`^\d+(?:\.\d+)*$`)

// version is a parsed version: its numeric components and, for Semantic Versioning, its
// pre-release identifiers. Build metadata is not kept, because it does not affect precedence.
type version struct {
	nums []int
	pre  []string
}

// parse reads a version that is Semantic Versioning 2.0.0 or dotted-numeric.
func parse(s string) (version, bool) {
	if m := semver.FindStringSubmatch(s); m != nil {
		v := version{nums: []int{atoi(m[1]), atoi(m[2]), atoi(m[3])}}
		if m[4] != "" {
			v.pre = strings.Split(m[4], ".")
		}
		return v, !overflows(v.nums) && !overflowsPre(v.pre)
	}
	if dotted.MatchString(s) {
		var v version
		for _, part := range strings.Split(s, ".") {
			v.nums = append(v.nums, atoi(part))
		}
		return v, !overflows(v.nums)
	}
	return version{}, false
}

// atoi returns -1 for a component too large to compare.
func atoi(s string) int {
	n, err := strconv.Atoi(s)
	if err != nil {
		return -1
	}
	return n
}

// overflowsPre says whether a numeric pre-release identifier is too large to compare as a number.
// Comparing it as text would order 100000000000000000000 before 99999999999999999999.
func overflowsPre(pre []string) bool {
	for _, id := range pre {
		if _, err := strconv.Atoi(id); err != nil && digits.MatchString(id) {
			return true
		}
	}
	return false
}

var digits = regexp.MustCompile(`^\d+$`)

func overflows(nums []int) bool {
	for _, n := range nums {
		if n < 0 {
			return true
		}
	}
	return false
}

// compare orders two versions by precedence: -1, 0 or 1. Missing numeric components count as
// zero, and a version with a pre-release has lower precedence than the same without one.
func compare(a, b version) int {
	for i := range max(len(a.nums), len(b.nums)) {
		if c := cmpInt(component(a.nums, i), component(b.nums, i)); c != 0 {
			return c
		}
	}
	switch {
	case a.pre == nil && b.pre == nil:
		return 0
	case a.pre == nil:
		return 1
	case b.pre == nil:
		return -1
	}
	for i := range min(len(a.pre), len(b.pre)) {
		if c := comparePre(a.pre[i], b.pre[i]); c != 0 {
			return c
		}
	}
	return cmpInt(len(a.pre), len(b.pre))
}

func component(nums []int, i int) int {
	if i < len(nums) {
		return nums[i]
	}
	return 0
}

// comparePre orders two pre-release identifiers: numeric ones numerically and below alphanumeric
// ones, which compare as text.
func comparePre(a, b string) int {
	x, aNum := numeric(a)
	y, bNum := numeric(b)
	switch {
	case aNum && bNum:
		return cmpInt(x, y)
	case aNum:
		return -1
	case bNum:
		return 1
	}
	return strings.Compare(a, b)
}

func numeric(s string) (int, bool) {
	n, err := strconv.Atoi(s)
	return n, err == nil && n >= 0
}

func cmpInt(a, b int) int {
	switch {
	case a < b:
		return -1
	case a > b:
		return 1
	}
	return 0
}

// known says whether a record's version is a version Abri can compare, and returns it for
// display. The agent record says "unknown"; a component record says it in its state, and a
// withheld or not-computed version is not known.
func known(f facts.Fact) (string, bool) {
	v, _ := f.Attrs["version"].(string)
	switch f.Kind {
	case facts.KindAgentVersion:
		return v, v != "" && v != versionUnknown && !strings.Contains(v, withheldPlaceholder)
	case facts.KindComponentVersion:
		state, _ := f.Attrs["state"].(string)
		return v, (state == "configured" || state == "inferred") && v != "" && !strings.Contains(v, withheldPlaceholder)
	}
	return "", false
}

// otherEcosystem says whether two records name packages of different registries.
func otherEcosystem(a, b facts.Fact) bool {
	x, y := ecosystemOf(a), ecosystemOf(b)
	return x != "" && y != "" && x != y
}

// unknownEcosystem says whether an MCP server's record does not say which registry its reference
// names, so it cannot be ordered against another.
func unknownEcosystem(f facts.Fact) bool {
	return isServerVersion(f) && ecosystemOf(f) == ""
}

func ecosystemOf(f facts.Fact) string {
	ecosystem, _ := f.Attrs["ecosystem"].(string)
	return ecosystem
}

func isServerVersion(f facts.Fact) bool {
	component, _ := f.Attrs["component"].(string)
	return f.Kind == facts.KindComponentVersion && component == "mcp-server"
}

// unknownText is how a change shows a record with no version: a floating reference is named.
func unknownText(f facts.Fact) string {
	if reason, _ := f.Attrs["reason"].(string); reason == string(facts.ReasonVersionNotFixed) {
		return "not fixed"
	}
	return versionUnknown
}

// splitReference separates the package name from the version in the value of an MCP server's
// version record, which is the package reference in its launch command: `name@1.2.3` for npm,
// uvx and go, `name==1.2.3` for pip. Two references are ordered only when their names are equal.
// Every other record's value is a version as it stands, with an empty name.
func splitReference(f facts.Fact, value string) (name, version string) {
	if !isServerVersion(f) {
		return "", value
	}
	if name, version, ok := strings.Cut(value, "=="); ok {
		return name, version
	}
	// An npm scope also starts with "@", so the version follows the last one that is not first.
	if i := strings.LastIndex(value, "@"); i > 0 {
		return value[:i], value[i+1:]
	}
	return value, ""
}

// isVersionKind says whether a fact kind is a version record.
func isVersionKind(kind string) bool {
	return kind == facts.KindAgentVersion || kind == facts.KindComponentVersion
}

// classify returns the version class between two records of one component, or nil when the
// version did not change: both unknown, or the same known version.
func classify(a, b facts.Fact) *facts.VersionChange {
	from, fromKnown := known(a)
	to, toKnown := known(b)
	switch {
	case !fromKnown && !toKnown:
		return nil
	case fromKnown && !toKnown:
		return &facts.VersionChange{Class: facts.VersionClassBecameUnknown, From: from, To: unknownText(b)}
	case !fromKnown && toKnown:
		return &facts.VersionChange{Class: facts.VersionClassBecameKnown, From: unknownText(a), To: to}
	case from == to && !otherEcosystem(a, b):
		return nil
	}
	vc := &facts.VersionChange{From: from, To: to}
	fromName, fromVersion := splitReference(a, from)
	toName, toVersion := splitReference(b, to)
	// Go writes its module versions with a leading "v".
	if ecosystemOf(a) == "go" {
		fromVersion = strings.TrimPrefix(fromVersion, "v")
	}
	if ecosystemOf(b) == "go" {
		toVersion = strings.TrimPrefix(toVersion, "v")
	}
	x, xok := parse(fromVersion)
	y, yok := parse(toVersion)
	if !xok || !yok || fromName != toName || otherEcosystem(a, b) || unknownEcosystem(a) || unknownEcosystem(b) {
		vc.Class, vc.Reason = facts.VersionClassChangedOrderUnknown, facts.VersionReasonNotComparable
		return vc
	}
	switch compare(x, y) {
	case -1:
		vc.Class = facts.VersionClassUpgraded
	case 1:
		vc.Class = facts.VersionClassDowngraded
	default:
		vc.Class, vc.Reason = facts.VersionClassChangedOrderUnknown, facts.VersionReasonEqualPrecedence
	}
	return vc
}

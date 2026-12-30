package facts

import (
	"cmp"
	"slices"
	"strings"
)

// Consequences, in report order (FR-016).
var Consequences = []string{
	"personal-files",
	"secrets",
	"ai-permissions",
	"internet",
	"extensions",
}

// SortFindings orders findings by consequence group, severity (highest first), rule id,
// context id and subjects (NFR-002).
func SortFindings(fs []Finding) {
	slices.SortStableFunc(fs, func(a, b Finding) int {
		return cmp.Or(
			cmp.Compare(consequenceRank(a.Consequence), consequenceRank(b.Consequence)),
			cmp.Compare(severityRank(b.Severity), severityRank(a.Severity)),
			cmp.Compare(a.Rule.ID, b.Rule.ID),
			cmp.Compare(a.Context, b.Context),
			cmp.Compare(strings.Join(a.Subjects, "\x00"), strings.Join(b.Subjects, "\x00")),
		)
	})
}

func consequenceRank(c string) int {
	if i := slices.Index(Consequences, c); i >= 0 {
		return i
	}
	return len(Consequences)
}

func severityRank(s Severity) int {
	switch s {
	case SeverityCritical:
		return 4
	case SeverityHigh:
		return 3
	case SeverityMedium:
		return 2
	case SeverityLow:
		return 1
	case SeverityInfo:
		return 0
	default:
		return 0
	}
}

// ValidSeverity reports whether s is a known severity.
func ValidSeverity(s Severity) bool {
	return s == SeverityInfo || severityRank(s) > 0
}

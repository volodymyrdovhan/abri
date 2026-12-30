package rules

import (
	"errors"
	"fmt"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/volodymyrdovhan/abri/internal/facts"
)

var idPattern = regexp.MustCompile(`^[A-Z]+-[A-Z]+-[0-9]{3}$`)

// Check reports every way a definition breaks the FR-028 contract, naming the rule.
func Check(d Definition) error {
	var errs []error
	missing := func(field string) { errs = append(errs, fmt.Errorf("%s is missing", field)) }
	required := map[string]string{
		"title": d.Title, "category": d.Category, "question": d.Question,
		"applies.client": d.Applies.Client, "when": d.When, "unknown_when": d.UnknownWhen,
		"severity_rationale": d.SeverityRationale, "explain.simple": d.Explain.Simple,
		"explain.technical": d.Explain.Technical, "explain.expert": d.Explain.Expert,
		"impact": d.Impact,
	}
	for _, field := range sortedKeys(required) {
		if strings.TrimSpace(required[field]) == "" {
			missing(field)
		}
	}
	if !idPattern.MatchString(d.ID) {
		errs = append(errs, fmt.Errorf("id %q does not match %s", d.ID, idPattern))
	}
	if d.Version < 1 {
		errs = append(errs, errors.New("version must be 1 or more"))
	}
	if !slices.Contains(facts.Consequences, d.Consequence) {
		errs = append(errs, fmt.Errorf("consequence %q is not a report group", d.Consequence))
	}
	if !facts.ValidSeverity(facts.Severity(d.Severity)) {
		errs = append(errs, fmt.Errorf("severity %q is not a severity", d.Severity))
	}
	if _, err := ParseConstraint(d.Applies.Versions); err != nil {
		errs = append(errs, fmt.Errorf("applies.versions: %w", err))
	}
	if len(d.Applies.Platforms) == 0 {
		missing("applies.platforms")
	}
	if len(d.Requires) == 0 {
		missing("requires")
	}
	if d.SubjectKind != "" && (len(d.Requires) != 1 || d.Requires[0] != d.SubjectKind) {
		errs = append(errs, errors.New("subject_kind must be the only required fact kind"))
	}
	errs = append(errs, checkItem(d)...)
	errs = append(errs, checkContextKinds(d)...)
	if d.EvidenceAtMost != "" && d.EvidenceAtMost != string(facts.EvidenceInferred) {
		errs = append(errs, fmt.Errorf("evidence_at_most %q must be %q", d.EvidenceAtMost, facts.EvidenceInferred))
	}
	if d.OnMissing != "unknown" {
		errs = append(errs, fmt.Errorf("on_missing %q must be unknown", d.OnMissing))
	}
	if d.OnConflict != "report-all-sources" {
		errs = append(errs, fmt.Errorf("on_conflict %q must be report-all-sources", d.OnConflict))
	}
	if len(d.Limitations) == 0 {
		missing("limitations")
	}
	if len(d.Sources) == 0 {
		missing("sources")
	}
	for i, s := range d.Sources {
		if !strings.HasPrefix(s.URL, "https://") {
			errs = append(errs, fmt.Errorf("sources[%d].url must be an https URL", i))
		}
		if strings.TrimSpace(s.Section) == "" {
			missing(fmt.Sprintf("sources[%d].section", i))
		}
		if _, err := time.Parse(time.DateOnly, s.Reviewed); err != nil {
			errs = append(errs, fmt.Errorf("sources[%d].reviewed must be a date (YYYY-MM-DD)", i))
		}
	}
	if len(d.Fixtures.Positive) == 0 {
		missing("fixtures.positive")
	}
	if len(d.Fixtures.Negative) == 0 {
		missing("fixtures.negative (a counterexample)")
	}
	if len(errs) == 0 {
		return nil
	}
	return fmt.Errorf("rule %s: %w", ruleName(d), errors.Join(errs...))
}

// checkContextKinds checks that context kinds go with a subject kind and name some other kind.
func checkContextKinds(d Definition) []error {
	if len(d.ContextKinds) == 0 {
		return nil
	}
	if d.SubjectKind == "" {
		return []error{errors.New("context_kinds is only for a rule with a subject_kind")}
	}
	var errs []error
	for _, k := range d.ContextKinds {
		if strings.TrimSpace(k) == "" || k == d.SubjectKind {
			errs = append(errs, fmt.Errorf("context_kinds entry %q must be a fact kind other than the subject kind", k))
		}
	}
	return errs
}

// groupPlaceholders are the only placeholders a group-level text may use: the text describes the
// whole group, so nothing that differs from one fact to the next may be in it (spec FR-616).
var groupPlaceholders = []string{"context", "count"}

// checkItem checks the per-fact wording: a rule with a subject kind has an item label and detail and
// group-level texts free of per-fact placeholders; a rule without one has no item.
func checkItem(d Definition) []error {
	var errs []error
	if d.SubjectKind == "" {
		if d.Item != (Item{}) {
			errs = append(errs, errors.New("item is only for a rule with a subject_kind"))
		}
		return errs
	}
	if strings.TrimSpace(d.Item.Label) == "" {
		errs = append(errs, errors.New("item.label is missing"))
	}
	if strings.TrimSpace(d.Item.Detail) == "" {
		errs = append(errs, errors.New("item.detail is missing"))
	}
	for _, level := range []struct{ field, text string }{
		{"explain.simple", d.Explain.Simple}, {"explain.technical", d.Explain.Technical}, {"explain.expert", d.Explain.Expert},
	} {
		for _, m := range placeholder.FindAllStringSubmatch(level.text, -1) {
			if !slices.Contains(groupPlaceholders, m[1]) {
				errs = append(errs, fmt.Errorf("%s uses {%s}, which differs from fact to fact; only {context} and {count} may be used in a group-level text (put it in item)", level.field, m[1]))
			}
		}
	}
	return errs
}

func ruleName(d Definition) string {
	if d.ID == "" {
		return "(no id)"
	}
	return d.ID
}

func sortedKeys(m map[string]string) []string {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	slices.Sort(keys)
	return keys
}

// Constraint is a version range such as ">=2.1.257 <=2.1.296".
type Constraint struct {
	Min, Max []int
}

// ParseConstraint parses space-separated ">=" and "<=" bounds of dotted-numeric versions.
func ParseConstraint(s string) (Constraint, error) {
	var c Constraint
	fields := strings.Fields(s)
	if len(fields) == 0 {
		return c, errors.New("no version bound")
	}
	for _, f := range fields {
		var target *[]int
		switch {
		case strings.HasPrefix(f, ">="):
			target = &c.Min
		case strings.HasPrefix(f, "<="):
			target = &c.Max
		default:
			return c, fmt.Errorf("bound %q must start with >= or <=", f)
		}
		v, ok := ParseVersion(f[2:])
		if !ok {
			return c, fmt.Errorf("bound %q is not a dotted-numeric version", f)
		}
		*target = v
	}
	return c, nil
}

// ParseVersion parses a dotted-numeric version such as 2.1.292.
func ParseVersion(s string) ([]int, bool) {
	parts := strings.Split(s, ".")
	v := make([]int, len(parts))
	for i, p := range parts {
		n, err := strconv.Atoi(p)
		if err != nil || n < 0 {
			return nil, false
		}
		v[i] = n
	}
	return v, len(v) > 0
}

// CompareVersions compares dotted-numeric versions, missing parts counting as zero.
func CompareVersions(a, b []int) int {
	for i := range max(len(a), len(b)) {
		var x, y int
		if i < len(a) {
			x = a[i]
		}
		if i < len(b) {
			y = b[i]
		}
		if x != y {
			if x < y {
				return -1
			}
			return 1
		}
	}
	return 0
}

// Position says where a version sits against a constraint.
type Position int

// Positions.
const (
	InRange Position = iota
	Older
	Newer
)

// Locate places a version against the constraint.
func (c Constraint) Locate(v []int) Position {
	if c.Min != nil && CompareVersions(v, c.Min) < 0 {
		return Older
	}
	if c.Max != nil && CompareVersions(v, c.Max) > 0 {
		return Newer
	}
	return InRange
}

package interpret

import (
	"path"
	"slices"
	"strings"

	"github.com/volodymyrdovhan/abri/internal/agents/claudecode"
)

// coverage says how a path entry relates to a location (spec FR-225). The uncertainty is
// asymmetric: a restriction that is not clearly covering is never counted, and a widening that
// might cover makes the route unknown, so a gap in this matcher never makes a result safer.
type coverage int

const (
	// coverNone: the entry does not reach the location.
	coverNone coverage = iota
	// coverFull: the entry covers the location, or a directory above it.
	coverFull
	// coverPartial: the entry names something below the location (a file inside a directory
	// location), so it covers part of it only.
	coverPartial
	// coverUncertain: the entry cannot be compared (unresolved base, negation, escapes, a pattern
	// the matcher rejects).
	coverUncertain
)

// coverOpts say how an entry is read.
type coverOpts struct {
	// restrict is true for deny and ask rules and sandbox read blocks: a single-segment relative
	// pattern such as src/** then matches at any depth, as the permissions page says.
	restrict bool
	// fold compares names without regard to letter case. APFS does, so a widening entry written
	// in other case still reaches the location; a restriction is compared exactly, which can only
	// leave a result more exposed.
	fold bool
}

// Bounds on a pattern, so a hostile settings file cannot make the matcher slow.
const (
	maxPatternSegments = 32
	maxDoubleStars     = 3
)

// covers compares one path entry with a location, an absolute slash-separated path. The entry
// is read as a gitignore-style pattern under its base: a name that matches a directory covers
// what is below it, `**` crosses directories and `*`, `?` and `[...]` match within a segment.
// Nothing is looked up: both sides are only text.
func covers(e claudecode.PathEntry, location string, o coverOpts) coverage {
	if e.Base == "" || strings.HasPrefix(e.Pattern, "!") || strings.Contains(e.Pattern, `\`) {
		return coverUncertain
	}
	base, pattern := path.Clean(e.Base), e.Pattern
	segs := splitSegments(pattern)
	if slices.Contains(segs, "..") {
		if strings.ContainsAny(pattern, "*?[") {
			return coverUncertain
		}
		base, segs = "/", splitSegments(path.Join(base, pattern))
	}
	if len(segs) > maxPatternSegments || strings.Count(pattern, "**") > maxDoubleStars {
		// Backtracking over many ** segments costs more than a hostile pattern should be able to ask for.
		return coverUncertain
	}
	loc := splitSegments(location)
	baseSegs := splitSegments(base)
	if len(loc) < len(baseSegs) || !equalSegments(loc[:len(baseSegs)], baseSegs, o.fold) {
		return coverNone
	}
	rel := loc[len(baseSegs):]
	if len(segs) == 0 {
		return coverFull
	}
	anyDepth := e.Anchor == claudecode.AnchorCwd &&
		(len(segs) == 1 || (o.restrict && len(segs) == 2 && segs[1] == "**" && !strings.ContainsAny(segs[0], "*?[")))
	starts := []int{0}
	if anyDepth {
		starts = starts[:0]
		for i := range len(rel) + 1 {
			starts = append(starts, i)
		}
	}
	result := coverNone
	for _, start := range starts {
		switch r := matchPrefix(segs, rel[start:], o.fold); r {
		case coverFull:
			return coverFull
		case coverPartial, coverUncertain:
			result = r
		case coverNone:
		}
	}
	return result
}

// matchPrefix matches pattern segments against the leading segments of a location: it covers the
// location when the pattern is used up first, covers part of it when the location is used up
// first, and is uncertain when a segment pattern is rejected.
func matchPrefix(pat, loc []string, fold bool) coverage {
	if len(pat) == 0 {
		return coverFull
	}
	if pat[0] == "**" {
		best := coverNone
		for skip := 0; skip <= len(loc); skip++ {
			switch r := matchPrefix(pat[1:], loc[skip:], fold); r {
			case coverFull:
				return coverFull
			case coverPartial, coverUncertain:
				best = r
			case coverNone:
			}
		}
		return best
	}
	if len(loc) == 0 {
		return coverPartial
	}
	p, l := pat[0], loc[0]
	if fold {
		p, l = strings.ToLower(p), strings.ToLower(l)
	}
	ok, err := path.Match(p, l)
	switch {
	case err != nil:
		return coverUncertain
	case !ok:
		return coverNone
	}
	return matchPrefix(pat[1:], loc[1:], fold)
}

// splitSegments splits a slash-separated path into its non-empty segments, dropping ".".
func splitSegments(p string) []string {
	var out []string
	for _, s := range strings.Split(p, "/") {
		if s != "" && s != "." {
			out = append(out, s)
		}
	}
	return out
}

func equalSegments(a, b []string, fold bool) bool {
	for i := range a {
		if a[i] != b[i] && (!fold || !strings.EqualFold(a[i], b[i])) {
			return false
		}
	}
	return len(a) == len(b)
}

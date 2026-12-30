// Package latest decides which package names the opt-in latest version check may send, and
// compares what a registry answers with what a launch command references (spec v0.1-12). It does
// no I/O and reads no command line: the offline parser stays the only one.
package latest

import (
	"cmp"
	"maps"
	"slices"
	"time"

	"github.com/volodymyrdovhan/abri/internal/facts"
)

// MaxNames is the most names one run asks for (FR-010).
const MaxNames = 100

// The hosts that are asked. They are constants: no flag, variable or file changes them (FR-009).
const (
	NPMHost  = "registry.npmjs.org"
	PyPIHost = "pypi.org"
)

// Package is one name on one registry: all that is ever sent.
type Package struct{ Registry, Name string }

// Answer is what a registry said about one package: a version, or why there is none.
type Answer struct {
	Version string
	Reason  facts.LatestReason
}

// Holds are what the computer's configuration files and variables say may not come from the
// public registries. An empty reason holds nothing.
type Holds struct {
	// NPM holds every npm name, Scoped every scoped one, Scopes one scope each ("@acme"), and PyPI
	// every PyPI name.
	NPM, Scoped, PyPI facts.LatestReason
	Scopes            map[string]facts.LatestReason
}

// HoldNPM records why every npm name is held; the first reason stays.
func (h *Holds) HoldNPM(r facts.LatestReason) { h.NPM = cmp.Or(h.NPM, r) }

// HoldScoped records why scoped npm names are held.
func (h *Holds) HoldScoped(r facts.LatestReason) { h.Scoped = cmp.Or(h.Scoped, r) }

// HoldPyPI records why every PyPI name is held.
func (h *Holds) HoldPyPI(r facts.LatestReason) { h.PyPI = cmp.Or(h.PyPI, r) }

// HoldScope records why one npm scope is held.
func (h *Holds) HoldScope(scope string, r facts.LatestReason) {
	if h.Scopes == nil {
		h.Scopes = map[string]facts.LatestReason{}
	}
	h.Scopes[scope] = cmp.Or(h.Scopes[scope], r)
}

// reference is one package as one launch command references it.
type reference struct {
	pkg    Package
	pinned string
}

// Selection is what a check would do: the names it may send, fixed and in order, and every
// reference with the reason it is not among them.
type Selection struct {
	// Send is sorted by registry and name, without repeats, at most MaxNames long.
	Send []Package
	rows []reference
	held map[Package]facts.LatestReason
}

// Select applies every hold-back rule before duplicates are removed and before the limit: a name
// held back by any occurrence, in any context, is held back for all (FR-004 to FR-008, FR-010).
// processEnv are the names of the variables of the Abri process.
func Select(uses []facts.PackageUse, processEnv []string, holds Holds) Selection {
	for _, name := range processEnv {
		holds.variable(name)
	}
	for _, u := range uses {
		for _, name := range u.EnvNames {
			holds.variable(name)
		}
	}
	held := map[Package]facts.LatestReason{}
	hold := func(p Package, r facts.LatestReason) {
		if old, ok := held[p]; !ok || rank(r) < rank(old) {
			held[p] = r
		}
	}
	seen := map[reference]bool{}
	sendable := map[Package]bool{}
	var rows []reference
	for _, u := range uses {
		reason := entryHold(u)
		for _, word := range u.Words {
			for _, p := range candidates(word) {
				hold(p, cmp.Or(reason, facts.HeldOptions))
			}
		}
		pkg, pinned, ok := parse(u)
		if !ok {
			continue
		}
		if u.Fixed != "no" {
			pinned = ""
		}
		if r := (reference{pkg, pinned}); !seen[r] {
			seen[r] = true
			rows = append(rows, r)
		}
		switch {
		case pkg.Registry != facts.RegistryNPM && pkg.Registry != facts.RegistryPyPI:
			hold(pkg, facts.HeldLauncher)
		case reason != "":
			hold(pkg, reason)
		case u.Unsupported:
			// It holds nothing: the same name may be asked for through a covered launcher.
		case !u.Lookup:
			hold(pkg, facts.HeldOptions)
		default:
			sendable[pkg] = true
		}
	}
	s := Selection{held: map[Package]facts.LatestReason{}}
	for _, p := range slices.SortedFunc(maps.Keys(sendable), compare) {
		reason := cmp.Or(held[p], holds.of(p))
		switch {
		case reason != "":
		case len(s.Send) == MaxNames:
			reason = facts.HeldLimit
		default:
			s.Send = append(s.Send, p)
			continue
		}
		s.held[p] = reason
	}
	for _, r := range rows {
		if sendable[r.pkg] {
			continue
		}
		s.held[r.pkg] = cmp.Or(held[r.pkg], holds.of(r.pkg), facts.HeldLauncher)
	}
	slices.SortFunc(rows, func(a, b reference) int { return cmp.Or(compare(a.pkg, b.pkg), cmp.Compare(a.pinned, b.pinned)) })
	s.rows = rows
	return s
}

func compare(a, b Package) int {
	return cmp.Or(cmp.Compare(a.Registry, b.Registry), cmp.Compare(a.Name, b.Name))
}

// rank orders reasons, so the one shown does not depend on the order of the occurrences.
func rank(r facts.LatestReason) int {
	return slices.Index(facts.LatestReasons(), r)
}

// entryHold is what one entry's own surroundings say about its packages.
func entryHold(u facts.PackageUse) facts.LatestReason {
	switch {
	case u.UnreadEnvironment:
		return facts.HeldUnreadSettings
	case u.WorkingDirectory || slices.ContainsFunc(u.EnvNames, location):
		return facts.HeldLocation
	}
	return ""
}

// Hosts names the hosts a selection would ask, in order.
func (s Selection) Hosts() []string {
	var out []string
	for _, p := range s.Send {
		host := NPMHost
		if p.Registry == facts.RegistryPyPI {
			host = PyPIHost
		}
		if !slices.Contains(out, host) {
			out = append(out, host)
		}
	}
	return out
}

// Report states what was found. answers holds what the registries said for the names of Send; it
// is nil when nothing was asked, and at is then ignored. A name of Send without an answer is
// reported as not confirmed when nothing was asked, and as unfinished otherwise.
func (s Selection) Report(answers map[Package]Answer, at time.Time) facts.LatestReport {
	out := facts.LatestReport{Status: facts.LatestDeclined, Packages: []facts.LatestPackage{}}
	switch {
	case len(s.Send) == 0:
		out.Status = facts.LatestNothingToCheck
	case answers != nil:
		at = at.UTC().Truncate(time.Second)
		out.Status, out.CheckedAt, out.Hosts = facts.LatestChecked, &at, s.Hosts()
	}
	for _, r := range s.rows {
		row := facts.LatestPackage{Registry: r.pkg.Registry, Name: r.pkg.Name, Pinned: r.pinned}
		a, answered := answers[r.pkg]
		switch {
		case s.held[r.pkg] != "":
			row.Result, row.Reason = facts.ResultNotChecked, s.held[r.pkg]
		case answers == nil:
			row.Result, row.Reason = facts.ResultNotChecked, facts.HeldNotConfirmed
		case !answered:
			row.Result, row.Reason = facts.ResultUnknown, facts.FailDeadline
		default:
			row.Latest, row.Result, row.Reason = judge(r, a)
		}
		out.Packages = append(out.Packages, row)
	}
	return out
}

// judge compares one reference with a registry's answer. Anything that is not a valid version is
// unknown, never a match (FR-011, FR-012).
func judge(r reference, a Answer) (string, facts.LatestResult, facts.LatestReason) {
	if a.Reason != "" {
		return "", facts.ResultUnknown, a.Reason
	}
	if reason := checkVersion(r.pkg.Registry, a.Version); reason != "" {
		return "", facts.ResultUnknown, reason
	}
	if r.pinned == "" {
		return a.Version, facts.ResultNotFixed, ""
	}
	order, ok := compareVersions(r.pkg.Registry, r.pinned, a.Version)
	switch {
	case !ok:
		return a.Version, facts.ResultUnknown, facts.FailMalformed
	case order < 0:
		return a.Version, facts.ResultOlder, ""
	case order > 0:
		return a.Version, facts.ResultHigher, ""
	}
	return a.Version, facts.ResultMatches, ""
}

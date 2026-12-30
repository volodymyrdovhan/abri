package app

import (
	"github.com/volodymyrdovhan/abri/internal/drift"
	"github.com/volodymyrdovhan/abri/internal/facts"
)

// fallbackStore is a scope's store that, while the scope has no baseline of its own, compares with
// the newest snapshots of another scope. Saving and pruning stay in its own.
type fallbackStore struct {
	SnapshotStore
	older SnapshotStore
}

// WithFallback opens the store of a scope, backed by the store of an older scope for comparison.
func WithFallback(own, older func() SnapshotStore) func() SnapshotStore {
	return func() SnapshotStore { return fallbackStore{own(), older()} }
}

// Newest adds the older scope's snapshot when the scope itself has one fewer than a comparison
// needs: none for a scan, which asks for one, and only the newest for diff, which asks for two.
func (s fallbackStore) Newest(n int) Newest {
	got := s.SnapshotStore.Newest(n)
	if got.Refused || got.Unreadable || len(got.Entries) != n-1 {
		return got
	}
	older := s.older.Newest(1)
	got.Entries = append(got.Entries, older.Entries...)
	return got
}

// Close releases both stores.
func (s fallbackStore) Close() {
	s.SnapshotStore.Close()
	s.older.Close()
}

// Differ compares the two newest saved scans of a scope without scanning (spec FR-514).
type Differ struct {
	// Open gives the store of the scope.
	Open func() SnapshotStore
	// Version is the installed Abri version; Selection holds the installed rule pack's table and
	// version, with which the comparison is recomputed.
	Version   string
	Selection Selection
}

// Diff is the outcome of a comparison of saved scans.
type Diff struct {
	// Report is the change report; the zero value when Failure is set.
	Report facts.ChangeReport
	// Failure is set when the state directory exists but cannot be used: it was refused, or its
	// scope folder cannot be read. The command exits 1 and writes no report.
	Failure *Diagnostic
}

// Diff reads the newest two saved scans. Each is checked on its own and nothing falls back to an
// older one: a damaged side gives `no` with its reason and which side it was. One saved scan gives
// `first-scan`, none gives `no-snapshots`. With two usable ones the comparison is recomputed with
// the installed direction table, and a difference between the installed versions and the ones
// that made the later scan is stated.
func (d Differ) Diff() Diff {
	store := d.Open()
	defer store.Close()
	n := store.Newest(2)
	switch {
	case n.Refused:
		return Diff{Failure: &Diagnostic{Class: DiagUnavailable, Reason: string(facts.ComparisonStateDirectoryRefused), Path: n.Path}}
	case n.Unreadable:
		return Diff{Failure: &Diagnostic{Class: DiagUnavailable, Reason: string(facts.ComparisonUnreadable), Path: n.Path}}
	case len(n.Entries) == 0:
		return Diff{Report: facts.NewChangeReport(facts.ComparableNoSnapshots, "", "")}
	case len(n.Entries) == 1:
		return Diff{Report: facts.NewChangeReport(facts.ComparableFirstScan, "", "")}
	}
	to, from := n.Entries[0], n.Entries[1]
	for _, side := range []struct {
		which facts.ChangeSide
		entry StoredSnapshot
	}{{facts.SideFrom, from}, {facts.SideTo, to}} {
		if side.entry.Reason != "" {
			return Diff{Report: facts.NewChangeReport(facts.ComparableNo, side.entry.Reason, side.which)}
		}
	}
	report := drift.Compare(from.Side, to.Side, d.Selection.Directions)
	report.VersionNote = d.withInstalled(report.VersionNote, to.Side.Scan)
	return Diff{Report: report}
}

// withInstalled adds the versions installed now to the note when they differ from the later scan's.
func (d Differ) withInstalled(note *facts.VersionNote, later facts.Scan) *facts.VersionNote {
	var installed facts.InstalledVersions
	if later.Tool.Version != d.Version {
		installed.Tool = &facts.VersionPair{From: later.Tool.Version, To: d.Version}
	}
	if later.RulePack.Version != d.Selection.RulePack.Version {
		installed.RulePack = &facts.VersionPair{From: later.RulePack.Version, To: d.Selection.RulePack.Version}
	}
	if installed.Tool == nil && installed.RulePack == nil {
		return note
	}
	if note == nil {
		note = &facts.VersionNote{}
	}
	note.Installed = &installed
	return note
}

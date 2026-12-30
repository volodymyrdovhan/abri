package app

import (
	"time"

	"github.com/volodymyrdovhan/abri/internal/drift"
	"github.com/volodymyrdovhan/abri/internal/facts"
)

// RetainedSnapshots is how many complete snapshots of a scope are kept (spec FR-505).
const RetainedSnapshots = 10

// Tracker compares a scan with the baseline of its scope and saves it as the next one.
type Tracker struct {
	// Open gives the store of the scan's scope. It is nil when change tracking is off, and it is
	// called only when the comparison needs the store: a scan that is not compared never constructs
	// it, so nothing under the state directory is looked at (spec FR-515, FR-516).
	Open func() SnapshotStore
	// Now is the clock the snapshot's name is made from.
	Now func() time.Time
	// Name, when set, fills the change entries' names right after the comparison, so the outputs
	// and the saved snapshot carry the same names (spec FR-610).
	Name func(*facts.ChangeReport)
}

// DiagnosticClass is the kind of line a tracked scan puts on standard error (spec FR-517).
type DiagnosticClass string

// Diagnostic classes.
const (
	DiagUnavailable DiagnosticClass = "unavailable"
	DiagNotSaved    DiagnosticClass = "not-saved"
	DiagPrune       DiagnosticClass = "prune"
	DiagCleanup     DiagnosticClass = "cleanup"
)

// Diagnostic is one line for standard error: a class, a reason class and the absolute path it is
// about. It holds no inspected value.
type Diagnostic struct {
	Class  DiagnosticClass
	Reason string
	Path   string
}

// Tracking is a scan with its change report, waiting for the outputs to be written before it is
// saved.
type Tracking struct {
	// Scan is the scan with Changes filled.
	Scan facts.Scan
	// Notes are the diagnostics found while comparing.
	Notes []Diagnostic

	tracker  Tracker
	store    SnapshotStore
	side     drift.Side
	saveable bool
	degraded bool
	unread   int
}

// Track builds the change report of a scan and decides whether it can be saved. The order is part
// of the contract: a partial scan is `scan-incomplete` before the store is asked for anything; a
// refused state directory is `not-compared`; an absent baseline is a first scan; a damaged one is
// `no` with its reason; otherwise the two scans are compared. Nothing is created or changed here:
// the save happens in Commit, after every output has been written.
func (t Tracker) Track(out Outcome) *Tracking {
	tr := &Tracking{tracker: t}
	scan := out.Scan
	switch {
	case t.Open == nil:
		scan.Changes = facts.NewChangeReport(facts.ComparableNotCompared, facts.ComparisonNoSnapshot, "")
	case scan.Partial:
		scan.Changes = facts.NewChangeReport(facts.ComparableNotCompared, facts.ComparisonScanIncomplete, "")
	default:
		tr.store = t.Open()
		tr.compare(&scan, out)
	}
	if t.Name != nil {
		t.Name(&scan.Changes)
	}
	tr.Scan = scan
	tr.side = drift.Side{Scan: scan, Identities: out.Identities, Scheme: out.Scheme, NameList: out.NameList}
	return tr
}

func (tr *Tracking) compare(scan *facts.Scan, out Outcome) {
	n := tr.store.Newest(1)
	switch {
	case n.Refused:
		scan.Changes = facts.NewChangeReport(facts.ComparableNotCompared, facts.ComparisonStateDirectoryRefused, "")
		tr.Notes = append(tr.Notes, Diagnostic{Class: DiagUnavailable, Reason: string(facts.ComparisonStateDirectoryRefused), Path: n.Path})
		tr.degraded = true
	case n.Unreadable:
		scan.Changes = facts.NewChangeReport(facts.ComparableNo, facts.ComparisonUnreadable, facts.SideFrom)
		tr.Notes = append(tr.Notes, Diagnostic{Class: DiagUnavailable, Reason: string(facts.ComparisonUnreadable), Path: n.Path})
		tr.saveable = true
	case len(n.Entries) == 0:
		scan.Changes = facts.NewChangeReport(facts.ComparableFirstScan, "", "")
		tr.saveable = true
	case n.Entries[0].Reason != "":
		scan.Changes = facts.NewChangeReport(facts.ComparableNo, n.Entries[0].Reason, facts.SideFrom)
		tr.Notes = append(tr.Notes, Diagnostic{Class: DiagUnavailable, Reason: string(n.Entries[0].Reason), Path: n.Entries[0].Path})
		tr.saveable = true
	default:
		to := drift.Side{Scan: *scan, Identities: out.Identities, Scheme: out.Scheme, NameList: out.NameList}
		scan.Changes = drift.Compare(n.Entries[0].Side, to, out.Directions)
		tr.saveable = true
	}
}

// Degraded says the state directory was refused or a save failed: the scan's outputs are kept and
// the exit status is 3 (spec FR-515).
func (tr *Tracking) Degraded() bool { return tr.degraded }

// Commit saves the scan as the newest snapshot of its scope and removes the oldest beyond the
// retention. The caller runs it only when every output was written; it does nothing for a scan
// that is partial, was not compared, or whose state directory was refused.
func (tr *Tracking) Commit() []Diagnostic {
	if tr.store == nil || !tr.saveable {
		return nil
	}
	var notes []Diagnostic
	saved := tr.store.Save(tr.tracker.Now(), tr.side)
	if saved.Reason != "" {
		tr.degraded = true
		return append(notes, Diagnostic{Class: DiagNotSaved, Reason: saved.Reason, Path: saved.Path})
	}
	if saved.CleanupFailed {
		notes = append(notes, Diagnostic{Class: DiagCleanup, Reason: "cleanup-failed", Path: saved.Path})
	}
	pruned := tr.store.Prune(RetainedSnapshots)
	if pruned.Failed > 0 {
		notes = append(notes, Diagnostic{Class: DiagPrune, Reason: "prune-failed", Path: pruned.Path})
	}
	tr.unread = pruned.Unread
	return notes
}

// Unread is how many snapshot-named entries the last prune left unread because of its read budget;
// the command reports it as a debug line (spec FR-611).
func (tr *Tracking) Unread() int { return tr.unread }

// Close releases the store, if one was opened.
func (tr *Tracking) Close() {
	if tr.store != nil {
		tr.store.Close()
	}
}

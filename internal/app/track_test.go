package app

import (
	"testing"
	"time"

	"github.com/volodymyrdovhan/abri/internal/drift"
	"github.com/volodymyrdovhan/abri/internal/facts"
)

// fakeStore records every call, so a test can say what the Tracker asked of the store and when.
type fakeStore struct {
	newest Newest
	save   SaveResult
	prune  PruneResult

	baselines, saves, prunes, closes int
	saved                            drift.Side
	savedAt                          time.Time
	keep                             int
}

func (f *fakeStore) Newest(int) Newest { f.baselines++; return f.newest }
func (f *fakeStore) Save(at time.Time, side drift.Side) SaveResult {
	f.saves++
	f.saved, f.savedAt = side, at
	return f.save
}
func (f *fakeStore) Prune(keep int) PruneResult { f.prunes++; f.keep = keep; return f.prune }
func (f *fakeStore) Close()                     { f.closes++ }

var trackClock = time.Date(2026, 11, 4, 9, 30, 0, 123, time.UTC)

func trackedOutcome(partial bool, factIDs ...string) Outcome {
	scan := facts.Scan{Partial: partial, ScannedAt: trackClock, Facts: []facts.Fact{}, Findings: []facts.Finding{}}
	for _, id := range factIDs {
		scan.Facts = append(scan.Facts, facts.Fact{ID: id, Kind: facts.KindMCPServer, Subject: id, Attrs: map[string]any{}})
	}
	return Outcome{Scan: scan, Identities: facts.Identities{}, Scheme: 1, NameList: "names"}
}

func tracker(store *fakeStore, opened *int) Tracker {
	return Tracker{Open: func() SnapshotStore { *opened++; return store }, Now: func() time.Time { return trackClock }}
}

func TestTrackerOrder(t *testing.T) {
	t.Run("tracking off never constructs the store", func(t *testing.T) {
		tr := Tracker{Now: func() time.Time { return trackClock }}.Track(trackedOutcome(false))
		defer tr.Close()
		if got := tr.Scan.Changes; got.Comparable != facts.ComparableNotCompared || got.Reason != facts.ComparisonNoSnapshot {
			t.Errorf("changes = %s/%s", got.Comparable, got.Reason)
		}
		if notes := tr.Commit(); notes != nil || tr.Degraded() {
			t.Errorf("commit = %v, degraded = %v; want nothing", notes, tr.Degraded())
		}
	})

	t.Run("a partial scan is not compared and the store is never asked", func(t *testing.T) {
		store, opened := &fakeStore{newest: Newest{Entries: []StoredSnapshot{{}}}}, 0
		tr := tracker(store, &opened).Track(trackedOutcome(true))
		defer tr.Close()
		if tr.Scan.Changes.Reason != facts.ComparisonScanIncomplete || tr.Scan.Changes.Comparable != facts.ComparableNotCompared {
			t.Errorf("changes = %+v", tr.Scan.Changes)
		}
		if notes := tr.Commit(); notes != nil {
			t.Errorf("notes = %v", notes)
		}
		if opened != 0 || store.baselines+store.saves+store.prunes+store.closes != 0 {
			t.Errorf("the store was used: opened %d, %+v", opened, store)
		}
	})

	t.Run("a refused state directory is not compared, not saved, and degrades the run", func(t *testing.T) {
		store, opened := &fakeStore{newest: Newest{Refused: true, Path: "/state"}}, 0
		tr := tracker(store, &opened).Track(trackedOutcome(false))
		defer tr.Close()
		if tr.Scan.Changes.Reason != facts.ComparisonStateDirectoryRefused || tr.Scan.Changes.Comparable != facts.ComparableNotCompared {
			t.Errorf("changes = %+v", tr.Scan.Changes)
		}
		if len(tr.Notes) != 1 || tr.Notes[0] != (Diagnostic{DiagUnavailable, "state-directory-refused", "/state"}) {
			t.Errorf("notes = %+v", tr.Notes)
		}
		if !tr.Degraded() || tr.Commit() != nil || store.saves != 0 {
			t.Errorf("degraded = %v, saves = %d", tr.Degraded(), store.saves)
		}
	})

	t.Run("no baseline is a first scan and is saved, then pruned to ten", func(t *testing.T) {
		store, opened := &fakeStore{}, 0
		tr := tracker(store, &opened).Track(trackedOutcome(false, "a"))
		defer tr.Close()
		if tr.Scan.Changes.Comparable != facts.ComparableFirstScan || len(tr.Notes) != 0 || tr.Degraded() {
			t.Errorf("changes = %+v, notes = %v", tr.Scan.Changes, tr.Notes)
		}
		if notes := tr.Commit(); notes != nil {
			t.Errorf("notes = %v", notes)
		}
		if store.saves != 1 || store.prunes != 1 || store.keep != RetainedSnapshots || RetainedSnapshots != 10 {
			t.Errorf("saves %d, prunes %d, keep %d", store.saves, store.prunes, store.keep)
		}
		if !store.savedAt.Equal(trackClock) {
			t.Errorf("saved at %v", store.savedAt)
		}
		if got := store.saved.Scan.Changes.Comparable; got != facts.ComparableFirstScan {
			t.Errorf("the saved scan holds its own change report; comparable = %s", got)
		}
		if store.saved.Scheme != 1 || store.saved.NameList != "names" {
			t.Errorf("saved stamps = %d %q", store.saved.Scheme, store.saved.NameList)
		}
	})

	t.Run("a damaged baseline is not compared, is reported, and the scan is saved as the next one", func(t *testing.T) {
		store, opened := &fakeStore{newest: Newest{Entries: []StoredSnapshot{{Reason: facts.ComparisonCorrupt, Path: "/state/s.json"}}}}, 0
		tr := tracker(store, &opened).Track(trackedOutcome(false))
		defer tr.Close()
		got := tr.Scan.Changes
		if got.Comparable != facts.ComparableNo || got.Reason != facts.ComparisonCorrupt || got.Side != facts.SideFrom {
			t.Errorf("changes = %+v", got)
		}
		if len(tr.Notes) != 1 || tr.Notes[0].Reason != "corrupt" || tr.Degraded() {
			t.Errorf("notes = %+v, degraded = %v", tr.Notes, tr.Degraded())
		}
		tr.Commit()
		if store.saves != 1 {
			t.Errorf("saves = %d", store.saves)
		}
	})

	t.Run("an unreadable scope folder is not compared, is reported, and the scan is still saved", func(t *testing.T) {
		store, opened := &fakeStore{newest: Newest{Unreadable: true, Path: "/state"}}, 0
		tr := tracker(store, &opened).Track(trackedOutcome(false))
		defer tr.Close()
		if got := tr.Scan.Changes; got.Comparable != facts.ComparableNo || got.Reason != facts.ComparisonUnreadable || got.Side != facts.SideFrom {
			t.Errorf("changes = %+v", got)
		}
		tr.Commit()
		if store.saves != 1 {
			t.Errorf("saves = %d", store.saves)
		}
	})

	t.Run("a usable baseline is compared", func(t *testing.T) {
		old := trackedOutcome(false, "a")
		store, opened := &fakeStore{newest: Newest{Entries: []StoredSnapshot{{Side: drift.Side{Scan: old.Scan, Identities: old.Identities, Scheme: 1, NameList: "names"}}}}}, 0
		tr := tracker(store, &opened).Track(trackedOutcome(false, "a", "b"))
		defer tr.Close()
		got := tr.Scan.Changes
		if got.Comparable != facts.ComparableYes || len(got.Changes) != 1 || got.Changes[0].FactID != "b" || got.Changes[0].Change != facts.ChangeKindAdded {
			t.Errorf("changes = %+v", got)
		}
	})
}

func TestTrackerCommitFailures(t *testing.T) {
	t.Run("a save that did not happen degrades the run and skips the prune", func(t *testing.T) {
		store, opened := &fakeStore{save: SaveResult{Reason: "write-failed", Path: "/state"}}, 0
		tr := tracker(store, &opened).Track(trackedOutcome(false))
		defer tr.Close()
		notes := tr.Commit()
		if len(notes) != 1 || notes[0] != (Diagnostic{DiagNotSaved, "write-failed", "/state"}) || !tr.Degraded() || store.prunes != 0 {
			t.Errorf("notes = %+v, degraded = %v, prunes = %d", notes, tr.Degraded(), store.prunes)
		}
	})

	t.Run("a temporary name left behind and a failed prune are warnings only", func(t *testing.T) {
		store, opened := &fakeStore{save: SaveResult{CleanupFailed: true, Path: "/state"}, prune: PruneResult{Failed: 2, Path: "/state/s"}}, 0
		tr := tracker(store, &opened).Track(trackedOutcome(false))
		defer tr.Close()
		notes := tr.Commit()
		if len(notes) != 2 || notes[0].Class != DiagCleanup || notes[1] != (Diagnostic{DiagPrune, "prune-failed", "/state/s"}) {
			t.Errorf("notes = %+v", notes)
		}
		if tr.Degraded() {
			t.Error("a warning must not change the exit status")
		}
	})

	t.Run("entries a prune left unread are counted, not a warning", func(t *testing.T) {
		store, opened := &fakeStore{prune: PruneResult{Unread: 7, Path: "/state/s"}}, 0
		tr := tracker(store, &opened).Track(trackedOutcome(false))
		defer tr.Close()
		if notes := tr.Commit(); len(notes) != 0 || tr.Unread() != 7 || tr.Degraded() {
			t.Errorf("notes = %+v, unread = %d, degraded = %v", notes, tr.Unread(), tr.Degraded())
		}
	})

	t.Run("close releases the store", func(t *testing.T) {
		store, opened := &fakeStore{}, 0
		tr := tracker(store, &opened).Track(trackedOutcome(false))
		tr.Close()
		if store.closes != 1 {
			t.Errorf("closes = %d", store.closes)
		}
	})
}

package app

import (
	"testing"

	"github.com/volodymyrdovhan/abri/internal/drift"
	"github.com/volodymyrdovhan/abri/internal/facts"
)

func stored(version, pack string, ids ...string) StoredSnapshot {
	out := trackedOutcome(false, ids...)
	out.Scan.Tool.Version, out.Scan.RulePack.Version = version, pack
	return StoredSnapshot{Side: drift.Side{Scan: out.Scan, Identities: out.Identities, Scheme: 1, NameList: "names"}}
}

func differ(store *fakeStore, version, pack string) Differ {
	return Differ{
		Open: func() SnapshotStore { return store }, Version: version,
		Selection: Selection{RulePack: facts.RulePack{Version: pack}},
	}
}

func TestDiffStates(t *testing.T) {
	t.Run("no snapshots", func(t *testing.T) {
		store := &fakeStore{}
		got := differ(store, "1", "p").Diff()
		if got.Failure != nil || got.Report.Comparable != facts.ComparableNoSnapshots || store.closes != 1 {
			t.Errorf("diff = %+v, closes %d", got, store.closes)
		}
	})
	t.Run("one snapshot is a first scan, however it reads", func(t *testing.T) {
		store := &fakeStore{newest: Newest{Entries: []StoredSnapshot{{Reason: facts.ComparisonCorrupt}}}}
		if got := differ(store, "1", "p").Diff(); got.Report.Comparable != facts.ComparableFirstScan {
			t.Errorf("comparable = %s", got.Report.Comparable)
		}
	})
	t.Run("a refused or unreadable state directory is a failure, not a report", func(t *testing.T) {
		for name, n := range map[string]Newest{
			"refused":    {Refused: true, Path: "/state"},
			"unreadable": {Unreadable: true, Path: "/state"},
		} {
			got := differ(&fakeStore{newest: n}, "1", "p").Diff()
			if got.Failure == nil || got.Failure.Path != "/state" || got.Report.Comparable != "" {
				t.Errorf("%s: diff = %+v", name, got)
			}
		}
	})
	t.Run("each damaged side is named and never replaced by another snapshot", func(t *testing.T) {
		good := stored("1", "p")
		for name, tc := range map[string]struct {
			entries []StoredSnapshot
			side    facts.ChangeSide
		}{
			"older": {[]StoredSnapshot{good, {Reason: facts.ComparisonPartial}}, facts.SideFrom},
			"newer": {[]StoredSnapshot{{Reason: facts.ComparisonNotOwned}, good}, facts.SideTo},
		} {
			got := differ(&fakeStore{newest: Newest{Entries: tc.entries}}, "1", "p").Diff().Report
			if got.Comparable != facts.ComparableNo || got.Side != tc.side {
				t.Errorf("%s: %s/%s/%s", name, got.Comparable, got.Reason, got.Side)
			}
		}
	})
}

func TestDiffComparesTheNewestTwoWithTheInstalledPack(t *testing.T) {
	newer, older := stored("1", "p", "a", "b"), stored("1", "p", "a")
	store := &fakeStore{newest: Newest{Entries: []StoredSnapshot{newer, older}}}
	got := differ(store, "1", "p").Diff().Report
	if got.Comparable != facts.ComparableYes || len(got.Changes) != 1 || got.Changes[0].FactID != "b" || got.Changes[0].Change != facts.ChangeKindAdded {
		t.Fatalf("report = %+v", got)
	}
	if got.VersionNote != nil {
		t.Errorf("nothing differs, yet there is a note: %+v", got.VersionNote)
	}
	if store.saves+store.prunes != 0 {
		t.Error("diff must not save or prune")
	}

	t.Run("the installed versions are stated when they differ from the later scan's", func(t *testing.T) {
		got := differ(store, "2", "q").Diff().Report
		n := got.VersionNote
		if n == nil || n.Installed == nil || n.Installed.Tool == nil || n.Installed.RulePack == nil {
			t.Fatalf("note = %+v", n)
		}
		if *n.Installed.Tool != (facts.VersionPair{From: "1", To: "2"}) || *n.Installed.RulePack != (facts.VersionPair{From: "p", To: "q"}) {
			t.Errorf("installed = %+v %+v", n.Installed.Tool, n.Installed.RulePack)
		}
		if n.Tool != nil || n.RulePack != nil {
			t.Error("the two scans share their versions, so the between-scans note stays empty")
		}
	})
	t.Run("a difference between the two scans is kept beside it", func(t *testing.T) {
		store := &fakeStore{newest: Newest{Entries: []StoredSnapshot{stored("1", "q", "a"), stored("1", "p", "a")}}}
		n := differ(store, "1", "q").Diff().Report.VersionNote
		if n == nil || n.RulePack == nil || *n.RulePack != (facts.VersionPair{From: "p", To: "q"}) || n.Installed != nil {
			t.Errorf("note = %+v", n)
		}
	})
}

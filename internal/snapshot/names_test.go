package snapshot

import (
	"errors"
	"slices"
	"testing"
	"time"
)

func TestNameGrammar(t *testing.T) {
	good := []string{
		"snapshot-20261104T101500.000000001Z-000.json", "snapshot-20261104T101500.999999999Z-999.json",
	}
	for _, name := range good {
		if !IsFinal(name) || IsTemp(name) {
			t.Errorf("%q must be a final name", name)
		}
	}
	bad := []string{
		"", "snapshot.json", "snapshot-20261104T101500.000000001Z-000.json.bak", "snapshot-20261104T101500Z-000.json",
		"snapshot-20261104T101500.000000001Z-0.json", "snapshot-20261104T101500.000000001Z-0000.json",
		"Snapshot-20261104T101500.000000001Z-000.json", "x/snapshot-20261104T101500.000000001Z-000.json",
		"snapshot-20261104T101500.000000001Z-000.json\n", ".abri-0123456789abcdef.tmp", "snapshot-2026-000.json",
	}
	for _, name := range bad {
		if IsFinal(name) {
			t.Errorf("%q must not be a final name", name)
		}
	}
	for _, name := range []string{".abri-0123456789abcdef.tmp", ".abri-fedcba9876543210.tmp"} {
		if !IsTemp(name) {
			t.Errorf("%q must be a temporary name", name)
		}
	}
	for _, name := range []string{".abri-0123456789abcde.tmp", ".abri-0123456789ABCDEF.tmp", ".abri-0123456789abcdef.tmp.bak", "abri-0123456789abcdef.tmp"} {
		if IsTemp(name) {
			t.Errorf("%q must not be a temporary name", name)
		}
	}
}

func TestClassify(t *testing.T) {
	got := Classify([]string{
		"snapshot-20261104T101500.000000002Z-000.json", "notes.txt", ".abri-0123456789abcdef.tmp",
		"snapshot-20261104T101500.000000001Z-000.json", ".DS_Store", "snapshot-20261104T101500.000000001Z-001.json",
	})
	want := []string{
		"snapshot-20261104T101500.000000001Z-000.json", "snapshot-20261104T101500.000000001Z-001.json",
		"snapshot-20261104T101500.000000002Z-000.json",
	}
	if !slices.Equal(got.Final, want) || got.Temp != 1 || got.Foreign != 2 {
		t.Errorf("classified = %+v", got)
	}
}

func TestNextName(t *testing.T) {
	at := time.Date(2026, 11, 4, 10, 15, 0, 123456789, time.UTC)
	first, err := NextName(at, nil)
	if err != nil || first != "snapshot-20261104T101500.123456789Z-000.json" {
		t.Fatalf("first = %q, %v", first, err)
	}
	// A later scan orders after it with the counter reset.
	later, _ := NextName(at.Add(time.Second), []string{first})
	if later != "snapshot-20261104T101501.123456789Z-000.json" || later <= first {
		t.Errorf("later = %q", later)
	}
	// The same nanosecond takes the next counter.
	same, _ := NextName(at, []string{first})
	if same != "snapshot-20261104T101500.123456789Z-001.json" || same <= first {
		t.Errorf("same = %q", same)
	}
	// A clock that moved back still orders last, using the newest name's time.
	back, _ := NextName(at.Add(-time.Hour), []string{first, same})
	if back != "snapshot-20261104T101500.123456789Z-002.json" || back <= same {
		t.Errorf("back = %q", back)
	}
	// The scan time is taken in UTC whatever its zone.
	zone := time.FixedZone("plus2", 2*3600)
	utc, _ := NextName(at.In(zone), nil)
	if utc != first {
		t.Errorf("zone changed the name: %q", utc)
	}
	// The counter runs out.
	if _, err := NextName(at, []string{"snapshot-20261104T101500.123456789Z-999.json"}); !errors.Is(err, ErrNamesExhausted) {
		t.Errorf("err = %v, want exhausted", err)
	}
	// A name that is not a snapshot name cannot be the newest.
	if _, err := NextName(at, []string{"snapshot-garbage.json"}); err == nil {
		t.Error("a malformed newest name must be refused")
	}
}

func TestNamesOrderByTime(t *testing.T) {
	var names []string
	at := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	for i := range 30 {
		name, err := NextName(at.Add(time.Duration(i)*time.Nanosecond*37), names)
		if err != nil {
			t.Fatal(err)
		}
		names = append(names, name)
	}
	if !slices.IsSorted(names) {
		t.Errorf("names are not in creation order: %v", names)
	}
}

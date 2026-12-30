package snapshot

import (
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/volodymyrdovhan/abri/internal/reportfile"
)

// seeded lays snapshot-named entries into a scope folder, oldest first, one second apart from
// `epoch`: "c" a complete snapshot, "d" a damaged one, "f" a snapshot of another scope.
func seeded(t *testing.T, state, kinds string) {
	t.Helper()
	if _, err := saveOnce(t, state, epoch.Add(-time.Hour), reportfile.DirHooks{}); err != nil {
		t.Fatal(err)
	}
	scope := scopeOf(state)
	first := finalNames(t, state)[0]
	if err := os.Remove(filepath.Join(scope, first)); err != nil {
		t.Fatal(err)
	}
	good, err := Marshal(testSnapshot(), testKey, nil)
	if err != nil {
		t.Fatal(err)
	}
	foreign, err := Marshal(testSnapshot(), "ffffffffffffffff", nil)
	if err != nil {
		t.Fatal(err)
	}
	content := map[rune][]byte{'c': good, 'd': []byte("garbage"), 'f': foreign}
	for i, k := range kinds {
		name, err := NextName(epoch.Add(time.Duration(i)*time.Second), nil)
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(scope, name), content[k], 0o600); err != nil {
			t.Fatal(err)
		}
	}
}

// countedPrune runs one prune and returns what it did and how many snapshot-named entries of the
// scope folder it looked at.
func countedPrune(t *testing.T, state string) (Pruned, int) {
	t.Helper()
	scope := scopeOf(state) + string(filepath.Separator)
	seen := map[string]bool{}
	got := prune(t, state, 10, reportfile.DirHooks{Observe: func(path string) {
		if name, ok := strings.CutPrefix(path, scope); ok && IsFinal(name) {
			seen[name] = true
		}
	}})
	return got, len(seen)
}

// saveNewest saves one snapshot that orders after every entry, as the next scan would.
func saveNewest(t *testing.T, state string, round int) string {
	t.Helper()
	saved, err := saveOnce(t, state, epoch.Add(time.Duration(1000+round)*time.Hour), reportfile.DirHooks{})
	if err != nil {
		t.Fatal(err)
	}
	return saved.Name
}

// TestPruneIsBounded (spec FR-611, SC-609): one prune reads at most 32 snapshot-named entries,
// newest first, and still reaches the retention of the newest 10 complete snapshots.
func TestPruneIsBounded(t *testing.T) {
	t.Run("200 complete converge in 9 prunes", func(t *testing.T) {
		state := filepath.Join(tempDir(t), "state")
		seeded(t, state, strings.Repeat("c", 200))
		all := finalNames(t, state)
		for round := 1; round <= 9; round++ {
			got, reads := countedPrune(t, state)
			if reads > pruneBudget {
				t.Fatalf("prune %d read %d entries, budget %d", round, reads, pruneBudget)
			}
			if round < 9 && (got.Removed != pruneBudget-10 || got.Unread == 0) {
				t.Errorf("prune %d = %+v, want %d removed and some unread", round, got, pruneBudget-10)
			}
		}
		if final := finalNames(t, state); !slices.Equal(final, all[190:]) {
			t.Errorf("after 9 prunes %d entries left, want the newest 10", len(final))
		}
	})

	t.Run("12 complete reach 10 in one", func(t *testing.T) {
		state := filepath.Join(tempDir(t), "state")
		seeded(t, state, strings.Repeat("c", 12))
		all := finalNames(t, state)
		got, reads := countedPrune(t, state)
		if got != (Pruned{Removed: 2}) || reads != 12 || !slices.Equal(finalNames(t, state), all[2:]) {
			t.Errorf("pruned %+v after %d reads, left %v", got, reads, finalNames(t, state))
		}
	})

	t.Run("damaged and foreign entries survive", func(t *testing.T) {
		state := filepath.Join(tempDir(t), "state")
		seeded(t, state, "cdcfc"+strings.Repeat("c", 10))
		all := finalNames(t, state)
		got, _ := countedPrune(t, state)
		want := []string{all[1], all[3]}
		want = append(want, all[5:]...)
		if got.Removed != 3 || !slices.Equal(finalNames(t, state), want) {
			t.Errorf("pruned %+v, left %v, want %v", got, finalNames(t, state), want)
		}
	})

	t.Run("budget spent in the keep pass removes nothing", func(t *testing.T) {
		state := filepath.Join(tempDir(t), "state")
		seeded(t, state, strings.Repeat("c", 5)+strings.Repeat("d", 30)+strings.Repeat("c", 5))
		got, reads := countedPrune(t, state)
		if got.Removed != 0 || got.Failed != 0 || got.Unread != 40-pruneBudget || reads != pruneBudget {
			t.Errorf("pruned %+v after %d reads, want nothing removed and %d unread", got, reads, 40-pruneBudget)
		}
		if n := len(finalNames(t, state)); n != 40 {
			t.Errorf("%d entries left, want 40", n)
		}
	})

	t.Run("the limit keeps the folder size", func(t *testing.T) {
		state := filepath.Join(tempDir(t), "state")
		seeded(t, state, strings.Repeat("c", 5)+strings.Repeat("d", 25)+strings.Repeat("c", 10))
		size := len(finalNames(t, state))
		for round := range 5 {
			saveNewest(t, state, round)
			got, reads := countedPrune(t, state)
			if reads > pruneBudget || got.Removed != 1 || got.Unread == 0 {
				t.Errorf("round %d: pruned %+v after %d reads, want one removed and some unread", round, got, reads)
			}
			if n := len(finalNames(t, state)); n != size {
				t.Errorf("round %d: %d entries, want the folder to stay at %d", round, n, size)
			}
		}
	})

	t.Run("repeated scans converge", func(t *testing.T) {
		state := filepath.Join(tempDir(t), "state")
		seeded(t, state, "dfd"+strings.Repeat("c", 197))
		odd := finalNames(t, state)[:3]
		var newest []string
		for round := range 12 {
			newest = append(newest, saveNewest(t, state, round))
			if _, reads := countedPrune(t, state); reads > pruneBudget {
				t.Fatalf("round %d read %d entries, budget %d", round, reads, pruneBudget)
			}
		}
		want := append(slices.Clone(odd), newest[len(newest)-10:]...)
		slices.Sort(want)
		if got := finalNames(t, state); !slices.Equal(got, want) {
			t.Errorf("after 12 scans %d entries left, want the newest 10 plus the 3 damaged and foreign", len(got))
		}
	})
}

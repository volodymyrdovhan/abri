package app_test

import (
	"testing"
	"time"

	"github.com/volodymyrdovhan/abri/internal/app"
	"github.com/volodymyrdovhan/abri/internal/drift"
)

// listStore is a scope's store that holds a given number of snapshots, told apart by path.
type listStore []string

func (s listStore) Newest(n int) app.Newest {
	var out app.Newest
	for _, path := range s[:min(n, len(s))] {
		out.Entries = append(out.Entries, app.StoredSnapshot{Path: path})
	}
	return out
}
func (listStore) Save(time.Time, drift.Side) app.SaveResult { return app.SaveResult{} }
func (listStore) Prune(int) app.PruneResult                 { return app.PruneResult{} }
func (listStore) Close()                                    {}

func TestFallbackStore(t *testing.T) {
	older := listStore{"old1", "old2"}
	tests := []struct {
		name string
		own  listStore
		n    int
		want []string
	}{
		{"a first scan compares with the older scope", nil, 1, []string{"old1"}},
		{"its own baseline wins", listStore{"a"}, 1, []string{"a"}},
		{"diff with one snapshot adds an older one", listStore{"a"}, 2, []string{"a", "old1"}},
		{"diff with two keeps its own", listStore{"a", "b"}, 2, []string{"a", "b"}},
		{"diff with none compares nothing", nil, 2, nil},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			store := app.WithFallback(func() app.SnapshotStore { return tt.own }, func() app.SnapshotStore { return older })()
			defer store.Close()
			var got []string
			for _, e := range store.Newest(tt.n).Entries {
				got = append(got, e.Path)
			}
			if len(got) != len(tt.want) {
				t.Fatalf("entries %q, want %q", got, tt.want)
			}
			for i := range got {
				if got[i] != tt.want[i] {
					t.Fatalf("entries %q, want %q", got, tt.want)
				}
			}
		})
	}
}

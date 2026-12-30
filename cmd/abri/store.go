package main

import (
	"errors"
	"fmt"
	"io"
	"time"

	"github.com/volodymyrdovhan/abri/internal/app"
	"github.com/volodymyrdovhan/abri/internal/drift"
	"github.com/volodymyrdovhan/abri/internal/report"
	"github.com/volodymyrdovhan/abri/internal/snapshot"
)

// stateStore adapts the snapshot store to the application's port. It is wiring: the JSON escape
// pass of the reports is handed to the store here, because the store may not import the report
// package.
type stateStore struct{ store *snapshot.Store }

func (s stateStore) Newest(n int) app.Newest {
	if r := s.store.Refusal(); r != nil {
		return app.Newest{Refused: true, Path: r.Path}
	}
	entries, err := s.store.Newest(n)
	if err != nil {
		return app.Newest{Unreadable: true, Path: s.store.StateDir()}
	}
	out := app.Newest{Path: s.store.StateDir()}
	for _, e := range entries {
		out.Entries = append(out.Entries, app.StoredSnapshot{
			Path: e.Path, Reason: e.Reason,
			Side: drift.Side{Scan: e.Snapshot.Scan, Identities: e.Snapshot.Identities, Scheme: e.Snapshot.Scheme, NameList: e.Snapshot.NameList},
		})
	}
	return out
}

func (s stateStore) Save(at time.Time, side drift.Side) app.SaveResult {
	saved, err := s.store.Save(at, snapshot.Snapshot{
		Scan: side.Scan, Identities: side.Identities, Scheme: side.Scheme, NameList: side.NameList,
	}, report.EscapeHiddenJSON)
	path := s.store.StateDir()
	if r := s.store.Refusal(); r != nil {
		path = r.Path
	}
	if err != nil {
		var failed *snapshot.SaveError
		if errors.As(err, &failed) {
			return app.SaveResult{Reason: string(failed.Reason), Path: path}
		}
		return app.SaveResult{Reason: string(snapshot.SaveFailed), Path: path}
	}
	return app.SaveResult{CleanupFailed: saved.CleanupFailed, Path: path}
}

func (s stateStore) Prune(keep int) app.PruneResult {
	pruned := s.store.Prune(keep)
	path := s.store.StateDir()
	if dir := s.store.ScopeDir(); dir != nil {
		path = dir.Display
	}
	return app.PruneResult{Failed: pruned.Failed, Unread: pruned.Unread, Path: path}
}

func (s stateStore) Close() { s.store.Close() }

// writeDiagnostics prints one line on standard error for each note: the reason class and the
// escaped display path, never an inspected value (spec FR-517).
func writeDiagnostics(stderr io.Writer, notes []app.Diagnostic, display func(string) string) {
	for _, n := range notes {
		what := map[app.DiagnosticClass]string{
			app.DiagUnavailable: "change tracking unavailable",
			app.DiagNotSaved:    "the snapshot was not saved",
			app.DiagPrune:       "an old snapshot could not be removed",
			app.DiagCleanup:     "a temporary snapshot file could not be removed",
		}[n.Class]
		_, _ = fmt.Fprintf(stderr, "abri: %s: %s (%s)\n", what, report.Escape(n.Reason), report.Escape(display(n.Path)))
	}
}

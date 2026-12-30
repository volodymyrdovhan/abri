// Package app runs Abri's use cases through ports it declares; cmd/abri wires the adapters.
package app

import (
	"context"
	"time"

	"github.com/volodymyrdovhan/abri/internal/drift"
	"github.com/volodymyrdovhan/abri/internal/facts"
	"github.com/volodymyrdovhan/abri/internal/rules"
)

// RuleSource loads the rule pack.
type RuleSource interface {
	Load() (rules.PackDefinition, error)
}

// Platform reports operating-system facts.
type Platform interface {
	Info(ctx context.Context) (facts.Platform, error)
}

// Agent collects and interprets one AI agent's configuration.
type Agent interface {
	Name() string
	Scan(ctx context.Context, req facts.ScanRequest) (facts.AgentResult, error)
}

// ScopeResolver names the canonical configuration homes and named projects an agent would assess,
// from metadata only. A snapshot's scope key is made of them (spec FR-502). An agent that cannot
// give them does not implement it.
type ScopeResolver interface {
	Scope(req facts.ScanRequest) (homes, projects []string, err error)
}

// StoredSnapshot is one saved scan of the scope, read and checked: Side holds it when Reason is
// empty, and Reason says why it cannot be used otherwise (spec FR-506).
type StoredSnapshot struct {
	Side   drift.Side
	Reason facts.ComparisonReason
	// Path is the absolute path of the file, for diagnostics.
	Path string
}

// Newest is what the store holds at the top of the scope.
type Newest struct {
	// Refused says the state directory failed its checks, so nothing is read from or written to it
	// in this run (spec FR-501); Path is the level that failed.
	Refused bool
	// Unreadable says the scope's folder could not be listed; Path is the state directory.
	Unreadable bool
	Path       string
	// Entries are the newest saved scans, newest first.
	Entries []StoredSnapshot
}

// SaveResult is what saving a snapshot did. Reason is empty when it was saved.
type SaveResult struct {
	Reason string
	// CleanupFailed says the file was saved but its temporary name could not be removed.
	CleanupFailed bool
	Path          string
}

// PruneResult is what removing old snapshots did.
type PruneResult struct {
	Failed int
	// Unread counts the snapshot-named entries the prune's read budget did not reach (spec FR-611).
	Unread int
	Path   string
}

// SnapshotStore is the owner-only store of past scans of one scope, implemented by an adapter.
type SnapshotStore interface {
	// Newest reads the newest n saved scans of the scope, each checked on its own.
	Newest(n int) Newest
	Save(at time.Time, side drift.Side) SaveResult
	Prune(keep int) PruneResult
	Close()
}

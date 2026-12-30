package snapshot

import (
	"errors"
	"time"

	"github.com/volodymyrdovhan/abri/internal/reportfile"
)

// SaveReason is the reason class of a save that did not happen (spec FR-517).
type SaveReason string

// Save reasons.
const (
	SaveRefused    SaveReason = "state-directory-refused"
	SavePermission SaveReason = "permission-denied"
	SaveFailed     SaveReason = "write-failed"
	// SaveDirectoryMissing: the folder that should hold the state directory does not exist, and
	// Abri creates the state directory's own levels only (spec FR-612).
	SaveDirectoryMissing SaveReason = "directory-missing"
)

// SaveError is a save that did not happen. It carries the reason class only, because a message
// built from an operating system error could name inspected paths. No snapshot was added or
// changed.
type SaveError struct{ Reason SaveReason }

func (e *SaveError) Error() string { return "snapshot not saved: " + string(e.Reason) }

// saveAttempts bounds the retries when another scan takes the name first.
const saveAttempts = 16

// Saved is a save that took effect.
type Saved struct {
	// Name is the file name the snapshot was given.
	Name string
	// CleanupFailed says the temporary name could not be removed after the file was published; the
	// snapshot is saved and the temporary file is ignored by everything that reads the folder.
	CleanupFailed bool
}

// Save adds a snapshot as the newest of its scope. Levels that do not exist are created now, each
// with mode exactly 0700; nothing is created before. The snapshot is published under a name that
// orders after every existing snapshot by a hard link that cannot replace a file, so two scans
// saving at the same moment each keep their own (spec FR-504, FR-522). escape, when given, is
// applied to the encoded JSON (see Marshal).
func (s *Store) Save(at time.Time, snap Snapshot, escape func([]byte) []byte) (Saved, error) {
	if s.refusal != nil {
		return Saved{}, &SaveError{SaveRefused}
	}
	if err := s.ensureLevels(); err != nil {
		return Saved{}, err
	}
	data, err := Marshal(snap, s.key, escape)
	if err != nil {
		return Saved{}, &SaveError{SaveFailed}
	}
	dir := s.dirs[len(s.dirs)-1]
	for range saveAttempts {
		listed, err := s.List()
		if err != nil {
			return Saved{}, saveError(err)
		}
		name, err := NextName(at, listed.Final)
		if err != nil {
			return Saved{}, &SaveError{SaveFailed}
		}
		published, err := dir.Publish(name, data)
		switch {
		case err == nil:
			return Saved{Name: name, CleanupFailed: published.CleanupFailed}, nil
		case reasonOf(err) == reportfile.ReasonExists:
			// Another scan took the name between the listing and the link: list again.
		default:
			return Saved{}, saveError(err)
		}
	}
	return Saved{}, &SaveError{SaveFailed}
}

// ensureLevels creates the levels of the state directory that are missing, one by one. A level that
// another scan created first is opened and checked like any other.
func (s *Store) ensureLevels() error {
	if s.parentMissing {
		return &SaveError{SaveDirectoryMissing}
	}
	if s.parent == nil {
		return &SaveError{SaveFailed}
	}
	cur := s.parent
	if len(s.dirs) > 0 {
		cur = s.dirs[len(s.dirs)-1]
	}
	for i := len(s.dirs); i < len(s.names); i++ {
		child, err := cur.Mkdir(s.names[i])
		if reasonOf(err) == reportfile.ReasonExists {
			child, err = cur.Child(s.names[i])
			if err == nil {
				if reason := checkLevel(child); reason != "" {
					s.refusal = &Refusal{Path: child.Display, Reason: reason}
					child.Close()
					return &SaveError{SaveRefused}
				}
			}
		}
		if err != nil {
			return saveError(err)
		}
		s.dirs = append(s.dirs, child)
		cur = child
	}
	return nil
}

// saveError maps a failure of the write path to its reason class.
func saveError(err error) error {
	var e *SaveError
	if errors.As(err, &e) {
		return e
	}
	if reasonOf(err) == reportfile.ReasonPermissionDenied {
		return &SaveError{SavePermission}
	}
	return &SaveError{SaveFailed}
}

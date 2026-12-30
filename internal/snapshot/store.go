package snapshot

import (
	"errors"
	"io/fs"
	"path/filepath"

	"github.com/volodymyrdovhan/abri/internal/reportfile"
)

// snapshotsDir is the folder below the state directory that holds one folder per scope.
const snapshotsDir = "snapshots"

// Reason says why the state directory is refused for a run (spec FR-501, FR-517).
type Reason string

// Reasons a level of the state directory is refused.
const (
	ReasonSymlink      Reason = "symlink"
	ReasonNotDirectory Reason = "not-directory"
	ReasonNotOwned     Reason = "not-owned"
	ReasonTooOpen      Reason = "too-open"
	ReasonUnreadable   Reason = "unreadable"
	ReasonChanged      Reason = "changed"
)

// Refusal says that a level of the state directory failed its checks. Nothing is read from or
// written to the state directory in that run.
type Refusal struct {
	// Path is the display path of the level that failed.
	Path   string
	Reason Reason
}

// Store is the snapshots of one scope: the state directory, its snapshots folder and the scope's
// own folder, each pinned and checked from the top down. Opening it only reads: a level that does
// not exist is recorded, never created (a failed output must leave the state directory as it was).
type Store struct {
	hooks   reportfile.DirHooks
	key     string
	state   string
	parent  *reportfile.Dir
	names   []string
	dirs    []*reportfile.Dir
	refusal *Refusal
	// parentMissing says the folder that should hold the state directory does not exist: there is
	// nothing to compare, and a save fails with directory-missing (spec FR-612).
	parentMissing bool
}

// Open pins and checks the levels of the state directory for one scope key. The parent of the
// state directory is resolved once, links included; below it every level must be a real folder,
// not a link, owned by the user, with no group or other permission bits. A level that does not
// exist ends the walk without an error: the scope has no snapshots. A level that fails a check
// leaves the store refused.
func Open(stateDir, key string, hooks reportfile.DirHooks) *Store {
	abs := filepath.Clean(stateDir)
	s := &Store{hooks: hooks, key: key, state: abs}
	base := filepath.Base(abs)
	if !filepath.IsAbs(abs) || base == string(filepath.Separator) || base == "." || base == ".." {
		s.refusal = &Refusal{Path: abs, Reason: ReasonNotDirectory}
		return s
	}
	parent, err := reportfile.PinResolved(filepath.Dir(abs), hooks)
	if err != nil {
		if reasonOf(err) == reportfile.ReasonDirectoryMissing {
			s.parentMissing = true
		} else {
			s.refusal = &Refusal{Path: filepath.Dir(abs), Reason: refusalReason(err)}
		}
		return s
	}
	s.parent = parent
	s.names = []string{base, snapshotsDir, key}
	cur := parent
	for _, name := range s.names {
		child, err := cur.Child(name)
		if err != nil {
			if reasonOf(err) != reportfile.ReasonDirectoryMissing {
				s.refusal = &Refusal{Path: filepath.Join(cur.Display, name), Reason: refusalReason(err)}
			}
			return s
		}
		if reason := checkLevel(child); reason != "" {
			s.refusal = &Refusal{Path: child.Display, Reason: reason}
			child.Close()
			return s
		}
		s.dirs = append(s.dirs, child)
		cur = child
	}
	return s
}

// checkLevel refuses a folder that is not owned by the user or that group or others can use.
func checkLevel(d *reportfile.Dir) Reason {
	info, err := d.Info()
	switch {
	case err != nil:
		return ReasonUnreadable
	case !d.OwnedByUser(info):
		return ReasonNotOwned
	case info.Mode().Perm()&0o077 != 0:
		return ReasonTooOpen
	}
	return ""
}

func reasonOf(err error) reportfile.Reason {
	var e *reportfile.Error
	if errors.As(err, &e) {
		return e.Reason
	}
	return ""
}

// refusalReason maps a failure to pin a level to the reason the store reports.
func refusalReason(err error) Reason {
	switch reasonOf(err) { //nolint:exhaustive // the file layer has more reasons; any other is unreadable
	case reportfile.ReasonSymlink:
		return ReasonSymlink
	case reportfile.ReasonNotDirectory:
		return ReasonNotDirectory
	case reportfile.ReasonChanged:
		return ReasonChanged
	case reportfile.ReasonNotOwned:
		return ReasonNotOwned
	default:
		return ReasonUnreadable
	}
}

// Close releases every pinned level.
func (s *Store) Close() {
	for _, d := range s.dirs {
		d.Close()
	}
	if s.parent != nil {
		s.parent.Close()
	}
}

// StateDir is the absolute path of the state directory as it was given, cleaned.
func (s *Store) StateDir() string { return s.state }

// Refusal is why the state directory is refused for this run, or nil.
func (s *Store) Refusal() *Refusal { return s.refusal }

// Exists says whether the scope's folder exists, so there may be snapshots to read.
func (s *Store) Exists() bool {
	return s.refusal == nil && len(s.dirs) == len(s.names) && s.parent != nil
}

// ScopeDir is the scope's pinned folder, or nil when it does not exist or the store is refused.
func (s *Store) ScopeDir() *reportfile.Dir {
	if !s.Exists() {
		return nil
	}
	return s.dirs[len(s.dirs)-1]
}

// List sorts the entries of the scope's folder by what they are. A scope that does not exist
// lists nothing.
func (s *Store) List() (Classified, error) {
	dir := s.ScopeDir()
	if dir == nil {
		return Classified{}, nil
	}
	entries, err := dir.Entries()
	if err != nil {
		return Classified{}, err
	}
	return Classify(entryNames(entries)), nil
}

func entryNames(entries []fs.DirEntry) []string {
	names := make([]string, len(entries))
	for i, e := range entries {
		names[i] = e.Name()
	}
	return names
}

// Observed is what reading a snapshot file saw of it, kept so that pruning removes exactly that
// file and no other.
type Observed struct {
	info fs.FileInfo
}

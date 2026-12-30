package snapshot

import "slices"

// pruneBudget is how many entries with a snapshot name one prune reads at most (spec FR-611).
const pruneBudget = 32

// Pruned is what a prune did.
type Pruned struct {
	// Removed counts the old snapshots removed; Failed counts the removals that failed, each a
	// warning that does not change the outcome of the scan.
	Removed, Failed int
	// Unread counts the entries with a snapshot name that the budget did not reach.
	Unread int
}

// Prune keeps the newest `keep` complete snapshots of the scope and removes older complete ones
// (spec FR-505, FR-611). It reads at most pruneBudget entries with a snapshot name, newest first.
// The keep pass reads until it has found `keep` complete snapshots; if the budget runs out first,
// nothing is removed. The remove pass reads on from just below the last kept snapshot towards the
// oldest and removes each complete one it reads. Every entry is read in full and checked as a
// baseline would be, so a damaged, partial, foreign or unreadable file never counts toward the
// kept snapshots and is never removed or changed. A removal looks at the name again first and
// removes only the file that was checked.
func (s *Store) Prune(keep int) Pruned {
	dir := s.ScopeDir()
	if dir == nil {
		return Pruned{}
	}
	listed, err := s.List()
	if err != nil {
		return Pruned{}
	}
	// Final is oldest first (see Classified); the prune reads newest first.
	names := slices.Clone(listed.Final)
	slices.Reverse(names)

	budget, kept, i := pruneBudget, 0, 0
	for ; i < len(names) && kept < keep; i++ {
		if budget == 0 {
			return Pruned{Unread: len(names) - i}
		}
		budget--
		if _, _, reason := Read(dir, names[i], s.key); reason == "" {
			kept++
		}
	}
	var out Pruned
	for ; i < len(names); i++ {
		if budget == 0 {
			out.Unread = len(names) - i
			break
		}
		budget--
		_, seen, reason := Read(dir, names[i], s.key)
		if reason != "" {
			continue
		}
		if err := dir.RemoveChecked(names[i], seen.info); err != nil {
			out.Failed++
			continue
		}
		out.Removed++
	}
	return out
}

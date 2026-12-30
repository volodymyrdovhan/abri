package interpret

import (
	"github.com/volodymyrdovhan/abri/internal/agents/claudecode"
	"github.com/volodymyrdovhan/abri/internal/facts"
)

// place says whether an allow-like entry of a settings file applies in a session (spec FR-207).
type place int

const (
	// placeKnown: the entry applies.
	placeKnown place = iota
	// placeWaiting: a repository's entry that waits for the folder to be trusted.
	placeWaiting
	// placePending: whether the entry applies cannot be decided (trust unknown, or whether git
	// tracks a local file, which Abri cannot see).
	placePending
	// placeNever: the entry never applies in this session.
	placeNever
)

// placed is the answer of placement; reason says why an entry is pending, and repo whether it is a
// repository-supplied entry (whose reason is the trust state's).
type placed struct {
	place  place
	reason facts.Reason
	repo   bool
}

// placement applies the trust rules to one allow rule, additional directory or other entry that
// grants capability: managed and user entries always apply; a repository's shared entries, and
// the entries of a local file reached through a symbolic .claude directory, never apply in claude
// -p runs and apply in a trusted interactive session; a local file's entries apply in a trusted
// interactive session and otherwise depend on whether git tracks it (spec FR-207, research R7).
func placement(l layer, session facts.Session, trust *claudecode.Trust) placed {
	repoSupplied := l.project && (!l.local || l.s.ClaudeDirSymlink)
	trusted := trust != nil && trust.State == claudecode.Trusted && session == facts.SessionInteractive
	switch {
	case !l.project:
		return placed{place: placeKnown}
	case repoSupplied && session == facts.SessionHeadless:
		return placed{place: placeNever, repo: true}
	case repoSupplied && trusted:
		return placed{place: placeKnown, repo: true}
	case repoSupplied && trust != nil && trust.State == claudecode.NotTrusted:
		return placed{place: placeWaiting, repo: true}
	case repoSupplied:
		return placed{place: placePending, reason: trustReason(trust), repo: true}
	case trusted:
		return placed{place: placeKnown}
	default:
		return placed{place: placePending, reason: facts.ReasonLocalTrackingUnknown}
	}
}

// blockException says whether an additional directory of a layer counts as a working directory
// under blockReadsOutsideWorkingDirectories: user and managed entries do, shared project entries
// do not, and a local file's entries count only when git reports the file untracked, which Abri
// cannot see (spec FR-223): outside a repository the file is treated as repository settings, so
// they do not count; inside one the answer is pending.
func blockException(l layer) placed {
	switch {
	case !l.project:
		return placed{place: placeKnown}
	case !l.local:
		return placed{place: placeNever, repo: true}
	}
	switch l.s.LocalPlace {
	case claudecode.PlaceOutsideRepository:
		return placed{place: placeNever, repo: true}
	case claudecode.PlaceInRepository:
		return placed{place: placePending, reason: facts.ReasonLocalTrackingUnknown}
	case claudecode.PlaceUnset, claudecode.PlaceUnknown:
		if l.s.Reason == facts.ReasonGitfileMainCheckout {
			return placed{place: placePending, reason: facts.ReasonGitfileMainCheckout}
		}
		return placed{place: placePending, reason: facts.ReasonRepositoryRootUnknown}
	}
	return placed{place: placePending, reason: facts.ReasonLocalTrackingUnknown}
}

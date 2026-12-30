package interpret

import (
	"slices"

	"github.com/volodymyrdovhan/abri/internal/agents/claudecode"
	"github.com/volodymyrdovhan/abri/internal/facts"
)

// promptsRefused says whether a call that would wait on a permission prompt is denied instead,
// from permissions.denyInsteadOfPrompting (research P118). Only user and managed settings can set
// it, so a project file counts for nothing. One true wins over any other value, because a false
// does not undo another source's true; otherwise a value or file that could not be read makes the
// answer unknown.
func promptsRefused(ls []layer) tri {
	return keyReduction(ls, func(l layer) bool { return !l.project }, func(v claudecode.Value) bool { return v.Bool },
		func(s claudecode.Settings) claudecode.Value { return s.DenyInsteadOfPrompting }, triYes, triNo)
}

// planReview says whether Claude Code's automatic reviewer may check shell commands in plan mode,
// from useAutoModeDuringPlan (research P117). User, local and managed settings can set it, a
// project's shared file cannot. One false in any of them turns the reviewer off and wins over any
// other value; otherwise a value or file that could not be read makes the answer unknown, and the
// default is on.
func planReview(ls []layer) tri {
	return keyReduction(ls, func(l layer) bool { return !l.project || l.local }, func(v claudecode.Value) bool { return !v.Bool },
		func(s claudecode.Settings) claudecode.Value { return s.AutoDuringPlan }, triNo, triYes)
}

// keyReduction folds one boolean key over the layers that may set it. A layer that decides (its
// value passes decisive) gives decided; a layer or value that could not be read gives unknown
// unless a deciding one exists; no deciding or unreadable layer gives otherwise.
func keyReduction(ls []layer, applies func(layer) bool, decisive func(claudecode.Value) bool,
	value func(claudecode.Settings) claudecode.Value, decided, otherwise tri,
) tri {
	unknown := false
	for _, l := range ls {
		if !applies(l) {
			continue
		}
		if !l.s.Known() {
			unknown = true
			continue
		}
		switch v := value(l.s); v.State {
		case facts.StatePresent:
			if decisive(v) {
				return decided
			}
		case facts.StateUnknown:
			unknown = true
		case facts.StateNotFound:
		}
	}
	if unknown {
		return triUnknown
	}
	return otherwise
}

// promptPolicyRefs are the source references of the two keys, for the layers that set them.
func promptPolicyRefs(ls []layer) []facts.SourceRef {
	var refs []facts.SourceRef
	for _, l := range ls {
		if state := l.s.DenyInsteadOfPrompting.State; state == facts.StatePresent || state == facts.StateUnknown {
			refs = append(refs, facts.SourceRef{Source: l.s.Source, Key: "permissions.denyInsteadOfPrompting"})
		}
		if l.s.AutoDuringPlan.State == facts.StatePresent {
			refs = append(refs, facts.SourceRef{Source: l.s.Source, Key: "useAutoModeDuringPlan"})
		}
	}
	return refs
}

// agentPresent says whether Claude Code is on this computer as far as the scan can tell: a
// launcher was found, or an assessed configuration home exists (spec FR-6B06).
func agentPresent(c claudecode.Collected) bool {
	return c.Version.Launcher != "" || slices.ContainsFunc(c.Listed, func(h facts.Home) bool {
		return h.Assessed && h.Note != facts.HomeNotFound
	})
}

// refusedReason is why permissions.denyInsteadOfPrompting could not be decided: the reason an
// applying file could not be read, or a value of the wrong type. It is empty when nothing is
// undecided.
func refusedReason(ls []layer) facts.Reason {
	for _, l := range ls {
		if l.project {
			continue
		}
		switch {
		case !l.s.Known():
			return l.valueReason()
		case l.s.DenyInsteadOfPrompting.State == facts.StateUnknown:
			return facts.ReasonMalformed
		}
	}
	return ""
}

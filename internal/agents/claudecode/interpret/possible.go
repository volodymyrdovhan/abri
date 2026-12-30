package interpret

import (
	"slices"
	"strings"

	"github.com/volodymyrdovhan/abri/internal/agents/claudecode"
	"github.com/volodymyrdovhan/abri/internal/facts"
)

// resultBlocked is the result of a route the sandbox stops (spec FR-6B02).
const resultBlocked = "blocked"

// resultOrder is the fixed order of a result set, so two sets with the same members are equal and
// print the same.
var resultOrder = []string{resultAllowed, resultAsks, resultReviewed, resultDenied, resultBlocked, resultUnknown}

// resultSet is the possible results of one route in one context (spec FR-6B02): one or more of
// allowed, asks, reviewed, denied and blocked, or unknown. More than one is possible only where
// the answer depends on whether auto mode is available to the account, which no file shows, so
// `unknown` is a member like the others and may sit beside the known outcomes it does not affect.
type resultSet []string

// newSet builds a set in the fixed order, without repeats.
func newSet(results ...string) resultSet {
	var out resultSet
	for _, r := range resultOrder {
		if slices.Contains(results, r) {
			out = append(out, r)
		}
	}
	return out
}

func (s resultSet) has(r string) bool { return slices.Contains(s, r) }

// union is the set holding the members of both.
func (s resultSet) union(o resultSet) resultSet { return newSet(slices.Concat(s, o)...) }

// String is the set as the attributes show it: the members in order, joined by a comma.
func (s resultSet) String() string { return strings.Join(s, ",") }

// refuse applies permissions.denyInsteadOfPrompting to a set: a call that would prompt is denied
// when the key is true and undecided when its value could not be read. The reviewer can still
// approve a call, so `reviewed` stays (research P118).
func (s resultSet) refuse(refused tri) resultSet {
	if !s.has(resultAsks) || refused == triNo {
		return s
	}
	to := resultDenied
	if refused == triUnknown {
		to = resultUnknown
	}
	return newSet(append(slices.DeleteFunc(slices.Clone(s), func(r string) bool { return r == resultAsks }), to)...)
}

// promptResult is what a call that needs the person's answer becomes: a prompt in an interactive
// session, a refusal in claude -p, where none can be shown.
func promptResult(session facts.Session) resultSet {
	if session == facts.SessionHeadless {
		return newSet(resultDenied)
	}
	return newSet(resultAsks)
}

// possible is the set of results for a call that no allow rule grants, in one mode and session
// (spec FR-6B02). planReview says whether the reviewer may check commands in plan mode: no when
// useAutoModeDuringPlan is false or auto mode is turned off, unknown when the key could not be
// read. A mode that is not one of the six gives unknown.
func possible(mode string, session facts.Session, planReview tri) resultSet {
	prompt := promptResult(session)
	switch mode {
	case modeDefault, modeAcceptEdits:
		return prompt
	case modeAuto:
		return newSet(resultReviewed)
	case modePlan:
		switch planReview {
		case triYes:
			return prompt.union(newSet(resultReviewed))
		case triUnknown:
			return newSet(resultUnknown)
		case triNo:
		}
		return prompt
	case modeDontAsk:
		return newSet(resultDenied)
	case modeBypass:
		return newSet(resultAllowed)
	}
	return newSet(resultUnknown)
}

// residual is the set of results for the commands no allow rule grants: a call the mode, the
// session and the settings leave to a prompt, to the reviewer or to a refusal. It does not look at
// the sandbox, which the guardrail rules read beside it, except that a sandbox that approves its
// commands lets every command run.
func (in interpreter) residual(ls []layer, session facts.Session, mode modeResult, sb sandboxResult, sh shellResult) resultSet {
	if bare(ls, func(s claudecode.Settings) claudecode.List { return s.Deny }) != nil {
		return newSet(resultDenied)
	}
	for _, l := range ls {
		if !l.s.Known() || l.s.Allow.State == facts.StateUnknown || l.s.Ask.State == facts.StateUnknown || l.s.Deny.State == facts.StateUnknown {
			return newSet(resultUnknown)
		}
	}
	if mode.effective == effectiveUnknown {
		return newSet(resultUnknown)
	}
	if sb.autoApproves(mode) {
		return newSet(resultAllowed)
	}
	if bare(ls, func(s claudecode.Settings) claudecode.List { return s.Ask }) != nil {
		// A sandbox that approves its commands overrides this rule, and this one may.
		if in.mayAutoApprove(sb, mode) {
			return newSet(resultUnknown)
		}
		if mode.start == modeDontAsk || session == facts.SessionHeadless {
			return newSet(resultDenied)
		}
		return newSet(resultAsks).refuse(mode.promptsRefused)
	}
	if mode.start == modeBypass || (sh.result == resultAllowed && sh.breadth == breadthAny) {
		return newSet(resultAllowed)
	}
	// Commands that nothing grants run without a prompt if the sandbox works, and ask if it does not.
	if in.mayAutoApprove(sb, mode) {
		return newSet(resultUnknown)
	}
	out := modeResults(mode, session)
	if sh.result == resultUnknown && sh.couldBeAny {
		// A rule that waits on the folder's trust or on a tracking check could be a broad one.
		out = out.union(newSet(resultUnknown))
	}
	return out.refuse(mode.promptsRefused)
}

// modeResults is the set of results for a call the mode leaves to a prompt, before a refusal: by
// the start mode or, where auto mode may or may not be available, by both modes it could be.
func modeResults(mode modeResult, session facts.Session) resultSet {
	review := mode.planReview
	if mode.autoDisabled {
		review = triNo
	}
	modes := []string{mode.start}
	if mode.effective == effectiveDepends {
		modes = []string{modeAuto, modeDefault}
	}
	var out resultSet
	for _, m := range modes {
		out = out.union(possible(m, session, review))
	}
	return out
}

// Guard summaries of a result set: who stands in the way of a call (spec FR-6B03, FR-6B04).
const (
	standsOpen             = "open"
	standsPrompt           = "prompt"
	standsReviewer         = "reviewer"
	standsPromptOrReviewer = "prompt-or-reviewer"
	standsUnknown          = "unknown"
	standsNone             = "none"
)

// summarise reduces a result set to who stands in the way. The order matters: a call that can run
// without a prompt is open, whatever else the set holds; a known prompt or reviewer is reported
// even when another member is unknown, because a set is never collapsed to unknown as a whole;
// unknown follows; a set of refusals and blocks has nobody in the way and is none.
func summarise(s resultSet) string {
	switch {
	case s.has(resultAllowed):
		return standsOpen
	case s.has(resultAsks) && s.has(resultReviewed):
		return standsPromptOrReviewer
	case s.has(resultAsks):
		return standsPrompt
	case s.has(resultReviewed):
		return standsReviewer
	case s.has(resultUnknown):
		return standsUnknown
	}
	return standsNone
}

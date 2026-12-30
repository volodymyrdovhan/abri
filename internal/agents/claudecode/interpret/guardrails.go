package interpret

import (
	"slices"

	"github.com/volodymyrdovhan/abri/internal/agents/claudecode"
	"github.com/volodymyrdovhan/abri/internal/facts"
)

// guardrailFacts are the guardrail.state and guardrail.deny facts of one context. The state fact is
// the possible results of the commands no allow rule grants and who stands in the way of them; the
// deny fact is how many deny rules apply. Each cites the sources whose absence decides a
// missing-guardrail finding, one reference per assessed layer that lacks the key (spec FR-6B05):
// the sandbox setting for the state, the deny list for the deny count. They are separate facts so
// that a rule cites only the keys that decide it.
func (in interpreter) guardrailFacts(ctx facts.Context, ls []layer, mode modeResult, sb sandboxResult, shell shellResult) []facts.Fact {
	state := in.stateEvidence(slices.Equal(shell.residual, newSet(resultUnknown)), mode)
	guard := summarise(shell.residual)
	stateAttrs := map[string]any{
		"residual":      shell.residual.String(),
		"residualGuard": guard,
		"approver":      approverText(guard),
		"grantedText":   grantedText(shell),
		"sandboxText":   sandboxWords(sb),
		"sandboxState":  string(sb.state),
	}
	if shell.residual.has(resultUnknown) {
		stateAttrs["reason"] = string(guardReason(shell, mode))
	}
	stateRefs := in.absentRefs(ls, "sandbox.enabled", func(s claudecode.Settings) facts.Absence { return notSet(s.Sandbox.Enabled) })
	denyAttrs := map[string]any{"denyCount": shell.denyRules, "denyKnown": shell.denyKnown}
	if !shell.denyKnown {
		denyAttrs["reason"] = string(shell.denyReason)
	}
	denyRefs := in.absentRefs(ls, "permissions.deny", func(s claudecode.Settings) facts.Absence {
		switch {
		case s.Deny.State == facts.StatePresent && len(s.Deny.Items) == 0:
			return facts.AbsentEmpty
		case s.Deny.State == facts.StatePresent:
			return ""
		}
		return facts.AbsentNotSet
	})
	denyState := facts.EvidenceInferred
	if !shell.denyKnown {
		denyState = facts.EvidenceUnknown
		denyRefs = append(denyRefs, unknownFileRefs(ls)...)
	}
	return []facts.Fact{
		facts.NewFact(facts.KindGuardrails, ctx.ID, "guardrails", stateAttrs, in.evidence(state, stateRefs, nil)),
		facts.NewFact(facts.KindDenyRules, ctx.ID, "deny-rules", denyAttrs, in.evidence(denyState, denyRefs, nil)),
	}
}

// notSet is the absence of a scalar key: not set when the key was not there, nothing when it was.
func notSet(v claudecode.Value) facts.Absence {
	if v.State == facts.StatePresent || v.State == facts.StateUnknown {
		return ""
	}
	return facts.AbsentNotSet
}

// absentRefs gives one reference for each assessed layer that lacks a key: the file that does not
// exist, or the file that has no such key or an empty list. A layer that could not be read, one
// whose rules a managed policy dropped, and one that is not a listed source cites nothing.
func (in interpreter) absentRefs(ls []layer, key string, lacks func(claudecode.Settings) facts.Absence) []facts.SourceRef {
	var refs []facts.SourceRef
	for _, l := range ls {
		if !l.s.Known() || l.ignored {
			continue
		}
		if _, listed := in.sources[l.s.Source]; !listed {
			continue
		}
		absent := lacks(l.s)
		if l.s.State == facts.StateNotFound {
			absent = facts.AbsentNotFound
		}
		if absent != "" {
			refs = append(refs, facts.SourceRef{Source: l.s.Source, Key: key, Absent: absent})
		}
	}
	return refs
}

// approverText says who approves a command nobody has granted, in plain words.
func approverText(guard string) string {
	switch guard {
	case standsPrompt:
		return "your answer to a prompt"
	case standsReviewer:
		return "Claude Code's automatic reviewer"
	case standsPromptOrReviewer:
		return "your answer to a prompt or, where it is on, Claude Code's automatic reviewer"
	}
	return "nothing you set"
}

// grantedText names the allow rule that already lets some commands run without a prompt, if one
// decides the shell result; the sentence is never empty, so a text can always use it.
func grantedText(shell shellResult) string {
	if shell.result == resultAllowed && shell.decider != nil && !shell.viaMode && !shell.viaSandbox {
		return "Some commands already run without asking, such as those the rule " + shell.decider.text + " allows."
	}
	return "No allow rule runs a command without asking."
}

// guardReason is why the residual results are undecided: the shell's own reason, or the one the
// refusal setting gave.
func guardReason(shell shellResult, mode modeResult) facts.Reason {
	if shell.reason != "" {
		return shell.reason
	}
	if shell.approval == triUnknown {
		return facts.ReasonSandboxApprovalUnknown
	}
	if mode.promptReason != "" {
		return mode.promptReason
	}
	return facts.ReasonMalformed
}

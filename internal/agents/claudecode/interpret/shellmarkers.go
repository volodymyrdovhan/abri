package interpret

import (
	"strconv"
	"strings"

	"github.com/volodymyrdovhan/abri/internal/agents/claudecode"
	"github.com/volodymyrdovhan/abri/internal/facts"
)

// skillShellDisabled decides whether disableSkillShellExecution turns inline shell off for a skill
// or command of the given origin (research C78). It covers user, project, plugin and added-directory
// sources; a skill in the managed directory is unaffected. A true in managed settings cannot be
// overridden; otherwise the setting that wins settings precedence decides. A settings file that
// cannot be read, or a value that is not a boolean, leaves it unknown.
func skillShellDisabled(ls []layer, origin string) (state string, ref facts.SourceRef) {
	if origin == claudecode.OriginManaged {
		return "no", facts.SourceRef{}
	}
	key := claudecode.DisableSkillShellKey
	for _, l := range ls {
		if l.managed && l.s.DisableSkillShell.State == facts.StatePresent && l.s.DisableSkillShell.Bool {
			return "yes", facts.SourceRef{Source: l.s.Source, Key: key, Decides: true}
		}
	}
	for _, l := range ls {
		ref := facts.SourceRef{Source: l.s.Source, Key: key, Decides: true}
		switch {
		case l.managed && l.s.DisableSkillShell.State == facts.StatePresent && !l.s.DisableSkillShell.Bool:
			// Managed settings win over every other layer, so a managed false turns it back on.
			return "no", ref
		case l.s.State == facts.StateUnknown:
			return "unknown", ref
		case l.s.DisableSkillShell.State == facts.StateUnknown:
			return "unknown", ref
		case l.s.DisableSkillShell.State == facts.StatePresent && !l.managed:
			if l.s.DisableSkillShell.Bool {
				return "yes", ref
			}
			return "no", ref
		}
	}
	return "no", facts.SourceRef{}
}

// markerPlaces writes where the shell-command markers of a file are: the form, line and column of
// the first twenty, then the exact count of the rest. No command text is held.
func markerPlaces(inst claudecode.Instruction) string {
	places := make([]string, 0, len(inst.Markers))
	for _, m := range inst.Markers {
		form := "command in backticks"
		if m.Form == claudecode.MarkerBlock {
			form = "block"
		}
		places = append(places, form+" at "+strconv.Itoa(m.Line)+":"+strconv.Itoa(m.Column))
	}
	text := strings.Join(places, ", ")
	if more := inst.MarkerTotal - len(inst.Markers); more > 0 {
		text += " and " + strconv.Itoa(more) + " more"
	}
	return text
}

// shellFact is what a skill or command asks the shell to run when invoked (spec FR-3C12): a marker
// in its body, an exclamation mark before a code span or a fenced block opened with one. It fires
// when a definite marker is in a file Claude Code loads and runs inline shell for. A skill
// synced from claude.ai never runs them locally; a managed-directory skill is not affected by
// disableSkillShellExecution. The same pattern in ordinary code is unknown, not harmless.
func (in interpreter) shellFact(ctx facts.Context, inst claudecode.Instruction, d decision, st *pluginState, ls []layer) (facts.Fact, bool) {
	if inst.Kind != claudecode.InstructionSkill && inst.Kind != claudecode.InstructionCommand || inst.Alias || inst.Location {
		return facts.Fact{}, false
	}
	if inst.MarkerTotal == 0 && inst.MarkerUnknown == 0 && inst.State == facts.StatePresent {
		return facts.Fact{}, false
	}
	attrs := map[string]any{
		"kind": inst.Kind, "origin": inst.Origin, "path": inst.Path, "markers": inst.MarkerTotal, "unknownMarkers": inst.MarkerUnknown,
		"locations": markerPlaces(inst), "result": "no",
	}
	refs := []facts.SourceRef{{Source: inst.Source, Key: inst.Key, Decides: true}}
	disabled, disabledRef := skillShellDisabled(ls, inst.Origin)
	result, reason := "yes", facts.Reason("")
	switch {
	case d.applies == appliesNo:
		result = "no"
	case inst.Origin == claudecode.OriginSynced:
		result = "no"
		attrs["because"] = "synced"
	case d.applies == appliesUnknown:
		result, reason = "unknown", d.reason
	case inst.State != facts.StatePresent:
		// A body that was not read may hold a marker.
		result, reason = "unknown", inst.Reason
	case disabled == "yes":
		result = "no"
		attrs["because"] = "shell-disabled"
		refs = append(refs, disabledRef)
	case disabled == "unknown":
		result, reason = "unknown", facts.ReasonMalformed
		refs = append(refs, disabledRef)
	case inst.MarkerTotal == 0:
		result, reason = "unknown", facts.ReasonMarkerInCode
	}
	attrs["result"] = result
	state := facts.EvidenceConfigured
	if result == "unknown" {
		attrs["reason"] = string(reason)
		state = facts.EvidenceUnknown
	}
	f := facts.NewFact(facts.KindInstructionShell, ctx.ID, "shell:"+inst.Origin+":"+inst.Source, attrs, in.evidence(state, refs, []string{"Only the form, line and column of a marker are kept, never the command; the commands run when the skill or command is invoked, not at the scan."}))
	f = stampPlugin(ctx, f, st)
	return f, true
}

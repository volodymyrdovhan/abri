package interpret

import (
	"slices"
	"strconv"
	"strings"

	"github.com/volodymyrdovhan/abri/internal/agents/claudecode"
	"github.com/volodymyrdovhan/abri/internal/facts"
)

// keyManagedRulesOnly is the managed key that makes only managed permission rules count.
const keyManagedRulesOnly = "allowManagedPermissionRulesOnly"

// networkTools are the tools that reach the web, named by a grant's tool name; the tools that
// change files are editTools.
var networkTools = []string{"WebFetch", "WebSearch"}

// toolList writes grants for the report: the first eight, then a count.
func toolList(items []string) string {
	const shown = 8
	if len(items) <= shown {
		return strings.Join(items, ", ")
	}
	return strings.Join(items[:shown], ", ") + " and " + strconv.Itoa(len(items)-shown) + " more"
}

// toolName is the tool a grant names: the text before any parenthesis.
func toolName(grant string) string {
	name, _, _ := strings.Cut(grant, "(")
	return name
}

// grantSummary describes how wide a tool grant is, in words: Bash grants by the breadth the
// permission rules use (research R4), then file edits and web access.
func (in interpreter) grantSummary(grants []string) (summary, breadth string) {
	breadth = breadthNone
	var parts []string
	edits, network, other := false, false, false
	for _, g := range grants {
		name := toolName(g)
		switch {
		case name == "Bash":
			b, _ := classify(g, in.opt.Launchers)
			if rank(b) > rank(breadth) {
				breadth = b
			}
		case slices.Contains(editTools, name):
			edits = true
		case slices.Contains(networkTools, name):
			network = true
		default:
			other = true
		}
	}
	switch breadth {
	case breadthAny:
		parts = append(parts, "any command")
	case breadthBroad:
		parts = append(parts, "broad groups of commands")
	case breadthLimited:
		parts = append(parts, "specific commands")
	}
	if edits {
		parts = append(parts, "file edits")
	}
	if network {
		parts = append(parts, "web access")
	}
	if other {
		parts = append(parts, "other tools")
	}
	switch len(parts) {
	case 0:
		return "tools", breadth
	case 1:
		return parts[0], breadth
	}
	return strings.Join(parts[:len(parts)-1], ", ") + " and " + parts[len(parts)-1], breadth
}

// managedPermissionLock reports whether allowManagedPermissionRulesOnly is set in the managed
// settings, or cannot be read.
func managedPermissionLock(ls []layer) (set, unknown bool, ref facts.SourceRef) {
	for _, l := range ls {
		if !l.managed {
			continue
		}
		if l.s.State == facts.StateUnknown {
			return false, true, facts.SourceRef{Source: l.s.Source, Key: keyManagedRulesOnly, Decides: true}
		}
		switch v := l.s.ManagedRulesOnly; v.State {
		case facts.StateUnknown:
			return false, true, facts.SourceRef{Source: l.s.Source, Key: keyManagedRulesOnly, Decides: true}
		case facts.StatePresent:
			if v.Bool {
				return true, false, facts.SourceRef{Source: l.s.Source, Key: keyManagedRulesOnly, Decides: true}
			}
		case facts.StateNotFound:
		}
	}
	return false, false, facts.SourceRef{}
}

// toolsFact is the tool grant of one skill or command (spec FR-3C11). Workspace trust never gates
// allowed-tools (research C78), so a skill or command that comes from a repository, or from a
// plugin installed for a project, grants itself tools whatever the folder's trust. A grant from
// the user's own, managed or synced files is listed and not reported. A managed lock on permission
// rules makes Claude Code ignore the field from 2.1.282; below that, or with the version unknown,
// the effect is not established.
func (in interpreter) toolsFact(ctx facts.Context, inst claudecode.Instruction, d decision, st *pluginState, ls []layer) (facts.Fact, bool) {
	if inst.Kind != claudecode.InstructionSkill && inst.Kind != claudecode.InstructionCommand || inst.Alias || inst.Location {
		return facts.Fact{}, false
	}
	fm := inst.Frontmatter
	repository := inst.Origin == claudecode.OriginProject || inst.Origin == claudecode.OriginParent || inst.Origin == claudecode.OriginLocal ||
		st != nil && (st.rec.Scope == "project" || st.rec.Scope == "local")
	granted := fm.AllowedTools.State == facts.StatePresent && len(fm.AllowedTools.Items) > 0
	unreadable := fm.AllowedTools.State == facts.StateUnknown && fm.State != facts.StateUnknown
	if !granted && !unreadable && (!repository || fm.State != facts.StateUnknown) {
		return facts.Fact{}, false
	}
	grants := fm.AllowedTools.Items
	summary, breadth := in.grantSummary(grants)
	attrs := map[string]any{
		"kind": inst.Kind, "origin": inst.Origin, "path": inst.Path, "repository": repository, "tools": toolList(grants),
		"summary": summary, "breadth": breadth, "result": "no",
	}
	refs := []facts.SourceRef{{Source: inst.Source, Key: "allowed-tools", Decides: true}}
	result, reason := "yes", facts.Reason("")
	lock, lockUnknown, lockRef := managedPermissionLock(ls)
	known282, ge282 := versionAtLeast(in.opt.Version, "2.1.282")
	switch {
	case !repository:
		result = "no"
	case fm.State == facts.StateUnknown:
		result, reason = "unknown", fm.Reason
	case unreadable:
		// A value that is not a list of tools is not read, which is not the same as no grant.
		result, reason = "unknown", facts.ReasonMalformed
	case d.applies == appliesNo:
		result = "no"
	case d.applies == appliesUnknown:
		result, reason = "unknown", d.reason
	case lockUnknown:
		result, reason = "unknown", facts.ReasonMalformed
		refs = append(refs, lockRef)
	case lock && known282 && ge282:
		result = "no"
		attrs["because"] = "managed-rules-only"
		refs = append(refs, lockRef)
	case lock:
		result, reason = "unknown", facts.ReasonLockEffectUnproven
		refs = append(refs, lockRef)
	}
	attrs["result"] = result
	state := facts.EvidenceConfigured
	if result == "unknown" {
		attrs["reason"] = string(reason)
		state = facts.EvidenceUnknown
	}
	subject := "tools:" + inst.Origin + ":" + inst.Source
	f := facts.NewFact(facts.KindInstructionTools, ctx.ID, subject, attrs, in.evidence(state, refs, []string{"allowed-tools applies for the turn that invokes the skill or command and is not gated by workspace trust."}))
	f = stampPlugin(ctx, f, st)
	return f, true
}

package interpret

import (
	"slices"
	"strconv"

	"github.com/volodymyrdovhan/abri/internal/agents/codex"
	"github.com/volodymyrdovhan/abri/internal/agents/hidden"
	"github.com/volodymyrdovhan/abri/internal/facts"
)

// instructions reports every instruction file of a context and what is hidden in it.
func (x extensionScan) instructions(h codex.Home, project *codex.Project) {
	seen := map[string]bool{}
	bundled := x.bundledSkills()
	emit := func(in codex.Instruction, when string) {
		if seen[in.Source.ID] {
			return
		}
		seen[in.Source.ID] = true
		if in.Bundled && when == yes {
			when = bundled
		}
		if in.NotLoaded || in.Kind == codex.KindSkill && !x.skillEnabled(in) {
			when = no
		}
		o := origin{source: in.Source, applies: when}
		attrs := map[string]any{"path": in.Source.Path, "kind": in.Kind, "applies": when}
		if in.Identity != nil {
			attrs["contentIdentity"] = string(in.Identity.State())
		}
		id := x.emit(facts.KindInstruction, in.Source.Path, attrs, o, in.Kind)
		if in.Identity != nil {
			x.identities[id] = *in.Identity
		}
		x.hiddenFact(in, o)
	}
	for _, in := range slices.Concat(x.c.Instructions, h.Instructions) {
		emit(in, yes)
	}
	if project != nil {
		for _, in := range project.Instructions {
			emit(in, projectApplies(project.Trust, in))
		}
	}
	for _, p := range h.Plugins {
		enabled, named := x.pluginEnabled(p.ID)
		for _, in := range p.Instructions {
			switch {
			case !named:
			case enabled:
				emit(in, yes)
			default:
				emit(in, no)
			}
		}
	}
}

// projectApplies says whether Codex reads an instruction file of a project.
func projectApplies(named codex.Trust, in codex.Instruction) string {
	switch {
	// Trust plays no part in which skills Codex loads (research X23).
	case in.Kind == codex.KindSkill:
		return yes
	// An agent file is loaded with the configuration of its folder (research X24).
	case in.Kind == codex.KindAgent && in.Trust == codex.TrustTrusted:
		return yes
	case in.Kind == codex.KindAgent && in.Trust != codex.TrustUnknown:
		return no
	// The other files depend on the named folder: none is read of an untrusted one (research X22).
	case in.Kind == codex.KindGuidance && named == codex.TrustTrusted:
		return yes
	case in.Kind == codex.KindGuidance && named == codex.TrustUntrusted:
		return no
	}
	return unknown
}

// bundledSkills says whether the skills that come with Codex are on, which they are by default.
func (x extensionScan) bundledSkills() string {
	v := lookup(x.layers, "skills.bundled.enabled", func(s codex.Settings) (string, bool) {
		if s.BundledSkills == nil {
			return "", false
		}
		return strconv.FormatBool(*s.BundledSkills), true
	})
	switch {
	case v.unknown():
		return unknown
	case v.v == "false":
		return no
	}
	return yes
}

// pluginEnabled says whether the layers name a plugin, and leave it on.
func (x extensionScan) pluginEnabled(id string) (enabled, named bool) {
	for _, l := range x.layers {
		for _, p := range l.doc.Extensions.Plugins {
			if p.ID != id {
				continue
			}
			named = true
			if p.Enabled != nil {
				return *p.Enabled, true
			}
		}
	}
	return true, named
}

// skillEnabled applies the [[skills.config]] entries of the user's files, the only ones Codex takes:
// the profile before the user file, and within a file the last entry. An entry with both a path and a
// name counts for nothing.
func (x extensionScan) skillEnabled(in codex.Instruction) bool {
	for _, l := range x.layers {
		if scope := l.doc.Source.Scope; scope != facts.ScopeUser && scope != facts.ScopeProfile {
			continue
		}
		for _, t := range slices.Backward(l.doc.Settings.Skills) {
			if t.Path != "" && t.Name != "" {
				continue
			}
			if t.Path != "" && (t.Path == in.Path || t.Path == in.Source.Path) || t.Name != "" && t.Name == in.Name {
				return t.Enabled
			}
		}
	}
	return true
}

func (x extensionScan) hiddenFact(in codex.Instruction, o origin) {
	attrs := map[string]any{"path": in.Source.Path, "applies": o.applies}
	var definite, uncertain int
	for _, c := range in.Classes {
		if c.Definite {
			definite += c.N
		} else {
			uncertain += c.N
		}
	}
	state := facts.EvidenceConfigured
	switch {
	case in.Source.State == facts.StateUnknown:
		attrs["hidden"], attrs["reason"], attrs["locations"] = unknown, string(in.Source.Reason), "not read"
		state = facts.EvidenceUnknown
	case definite+uncertain == 0:
		return
	default:
		attrs["hidden"] = yes
		if definite == 0 {
			attrs["hidden"], state = unknown, facts.EvidenceUnknown
		}
		attrs["locations"] = hidden.Locations(in.Found, definite+uncertain)
		attrs["definiteCount"], attrs["unknownCount"] = definite, uncertain
	}
	x.add(facts.KindInstructionHidden, in.Source.Path, attrs, state, facts.SourceRef{Source: in.Source.ID, Key: in.Kind, Decides: true})
}

// Package interpret turns Codex's collected configuration into facts: it merges the layers,
// applies project trust, and resolves approval, sandbox and reach per context (research X2 to
// X18). It does no I/O.
package interpret

import (
	"slices"

	"github.com/volodymyrdovhan/abri/internal/agents/codex"
	"github.com/volodymyrdovhan/abri/internal/facts"
)

// value is one setting as a context sees it: what decides it, or why it cannot be told.
type value struct {
	v   string
	set bool
	// reason is set when the value is unknown.
	reason facts.Reason
	ref    facts.SourceRef
}

func (v value) unknown() bool { return v.reason != "" }

// layer is one configuration file that applies, or may apply, in a context.
type layer struct {
	doc codex.Document
	// maybe says the layer applies only if the project turns out to be trusted.
	maybe bool
	// reason says why it is not known whether the layer applies.
	reason facts.Reason
	// moved says Codex may take the layer's hooks from another checkout instead.
	moved bool
}

// lookup finds a key in the layers, which are ordered from the highest precedence down. A layer
// that cannot be read, or may not apply, makes the value unknown unless a higher layer set it.
func lookup(layers []layer, key string, get func(codex.Settings) (string, bool)) value {
	for _, l := range layers {
		if !l.doc.Readable() {
			return value{reason: l.doc.Source.Reason, ref: facts.SourceRef{Source: l.doc.Source.ID, Key: key, Decides: true}}
		}
		v, ok := get(l.doc.Settings)
		if !ok {
			continue
		}
		out := value{v: v, set: true, ref: facts.SourceRef{Source: l.doc.Source.ID, Key: key, Decides: true}}
		if l.maybe {
			out.reason = l.reason
		}
		return out
	}
	return value{}
}

func word(get func(codex.Settings) *string) func(codex.Settings) (string, bool) {
	return func(s codex.Settings) (string, bool) {
		if p := get(s); p != nil {
			return *p, true
		}
		return "", false
	}
}

// stack orders the layers of one context, highest first: managed defaults, the files of trusted
// project folders from the nearest folder up, the profile, the user file, the system file (research X2). Files
// that do not exist are left out.
func stack(c codex.Collected, h codex.Home, profile *codex.Profile, project *codex.Project) []layer {
	out := []layer{{doc: c.Managed}}
	if project != nil {
		for _, f := range slices.Backward(project.Folders) {
			switch f.Trust {
			case codex.TrustTrusted:
				out = append(out, layer{doc: f.Config, moved: f.GitFile.ID != ""})
			case codex.TrustUnknown:
				out = append(out, layer{doc: f.Config, maybe: true, reason: f.TrustReason, moved: f.GitFile.ID != ""})
			case codex.TrustUntrusted, codex.TrustNone:
			}
		}
	}
	if profile != nil {
		out = append(out, layer{doc: profile.Document})
	}
	out = append(out, layer{doc: h.User}, layer{doc: c.System})
	return slices.DeleteFunc(out, func(l layer) bool { return l.doc.Source.State == facts.StateNotFound || l.doc.Source.ID == "" })
}

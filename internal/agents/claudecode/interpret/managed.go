package interpret

import (
	"slices"

	"github.com/volodymyrdovhan/abri/internal/agents/claudecode"
	"github.com/volodymyrdovhan/abri/internal/facts"
)

// managedLayers are the managed tier's layers, highest precedence first (spec FR-202, FR-204).
// A supplier gives one layer per document, the last document first, as Claude Code merges them:
// the later file's scalar wins and the lists combine. A tier that could not be decided gives one
// unknown layer per source, so every result its keys could change is unknown and the evidence
// names each source (FR-202.6). A tier with no policy gives no layer.
func (in interpreter) managedLayers(m claudecode.Managed) []layer {
	switch m.State {
	case facts.StateUnknown:
		ids := m.Sources
		if len(ids) == 0 {
			ids = []string{""}
		}
		out := make([]layer, 0, len(ids))
		for _, id := range ids {
			s := claudecode.Settings{Source: id, Scope: in.sources[id].Scope, State: facts.StateUnknown, Reason: m.Reason}
			out = append(out, layer{s: s, managed: true})
		}
		return out
	case facts.StatePresent:
		if m.Supplier == claudecode.SupplierNone {
			return nil
		}
	case facts.StateNotFound:
		return nil
	}
	out := make([]layer, 0, len(m.Documents))
	for _, doc := range slices.Backward(m.Documents) {
		out = append(out, layer{s: doc, managed: true, conflict: len(m.Conflicts) > 0})
	}
	return out
}

// withRulesOnly applies allowManagedPermissionRulesOnly: when the managed supplier sets it to
// true, the permission rules of every other scope are dropped, and they stay listed as ignored.
// A value of the wrong type makes the other scopes' rules conditional: they count only if the flag
// is false. A scope that holds rules is therefore unknown, so no result can rest on a rule that
// the flag may remove; the managed rules decide whatever the flag says.
func (in interpreter) withRulesOnly(m claudecode.Managed, ls []layer) []layer {
	flag := m.Settings.ManagedRulesOnly
	if m.State != facts.StatePresent || m.Supplier == claudecode.SupplierNone {
		return ls
	}
	out := slices.Clone(ls)
	switch {
	case flag.State == facts.StateUnknown:
		undecided := claudecode.List{State: facts.StateUnknown}
		for i := range out {
			if out[i].managed {
				continue
			}
			for _, list := range []*claudecode.List{&out[i].s.Allow, &out[i].s.Ask, &out[i].s.Deny} {
				if list.State == facts.StatePresent {
					*list = undecided
				}
			}
		}
	case flag.State == facts.StatePresent && flag.Bool:
		for i := range out {
			if out[i].managed {
				continue
			}
			out[i].dropped = claudecode.Settings{Allow: out[i].s.Allow, Ask: out[i].s.Ask, Deny: out[i].s.Deny}
			out[i].ignored = true
			none := claudecode.List{State: facts.StateNotFound}
			out[i].s.Allow, out[i].s.Ask, out[i].s.Deny = none, none, none
		}
	}
	return out
}

// managedPolicy summarises a home's managed tier for the report: the paths of the sources that
// exist, and which of them rank below the supplier.
func (in interpreter) managedPolicy(m claudecode.Managed) *facts.ManagedPolicy {
	p := &facts.ManagedPolicy{State: m.State, Reason: m.Reason, Supplier: string(m.Supplier), Sources: []string{}, Lower: []string{}}
	if p.Supplier == "" {
		p.Supplier = string(claudecode.SupplierNone)
	}
	for _, id := range m.Sources {
		path := in.sources[id].Path
		if slices.Contains(m.Lower, id) {
			p.Lower = append(p.Lower, path)
		} else {
			p.Sources = append(p.Sources, path)
		}
	}
	return p
}

package interpret

import (
	"testing"

	"github.com/volodymyrdovhan/abri/internal/agents/claudecode"
	"github.com/volodymyrdovhan/abri/internal/facts"
)

// TestFR6B02AbsentRefs checks the references a missing-guardrail finding cites: one per assessed
// layer that lacks the deny list, the sandbox setting or the mode, none for a layer that has it,
// could not be read, or is not a listed source (spec FR-6B05).
func TestFR6B02AbsentRefs(t *testing.T) {
	in := newInterpreter("2.1.292")
	withDeny := func(items ...string) layer {
		s := present("u", "user")
		s.Deny = claudecode.List{State: facts.StatePresent, Items: items}
		return layer{s: s}
	}
	empty := func(id, scope string) layer {
		s := present(id, scope)
		s.Deny = claudecode.List{State: facts.StatePresent}
		return layer{s: s}
	}
	tests := []struct {
		name string
		ls   []layer
		want map[string]facts.Absence // keyed by source id and key
	}{
		{"a user file with nothing set", []layer{{s: present("u", "user")}}, map[string]facts.Absence{
			"u permissions.deny": facts.AbsentNotSet, "u sandbox.enabled": facts.AbsentNotSet,
		}},
		{"a file that does not exist", []layer{{s: notFound("u", "user")}}, map[string]facts.Absence{
			"u permissions.deny": facts.AbsentNotFound, "u sandbox.enabled": facts.AbsentNotFound,
		}},
		{"an empty deny list", []layer{empty("l", "project-local")}, map[string]facts.Absence{
			"l permissions.deny": facts.AbsentEmpty, "l sandbox.enabled": facts.AbsentNotSet,
		}},
		{"a deny rule is not an absence", []layer{withDeny("Read(./.env)")}, map[string]facts.Absence{
			"u sandbox.enabled": facts.AbsentNotSet,
		}},
		{"an unreadable file is cited as a whole, with no absence", []layer{{s: claudecode.Settings{Source: "u", Scope: "user", State: facts.StateUnknown}}}, map[string]facts.Absence{"u the whole file": ""}},
		{"a layer that is not a listed source cites nothing", []layer{{s: present("x", "user")}}, map[string]facts.Absence{}},
		{"a layer whose rules a managed policy dropped cites nothing", []layer{{s: present("u", "user"), ignored: true}}, map[string]facts.Absence{}},
		{"a sandbox setting that is there", []layer{userBox(on)}, map[string]facts.Absence{"u permissions.deny": facts.AbsentNotSet}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			mode := in.resolveMode(tt.ls, facts.SessionInteractive)
			sb := in.resolveSandbox(sandboxInput{ls: tt.ls, session: facts.SessionInteractive, mode: mode})
			shell := in.resolveShell(tt.ls, facts.SessionInteractive, mode, nil, sb)
			out := in.guardrailFacts(facts.Context{ID: "c"}, tt.ls, mode, sb, shell)
			if len(out) != 2 || out[0].Kind != facts.KindGuardrails || out[1].Kind != facts.KindDenyRules {
				t.Fatalf("facts = %+v", out)
			}
			got := map[string]facts.Absence{}
			for _, f := range out {
				for _, r := range f.Evidence.Sources {
					got[r.Source+" "+r.Key] = r.Absent
				}
			}
			if len(got) != len(tt.want) {
				t.Fatalf("refs = %v, want %v", got, tt.want)
			}
			for k, v := range tt.want {
				if got[k] != v {
					t.Fatalf("refs = %v, want %v", got, tt.want)
				}
			}
		})
	}
}

// TestFR6B02GuardrailAttributes checks what the guardrail fact says: the residual results, who
// stands in the way, and the deny count.
func TestFR6B02GuardrailAttributes(t *testing.T) {
	in := newInterpreter("2.1.292")
	ls := []layer{{s: present("u", "user")}}
	mode := in.resolveMode(ls, facts.SessionInteractive)
	sb := in.resolveSandbox(sandboxInput{ls: ls, session: facts.SessionInteractive, mode: mode})
	shell := in.resolveShell(ls, facts.SessionInteractive, mode, nil, sb)
	out := in.guardrailFacts(facts.Context{ID: "c"}, ls, mode, sb, shell)
	for i, want := range []map[string]any{
		{"residual": "asks,reviewed", "residualGuard": standsPromptOrReviewer},
		{"denyCount": 0, "denyKnown": true},
	} {
		for k, v := range want {
			if out[i].Attrs[k] != v {
				t.Errorf("%s = %v, want %v", k, out[i].Attrs[k], v)
			}
		}
	}
	f := out[0]
	if f.Evidence.State != facts.EvidenceInferred {
		t.Errorf("evidence = %s, want inferred (the start mode is the built-in one)", f.Evidence.State)
	}
}

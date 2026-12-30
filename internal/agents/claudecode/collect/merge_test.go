package collect

import (
	"reflect"
	"slices"
	"strings"
	"testing"

	"github.com/volodymyrdovhan/abri/internal/agents/claudecode"
	"github.com/volodymyrdovhan/abri/internal/facts"
)

// mergeDocs decodes each document as a managed file and folds them in order, as the managed
// reader does.
func mergeDocs(docs ...string) (claudecode.Settings, []string) {
	merged := newSettings("merged")
	var conflicts []string
	for _, doc := range docs {
		var c []string
		merged, c = mergeSettings(merged, decode(facts.ScopeManaged, doc))
		conflicts = append(conflicts, c...)
	}
	return merged, conflicts
}

func TestMergeScalars(t *testing.T) {
	s, conflicts := mergeDocs(
		`{"permissions": {"defaultMode": "plan", "disableBypassPermissionsMode": "disable"}, "sandbox": {"enabled": true}}`,
		`{"permissions": {"defaultMode": "dontAsk"}, "autoUpdatesChannel": "stable"}`,
	)
	if len(conflicts) != 0 {
		t.Fatalf("conflicts = %v", conflicts)
	}
	if s.DefaultMode.Text != "dontAsk" {
		t.Errorf("the later scalar wins: %+v", s.DefaultMode)
	}
	if s.DisableBypass.Text != "disable" || !s.Sandbox.Enabled.Bool || s.ChannelKey.Text != "stable" {
		t.Errorf("keys only one document sets are kept: %+v %+v %+v", s.DisableBypass, s.Sandbox.Enabled, s.ChannelKey)
	}
	if s.ManagedRulesOnly.State != facts.StateNotFound {
		t.Errorf("an unset key stays unset: %+v", s.ManagedRulesOnly)
	}
}

func TestMergeNull(t *testing.T) {
	s, _ := mergeDocs(
		`{"permissions": {"defaultMode": "plan"}, "autoUpdatesChannel": "stable"}`,
		`{"permissions": {"defaultMode": null}, "autoUpdatesChannel": null}`,
	)
	if s.DefaultMode.State != facts.StateNotFound || s.ChannelKey.State != facts.StateNotFound {
		t.Errorf("a null removes the earlier value: %+v %+v", s.DefaultMode, s.ChannelKey)
	}
	if _, ok := s.PolicyKeys["autoUpdatesChannel"]; ok {
		t.Errorf("a null key is not a policy key: %v", s.PolicyKeys)
	}
	after, _ := mergeDocs(`{"autoUpdatesChannel": null}`, `{"autoUpdatesChannel": "latest"}`)
	if after.ChannelKey.Text != "latest" {
		t.Errorf("a later value after a null applies: %+v", after.ChannelKey)
	}
}

func TestMergeNullClears(t *testing.T) {
	s, conflicts := mergeDocs(
		`{"permissions": {"deny": ["Bash"], "ask": ["Edit"], "allow": ["Read"], "defaultMode": "plan"}, "sandbox": {"enabled": true}, "env": {"A": "x"}}`,
		`{"permissions": null, "sandbox": null, "env": null}`,
	)
	if len(conflicts) != 0 {
		t.Fatalf("conflicts = %v", conflicts)
	}
	for name, l := range map[string]claudecode.List{"deny": s.Deny, "ask": s.Ask, "allow": s.Allow} {
		if l.State != facts.StateNotFound || len(l.Items) != 0 {
			t.Errorf("%s survived a null permissions: %+v", name, l)
		}
	}
	if s.DefaultMode.State != facts.StateNotFound || s.Sandbox.Enabled.State != facts.StateNotFound {
		t.Errorf("scalars under a null object survived: %+v %+v", s.DefaultMode, s.Sandbox.Enabled)
	}
	if s.EnvState != facts.StateNotFound || len(s.Env) != 0 {
		t.Errorf("env survived a null env: %+v %v", s.EnvState, s.Env)
	}
	again, _ := mergeDocs(`{"permissions": {"deny": ["Bash"]}}`, `{"permissions": null}`, `{"permissions": {"allow": ["Read"]}}`)
	if again.Deny.State != facts.StateNotFound || !slices.Equal(again.Allow.Items, []string{"Read"}) {
		t.Errorf("only what a later document sets after the null remains: %+v %+v", again.Deny, again.Allow)
	}
}

func TestMergeLists(t *testing.T) {
	s, _ := mergeDocs(
		`{"permissions": {"allow": ["Read", "Edit"], "deny": ["Bash"]}}`,
		`{"permissions": {"allow": ["Edit", "Write"]}}`,
		`{"permissions": {"allow": ["Read"], "ask": ["Fetch"]}}`,
	)
	if want := []string{"Read", "Edit", "Write"}; !slices.Equal(s.Allow.Items, want) {
		t.Errorf("allow = %v, want %v (document order, later duplicates dropped)", s.Allow.Items, want)
	}
	if !slices.Equal(s.Deny.Items, []string{"Bash"}) || !slices.Equal(s.Ask.Items, []string{"Fetch"}) {
		t.Errorf("deny = %v, ask = %v", s.Deny.Items, s.Ask.Items)
	}
	// Equality is judged after the parse-boundary reduction: two rules that differ only in a
	// secret value are the same rule.
	dup, _ := mergeDocs(
		`{"permissions": {"allow": ["Bash(curl --token=first-value *)"]}}`,
		`{"permissions": {"allow": ["Bash(curl --token=second-value *)"]}}`,
	)
	if len(dup.Allow.Items) != 1 {
		t.Errorf("rules equal after reduction must be one: %v", dup.Allow.Items)
	}
	unknown, _ := mergeDocs(`{"permissions": {"allow": "Bash"}}`, `{"permissions": {"allow": ["Read"]}}`)
	if unknown.Allow.State == facts.StatePresent {
		t.Errorf("a list that is unknown in one document is unknown: %+v", unknown.Allow)
	}
}

func TestMergeEnvByName(t *testing.T) {
	s, _ := mergeDocs(
		`{"env": {"B": "1", "A": "x", "DISABLE_AUTOUPDATER": "1", "GONE": "x"}}`,
		`{"env": {"B": "${B}", "C": "z", "DISABLE_AUTOUPDATER": "0", "GONE": null}}`,
	)
	var names []string
	for _, e := range s.Env {
		names = append(names, e.Name)
		if e.Name == "B" && e.Form != claudecode.FormReference {
			t.Errorf("the later entry replaces the earlier one: %+v", e)
		}
	}
	if want := []string{"A", "B", "C", "DISABLE_AUTOUPDATER"}; !slices.Equal(names, want) {
		t.Errorf("env names = %v, want %v (sorted, a null entry removed)", names, want)
	}
	if len(s.UpdateFlags) != 0 {
		t.Errorf("a later document that sets the variable to 0 turns the flag off: %v", s.UpdateFlags)
	}
	flagged, _ := mergeDocs(`{"env": {"DISABLE_UPDATES": "1"}}`, `{"env": {"OTHER": "x"}}`)
	if !slices.Equal(flagged.UpdateFlags, []string{"DISABLE_UPDATES"}) {
		t.Errorf("a flag survives a document that does not mention it: %v", flagged.UpdateFlags)
	}
}

func TestMergeTypeConflict(t *testing.T) {
	tests := []struct {
		name     string
		docs     []string
		conflict string
		unknown  func(claudecode.Settings) bool
	}{
		{
			"a list becomes a string",
			[]string{`{"permissions": {"allow": ["Read"]}}`, `{"permissions": {"allow": "Read"}}`},
			"permissions.allow",
			func(s claudecode.Settings) bool { return s.Allow.State == facts.StateUnknown },
		},
		{
			"a string becomes a list",
			[]string{`{"permissions": {"defaultMode": "plan"}}`, `{"permissions": {"defaultMode": ["plan"]}}`},
			"permissions.defaultMode",
			func(s claudecode.Settings) bool { return s.DefaultMode.State == facts.StateUnknown },
		},
		{
			"an object becomes an array",
			[]string{`{"permissions": {"allow": ["Read"]}}`, `{"permissions": []}`},
			"permissions",
			func(s claudecode.Settings) bool {
				return s.Allow.State == facts.StateUnknown && s.DefaultMode.State == facts.StateUnknown
			},
		},
		{
			"the earlier document is the odd one",
			[]string{`{"permissions": {"allow": "Read"}}`, `{"permissions": {"allow": ["Read"]}}`},
			"permissions.allow",
			func(s claudecode.Settings) bool { return s.Allow.State == facts.StateUnknown },
		},
		{
			"env becomes a string",
			[]string{`{"env": {"A": "x"}}`, `{"env": "x"}`},
			"env",
			func(s claudecode.Settings) bool { return s.EnvState == facts.StateUnknown },
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			s, conflicts := mergeDocs(tt.docs...)
			if !slices.Equal(conflicts, []string{tt.conflict}) {
				t.Fatalf("conflicts = %v, want [%s]", conflicts, tt.conflict)
			}
			if !tt.unknown(s) {
				t.Errorf("the conflicting key must be unknown: %+v", s)
			}
		})
	}
	// Two scalars of different scalar kinds are not a conflict between kinds; the wrong-typed one
	// is unknown on its own.
	if _, conflicts := mergeDocs(`{"permissions": {"defaultMode": "plan"}}`, `{"permissions": {"defaultMode": 3}}`); len(conflicts) != 0 {
		t.Errorf("string against number is not a type conflict: %v", conflicts)
	}
	// A null in between clears the earlier kind: no conflict.
	if _, conflicts := mergeDocs(`{"permissions": {"allow": ["x"]}}`, `{"permissions": null}`, `{"permissions": {"allow": "x"}}`); len(conflicts) != 0 {
		t.Errorf("a null clears the earlier kind: %v", conflicts)
	}
}

// TestMergeNoRawValues plants canaries in env values and in secret-bearing rule text, including
// a rule that the merge drops as a duplicate, and fails if any canary is reachable from the
// merged state (ADR 0002).
func TestMergeNoRawValues(t *testing.T) {
	canaries := []string{"CANARY-ENV-FIRST-9f3a", "CANARY-ENV-SECOND-77c1", "CANARY-RULE-KEPT-41de", "CANARY-RULE-DROPPED-b208", "CANARY-URL-PASSWORD-5e6f"}
	s, _ := mergeDocs(
		`{"env": {"A_TOKEN": "`+canaries[0]+`"},
		  "permissions": {"allow": ["Bash(curl --token=`+canaries[2]+` *)", "Bash(git clone https://user:`+canaries[4]+`@host/x)"]}}`,
		`{"env": {"A_TOKEN": "`+canaries[1]+`"},
		  "permissions": {"allow": ["Bash(curl --token=`+canaries[3]+` *)"]}}`,
	)
	var found []string
	walkStrings(reflect.ValueOf(s), func(str string) {
		for _, c := range canaries {
			if strings.Contains(str, c) {
				found = append(found, c)
			}
		}
	})
	if len(found) != 0 {
		t.Fatalf("raw values reachable from the merge state: %v", found)
	}
	if len(s.Allow.Items) != 2 {
		t.Errorf("allow = %v, want the token rule once and the URL rule", s.Allow.Items)
	}
}

// walkStrings calls fn with every string reachable from v, including map keys.
func walkStrings(v reflect.Value, fn func(string)) {
	kind := v.Kind()
	switch {
	case kind == reflect.String:
		fn(v.String())
	case kind == reflect.Slice || kind == reflect.Array:
		for i := range v.Len() {
			walkStrings(v.Index(i), fn)
		}
	case kind == reflect.Map:
		for _, k := range v.MapKeys() {
			walkStrings(k, fn)
			walkStrings(v.MapIndex(k), fn)
		}
	case kind == reflect.Struct:
		for i := range v.NumField() {
			walkStrings(v.Field(i), fn)
		}
	case (kind == reflect.Pointer || kind == reflect.Interface) && !v.IsNil():
		walkStrings(v.Elem(), fn)
	}
}

func decodeAll(docs ...string) []claudecode.Settings {
	out := make([]claudecode.Settings, len(docs))
	for i, d := range docs {
		out[i] = decode(facts.ScopeManaged, d)
		out[i].Source = "doc" + string(rune('1'+i))
	}
	return out
}

func TestEffectiveDocuments(t *testing.T) {
	t.Run("a later null removes what earlier documents set", func(t *testing.T) {
		docs := decodeAll(`{"permissions": {"deny": ["Bash"], "defaultMode": "plan"}, "env": {"A": "x"}}`, `{"permissions": null, "env": null}`, `{"permissions": {"ask": ["Edit"]}}`)
		eff := effectiveDocuments(docs, nil)
		if eff[0].Deny.State != facts.StateNotFound || eff[0].DefaultMode.State != facts.StateNotFound || len(eff[0].Env) != 0 {
			t.Errorf("the first document survived the null: %+v", eff[0])
		}
		if !slices.Equal(eff[2].Ask.Items, []string{"Edit"}) {
			t.Errorf("a document after the null keeps its rules: %+v", eff[2].Ask)
		}
		if len(docs[0].Deny.Items) != 1 {
			t.Error("the input documents must not change")
		}
	})
	t.Run("a type conflict is unknown in every document", func(t *testing.T) {
		docs := decodeAll(`{"permissions": {"allow": ["Read"]}}`, `{"permissions": {"allow": "Read"}}`, `{}`)
		eff := effectiveDocuments(docs, []string{"permissions.allow"})
		for i, d := range eff {
			if d.Allow.State != facts.StateUnknown {
				t.Errorf("document %d: allow = %+v", i, d.Allow)
			}
		}
	})
	// Layer by layer, the last document first, the documents resolve as the merge resolves them.
	sets := [][]string{
		{`{"permissions": {"defaultMode": "plan", "deny": ["A"]}}`, `{"permissions": {"defaultMode": "dontAsk", "deny": ["B"]}}`},
		{`{"permissions": {"defaultMode": "plan", "allow": ["A"]}}`, `{"permissions": null}`, `{"permissions": {"allow": ["B"]}}`},
		{`{"sandbox": {"enabled": true}}`, `{"sandbox": {"enabled": false}}`, `{}`},
		{`{"sandbox": {"enabled": true}}`, `{"sandbox": null}`},
		{`{"permissions": {"allow": ["A"]}}`, `{"permissions": {"allow": "A"}}`},
		{`{"permissions": {"disableBypassPermissionsMode": "disable"}}`, `{"disableAutoMode": "disable"}`},
	}
	for i, docs := range sets {
		merged, conflicts := mergeDocs(docs...)
		eff := effectiveDocuments(decodeAll(docs...), conflicts)

		layeredScalar := func(get func(claudecode.Settings) claudecode.Value) claudecode.Value {
			for i := len(eff) - 1; i >= 0; i-- {
				if v := get(eff[i]); v.State != facts.StateNotFound {
					return v
				}
			}
			return claudecode.Value{State: facts.StateNotFound}
		}
		for name, get := range map[string]func(claudecode.Settings) claudecode.Value{
			"defaultMode":   func(s claudecode.Settings) claudecode.Value { return s.DefaultMode },
			"sandbox":       func(s claudecode.Settings) claudecode.Value { return s.Sandbox.Enabled },
			"disableBypass": func(s claudecode.Settings) claudecode.Value { return s.DisableBypass },
			"disableAuto":   func(s claudecode.Settings) claudecode.Value { return s.DisableAuto },
		} {
			if got, want := layeredScalar(get), get(merged); got != want {
				t.Errorf("set %d, %s: layers give %+v, the merge gives %+v", i, name, got, want)
			}
		}
		for name, get := range map[string]func(claudecode.Settings) claudecode.List{
			"allow": func(s claudecode.Settings) claudecode.List { return s.Allow },
			"deny":  func(s claudecode.Settings) claudecode.List { return s.Deny },
		} {
			state, items := facts.StateNotFound, map[string]bool{}
			for _, d := range eff {
				switch l := get(d); l.State {
				case facts.StateUnknown:
					state = facts.StateUnknown
				case facts.StateNotFound:
				case facts.StatePresent:
					if state != facts.StateUnknown {
						state = facts.StatePresent
					}
					for _, it := range l.Items {
						items[it] = true
					}
				}
			}
			want := get(merged)
			if state != want.State || (state == facts.StatePresent && len(items) != len(want.Items)) {
				t.Errorf("set %d, %s: layers give %s %v, the merge gives %+v", i, name, state, items, want)
			}
		}
	}
}

func TestMergeKeepsBothDisableAutoForms(t *testing.T) {
	for name, docs := range map[string][]string{
		"top-level disable, then a nested value": {`{"disableAutoMode": "disable"}`, `{"permissions": {"disableAutoMode": "other"}}`},
		"nested disable, then a top-level value": {`{"permissions": {"disableAutoMode": "disable"}}`, `{"disableAutoMode": "other"}`},
		"nested disable, then another nested":    {`{"permissions": {"disableAutoMode": "disable"}}`, `{"permissions": {"disableAutoMode": "other"}}`},
	} {
		s, _ := mergeDocs(docs...)
		wantDisabled := name != "nested disable, then another nested"
		if got := s.DisableAuto.Text == "disable"; got != wantDisabled {
			t.Errorf("%s: disableAutoMode = %+v (disabled %v), want disabled %v", name, s.DisableAuto, got, wantDisabled)
		}
	}
	s, _ := mergeDocs(`{"disableAutoMode": "disable"}`, `{"permissions": {"disableAutoMode": null}}`)
	if s.DisableAuto.Text != "disable" {
		t.Errorf("a null at the nested path must not clear the top-level form: %+v", s.DisableAuto)
	}
	s, _ = mergeDocs(`{"disableAutoMode": "disable"}`, `{"disableAutoMode": null}`)
	if s.DisableAuto.State != facts.StateNotFound {
		t.Errorf("a null at the top-level path clears it: %+v", s.DisableAuto)
	}
}

func TestEffectiveEnvByName(t *testing.T) {
	docs := decodeAll(`{"env": {"A": "1", "B": "1", "DISABLE_UPDATES": "1"}}`, `{"env": {"A": "2", "B": null, "DISABLE_UPDATES": "0"}}`)
	eff := effectiveDocuments(docs, nil)
	if len(eff[0].Env) != 0 || len(eff[0].UpdateFlags) != 0 {
		t.Errorf("variables a later document sets or nulls must not stay attributed to the earlier one: %+v %v", eff[0].Env, eff[0].UpdateFlags)
	}
	if len(eff[1].Env) != 3 {
		t.Errorf("the later document keeps its own entries: %+v", eff[1].Env)
	}
	if len(docs[0].Env) != 3 {
		t.Error("the input documents must not change")
	}
}

func TestConflictEndsWithANull(t *testing.T) {
	// The managed reader folds conflicts the same way; here the pieces it uses.
	docs := decodeAll(`{"permissions": {"allow": ["x"]}}`, `{"permissions": {"allow": "x"}}`, `{"permissions": null}`, `{"permissions": {"allow": ["y"]}}`)
	merged := newSettings("")
	var conflicts []string
	for _, d := range docs {
		var c []string
		merged, c = mergeSettings(merged, d)
		conflicts = slices.DeleteFunc(conflicts, func(p string) bool { return isCleared(d.Nulls, p) })
		conflicts = append(conflicts, c...)
	}
	if len(conflicts) != 0 {
		t.Fatalf("conflicts = %v; the null ended it", conflicts)
	}
	eff := effectiveDocuments(docs, conflicts)
	if eff[3].Allow.State != facts.StatePresent {
		t.Errorf("the document after the null is not unknown: %+v", eff[3].Allow)
	}
}

func TestEffectiveDocumentsKeepTheEarlierRule(t *testing.T) {
	docs := decodeAll(
		`{"permissions": {"allow": ["Bash(git status)", "Read"]}}`,
		`{"permissions": {"allow": ["Read", "Bash(npm test)"], "deny": ["Edit"]}}`,
		`{"permissions": {"allow": ["Bash(git status)"], "deny": ["Edit"]}}`,
	)
	eff := effectiveDocuments(docs, nil)
	if !slices.Equal(eff[0].Allow.Items, []string{"Bash(git status)", "Read"}) ||
		!slices.Equal(eff[1].Allow.Items, []string{"Bash(npm test)"}) || len(eff[2].Allow.Items) != 0 {
		t.Errorf("allow rules by document = %v | %v | %v; a later duplicate stays with the earlier file", eff[0].Allow.Items, eff[1].Allow.Items, eff[2].Allow.Items)
	}
	if !slices.Equal(eff[1].Deny.Items, []string{"Edit"}) || len(eff[2].Deny.Items) != 0 {
		t.Errorf("deny rules = %v | %v", eff[1].Deny.Items, eff[2].Deny.Items)
	}
	if len(docs[2].Allow.Items) != 1 {
		t.Error("the input documents must not change")
	}
}

func TestMergePluginUpdateFlags(t *testing.T) {
	out := claudecode.Settings{
		Env:               []claudecode.EnvEntry{{Name: "FORCE_AUTOUPDATE_PLUGINS"}},
		PluginUpdateFlags: []string{"FORCE_AUTOUPDATE_PLUGINS"},
	}
	mergeEnv(&out, claudecode.Settings{Env: []claudecode.EnvEntry{{Name: "FORCE_AUTOUPDATE_PLUGINS"}}})
	if len(out.PluginUpdateFlags) != 0 {
		t.Fatalf("later non-1 value did not clear plugin flag: %v", out.PluginUpdateFlags)
	}
	mergeEnv(&out, claudecode.Settings{Env: []claudecode.EnvEntry{{Name: "DISABLE_UPDATES"}}, PluginUpdateFlags: []string{"DISABLE_UPDATES"}})
	if !slices.Equal(out.PluginUpdateFlags, []string{"DISABLE_UPDATES"}) || len(out.UpdateFlags) != 0 {
		t.Fatalf("flags are not independent: plugin %v, agent %v", out.PluginUpdateFlags, out.UpdateFlags)
	}
}

// TestFR6B02MergeNewKeys checks the two keys of the possible-results work through the managed
// merge: a later document replaces an earlier one, a null clears, a type conflict is unknown, and
// a key only one document sets is kept.
func TestFR6B02MergeNewKeys(t *testing.T) {
	s, conflicts := mergeDocs(
		`{"permissions": {"denyInsteadOfPrompting": true}, "useAutoModeDuringPlan": true}`,
		`{"useAutoModeDuringPlan": false}`,
	)
	if len(conflicts) != 0 {
		t.Fatalf("conflicts = %v", conflicts)
	}
	if !s.DenyInsteadOfPrompting.Bool || s.DenyInsteadOfPrompting.State != facts.StatePresent {
		t.Errorf("a key only one document sets is kept: %+v", s.DenyInsteadOfPrompting)
	}
	if s.AutoDuringPlan.State != facts.StatePresent || s.AutoDuringPlan.Bool {
		t.Errorf("the later document wins: %+v", s.AutoDuringPlan)
	}

	s, _ = mergeDocs(
		`{"permissions": {"denyInsteadOfPrompting": true}}`,
		`{"permissions": {"denyInsteadOfPrompting": null}}`,
	)
	if s.DenyInsteadOfPrompting.State != facts.StateNotFound {
		t.Errorf("a null clears the key: %+v", s.DenyInsteadOfPrompting)
	}

	s, conflicts = mergeDocs(
		`{"permissions": {"denyInsteadOfPrompting": true}}`,
		`{"permissions": []}`,
	)
	if !slices.Contains(conflicts, "permissions") || s.DenyInsteadOfPrompting.State != facts.StateUnknown {
		t.Errorf("a type conflict above the key makes it unknown: %v %+v", conflicts, s.DenyInsteadOfPrompting)
	}

	s, conflicts = mergeDocs(
		`{"useAutoModeDuringPlan": true}`,
		`{"useAutoModeDuringPlan": "no"}`,
	)
	if len(conflicts) != 0 || s.AutoDuringPlan.State != facts.StateUnknown {
		t.Errorf("a later wrong-typed scalar is unknown: %v %+v", conflicts, s.AutoDuringPlan)
	}
}

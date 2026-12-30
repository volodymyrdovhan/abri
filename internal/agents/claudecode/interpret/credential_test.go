package interpret

import (
	"slices"
	"testing"

	"github.com/volodymyrdovhan/abri/internal/agents/claudecode"
	"github.com/volodymyrdovhan/abri/internal/facts"
)

func TestCredentialFormOutcomes(t *testing.T) {
	in := interpreter{sources: map[string]facts.Source{"s": {ID: "s", Path: "settings.json"}}}
	ctx := facts.Context{ID: "ctx"}
	tests := []struct{ form, want string }{
		{claudecode.FormLiteral, "yes"},
		{claudecode.FormReferenceDefault, "yes"},
		{claudecode.FormTemplatedDefault, "yes"},
		{claudecode.FormReference, "no"},
		{claudecode.FormTemplatedReference, "no"},
		{claudecode.FormEmpty, "no"},
		{claudecode.FormUnknown, "unknown"},
	}
	for i, tc := range tests {
		f := in.credentialFact(ctx, "s", "env", claudecode.EnvEntry{Name: "TOKEN", Form: tc.form, CredentialNamed: true}, i, "subject")
		if f.Attrs["result"] != tc.want || len(f.Evidence.Sources) != 1 || f.Evidence.Sources[0].Source != "s" {
			t.Errorf("%s: %+v", tc.form, f)
		}
	}
}

func TestCredentialEvidenceUsesNestedSource(t *testing.T) {
	in := interpreter{sources: map[string]facts.Source{"s": {ID: "s", Path: "settings.json"}}}
	ctx := facts.Context{ID: "ctx"}
	entries := credentialEntries([]claudecode.EnvEntry{{Name: "Authorization", Form: claudecode.FormLiteral, CredentialNamed: true}}, "headers", []claudecode.EnvEntry{{Name: "API_TOKEN", Key: "args", Form: claudecode.FormReferenceDefault, CredentialNamed: true}}, "command-or-url", nil, "")
	parent := facts.NewFact(facts.KindHook, ctx.ID, "hook", map[string]any{"source": in.display("s"), "credentialEntries": entries, "credentialBase": "hooks.PreToolUse[1].hooks[2]"}, facts.Evidence{Sources: []facts.SourceRef{{Source: "s"}}})
	got := in.extensionCredentialFacts(ctx, []facts.Fact{parent})
	if len(got) != 2 || got[0].Evidence.Sources[0].Key != "hooks.PreToolUse[1].hooks[2].headers.Authorization" || got[1].Evidence.Sources[0].Key != "hooks.PreToolUse[1].hooks[2].args" {
		t.Fatalf("credential source locations: %+v", got)
	}
}

func TestFR3B05SensitiveOptions(t *testing.T) {
	ctx := facts.Context{ID: "c", Session: facts.SessionInteractive}
	option := func(name string, sensitive claudecode.Value, def string, named bool) claudecode.PluginOption {
		return claudecode.PluginOption{Name: name, Sensitive: sensitive, Default: def, Key: "userConfig." + name, CredentialNamed: named}
	}
	yes, no, bad := claudecode.Value{State: facts.StatePresent, Bool: true}, claudecode.Value{State: facts.StateNotFound}, claudecode.Value{State: facts.StateUnknown}
	stored := func(form string, named bool) layer {
		s := present("u", "user")
		s.Plugins.ConfigsState = facts.StatePresent
		s.Plugins.Configs = []claudecode.PluginConfig{{Plugin: "tool@market", Name: "region", Form: form, Key: "pluginConfigs.tool@market.options.region", CredentialNamed: named}}
		return layer{s: s}
	}
	tests := []struct {
		name    string
		options []claudecode.PluginOption
		layer   layer
		want    []string
	}{
		{"sensitive option with a stored literal, name not credential-like", []claudecode.PluginOption{option("region", yes, "", false)}, stored(claudecode.FormLiteral, false), []string{"yes"}},
		{"sensitive option, nothing stored", []claudecode.PluginOption{option("region", yes, "", false)}, layer{s: present("u", "user")}, nil},
		{"sensitive option, stored empty", []claudecode.PluginOption{option("region", yes, "", false)}, stored(claudecode.FormEmpty, false), []string{"no"}},
		{"sensitive option, stored reference", []claudecode.PluginOption{option("region", yes, "", false)}, stored(claudecode.FormReference, false), []string{"no"}},
		{"not sensitive, not credential-like", []claudecode.PluginOption{option("region", no, "", false)}, stored(claudecode.FormLiteral, false), nil},
		{"credential-like name, stored literal", []claudecode.PluginOption{option("region", no, "", true)}, stored(claudecode.FormLiteral, true), []string{"yes"}},
		{"undecidable declaration with a stored literal", []claudecode.PluginOption{option("region", bad, "", false)}, stored(claudecode.FormLiteral, false), []string{"unknown"}},
		{"sensitive default literal", []claudecode.PluginOption{option("region", yes, claudecode.FormLiteral, false)}, layer{s: present("u", "user")}, []string{"yes"}},
		{"sensitive default empty", []claudecode.PluginOption{option("region", yes, claudecode.FormEmpty, false)}, layer{s: present("u", "user")}, []string{"no"}},
		{"unreadable pluginConfigs with a sensitive option", []claudecode.PluginOption{option("region", yes, "", false)}, func() layer {
			s := present("u", "user")
			s.Plugins.ConfigsState = facts.StateUnknown
			return layer{s: s}
		}(), []string{"unknown"}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			rec := installedRecord()
			rec.Options = tt.options
			got := newInterpreter("2.1.292").pluginOptionFacts(ctx, []layer{tt.layer}, nil, pluginState{rec: rec})
			var results []string
			for _, f := range got {
				results = append(results, f.Attrs["result"].(string))
				if _, kept := f.Attrs["value"]; kept {
					t.Error("a value was kept")
				}
			}
			if !slices.Equal(results, tt.want) {
				t.Errorf("results %v, want %v", results, tt.want)
			}
		})
	}
}

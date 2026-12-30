package interpret

import (
	"slices"
	"testing"

	"github.com/volodymyrdovhan/abri/internal/agents/claudecode"
	"github.com/volodymyrdovhan/abri/internal/facts"
)

var (
	nativeLauncher   = facts.Launcher{Path: "~/.local/bin/claude", Kind: facts.LauncherNative, Version: "2.1.292", Source: "link-target", Evidence: facts.EvidenceInferred, State: facts.StatePresent}
	unmappedLauncher = facts.Launcher{Path: "/usr/local/bin/claude", Kind: facts.LauncherUnmapped, Version: "unknown", Evidence: facts.EvidenceUnknown, State: facts.StateUnknown, Reason: facts.ReasonLauncherUnmapped}
)

func home(mutate func(*claudecode.Home)) claudecode.Home {
	h := claudecode.Home{
		Path: "~/.claude", Settings: present("u", "user"), Managed: claudecode.Managed{State: facts.StateNotFound},
		State: claudecode.StateFile{Source: "st", State: facts.StatePresent},
	}
	if mutate != nil {
		mutate(&h)
	}
	return h
}

func versionFactOf(t *testing.T, c claudecode.Collected, h claudecode.Home) facts.Fact {
	t.Helper()
	ctx := facts.Context{ID: "ctx"}
	for _, f := range newInterpreter("").coverageFacts(c, h, ctx) {
		if f.Kind == facts.KindAgentVersion {
			return f
		}
	}
	t.Fatal("no agent.version fact")
	return facts.Fact{}
}

func TestVersionFacts(t *testing.T) {
	t.Run("a native launcher", func(t *testing.T) {
		c := claudecode.Collected{
			Launchers: []facts.Launcher{nativeLauncher},
			Version:   claudecode.VersionChoice{Version: "2.1.292", Source: "link-target", State: facts.StatePresent, Launcher: nativeLauncher.Path},
		}
		f := versionFactOf(t, c, home(nil))
		if f.Attrs["version"] != "2.1.292" || f.Attrs["source"] != "link-target" || f.Attrs["launchers"] != 1 {
			t.Errorf("attrs = %v", f.Attrs)
		}
		if _, has := f.Attrs["reason"]; has {
			t.Errorf("a known version has no reason: %v", f.Attrs)
		}
		if f.Evidence.State != facts.EvidenceInferred || len(f.Evidence.Sources) == 0 || !f.Evidence.Sources[0].Decides {
			t.Errorf("evidence = %+v, want inferred with the launcher as the source", f.Evidence)
		}
	})
	causes := []struct {
		name    string
		c       claudecode.Collected
		reason  string
		message string
	}{
		{"no launcher", claudecode.Collected{Version: claudecode.VersionChoice{State: facts.StateUnknown, Reason: facts.ReasonNoLauncherFound}}, "no-launcher-found", limitNoLauncher},
		{"an unmapped launcher", claudecode.Collected{
			Launchers: []facts.Launcher{unmappedLauncher},
			Version:   claudecode.VersionChoice{State: facts.StateUnknown, Reason: facts.ReasonLauncherUnmapped, Launcher: unmappedLauncher.Path},
		}, "launcher-unmapped", limitLayout},
		{"an unparseable name", claudecode.Collected{
			Launchers: []facts.Launcher{{Path: "~/.local/bin/claude", Kind: facts.LauncherNative, Version: "unknown", State: facts.StateUnknown, Reason: facts.ReasonUnparseable}},
			Version:   claudecode.VersionChoice{State: facts.StateUnknown, Reason: facts.ReasonUnparseable, Launcher: "~/.local/bin/claude"},
		}, "unparseable", limitUnparseable},
		{"a zero value is no launcher", claudecode.Collected{}, "no-launcher-found", limitNoLauncher},
	}
	t.Run("no launcher names the search path as its source", func(t *testing.T) {
		f := versionFactOf(t, claudecode.Collected{}, home(nil))
		want := facts.ShortID(facts.RoleLauncher, claudecode.SearchPathLabel)
		if len(f.Evidence.Sources) != 1 || f.Evidence.Sources[0].Source != want {
			t.Errorf("sources = %+v, want the search path", f.Evidence.Sources)
		}
	})
	for _, tt := range causes {
		t.Run(tt.name, func(t *testing.T) {
			f := versionFactOf(t, tt.c, home(nil))
			if f.Attrs["version"] != "unknown" || f.Attrs["reason"] != tt.reason {
				t.Errorf("attrs = %v", f.Attrs)
			}
			if f.Evidence.State != facts.EvidenceUnknown || !slices.Contains(f.Evidence.Limitations, tt.message) {
				t.Errorf("evidence = %+v, want unknown with the limitation %q", f.Evidence, tt.message)
			}
		})
	}
	t.Run("every launcher keeps its own update record, in order", func(t *testing.T) {
		c := claudecode.Collected{
			Launchers: []facts.Launcher{nativeLauncher, unmappedLauncher},
			Version:   claudecode.VersionChoice{Version: "2.1.292", State: facts.StatePresent, Launcher: nativeLauncher.Path},
		}
		updates := versionFactOf(t, c, home(nil)).Attrs["updates"].([]any)
		if len(updates) != 2 {
			t.Fatalf("updates = %v", updates)
		}
		first, second := updates[0].(map[string]any), updates[1].(map[string]any)
		if first["mode"] != updateAutomatic || second["mode"] != updateUnknown || second["reason"] != "launcher-unmapped" {
			t.Errorf("updates = %v", updates)
		}
	})
}

func TestUpdateMode(t *testing.T) {
	flagged := func(s *claudecode.Settings, names ...string) { s.UpdateFlags = names }
	managedFlag := claudecode.Managed{
		State: facts.StatePresent, Supplier: claudecode.SupplierFiles, Sources: []string{"m"},
		Settings: claudecode.Settings{UpdateFlags: []string{"DISABLE_UPDATES"}},
	}
	tests := []struct {
		name     string
		launcher facts.Launcher
		home     claudecode.Home
		mode     string
		reason   facts.Reason
		channel  string
	}{
		{"native, nothing set", nativeLauncher, home(nil), updateAutomatic, "", ""},
		{"plugin-only flags do not alter agent updates", nativeLauncher, home(func(h *claudecode.Home) {
			h.Settings.PluginUpdateFlags = []string{"FORCE_AUTOUPDATE_PLUGINS", "CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC"}
		}), updateAutomatic, "", ""},
		{"native, the user turns it off", nativeLauncher, home(func(h *claudecode.Home) { flagged(&h.Settings, "DISABLE_AUTOUPDATER") }), updateDisabled, "", ""},
		{"native, managed turns it off", nativeLauncher, home(func(h *claudecode.Home) { h.Managed = managedFlag }), updateDisabled, "", ""},
		{"native, an undecided managed tier", nativeLauncher, home(func(h *claudecode.Home) {
			h.Managed = claudecode.Managed{State: facts.StateUnknown, Reason: facts.ReasonManagedProfile}
		}), updateUnknown, facts.ReasonManagedProfile, ""},
		{"native, unreadable user settings", nativeLauncher, home(func(h *claudecode.Home) {
			h.Settings = claudecode.Settings{Source: "u", State: facts.StateUnknown, Reason: facts.ReasonUnreadable}
		}), updateUnknown, facts.ReasonUnreadable, ""},
		{"native, managed off beats unreadable user settings", nativeLauncher, home(func(h *claudecode.Home) {
			h.Managed = managedFlag
			h.Settings = claudecode.Settings{Source: "u", State: facts.StateUnknown, Reason: facts.ReasonUnreadable}
		}), updateDisabled, "", ""},
		{"native, the channel from user settings", nativeLauncher, home(func(h *claudecode.Home) {
			h.Settings.ChannelKey = claudecode.Value{State: facts.StatePresent, Text: "stable"}
		}), updateAutomatic, "", "stable"},
		{"native, the managed channel wins", nativeLauncher, home(func(h *claudecode.Home) {
			h.Settings.ChannelKey = claudecode.Value{State: facts.StatePresent, Text: "latest"}
			h.Managed = claudecode.Managed{
				State: facts.StatePresent, Supplier: claudecode.SupplierFiles,
				Settings: claudecode.Settings{ChannelKey: claudecode.Value{State: facts.StatePresent, Text: "stable"}},
			}
		}), updateAutomatic, "", "stable"},
		{"native, a managed env that could not be read", nativeLauncher, home(func(h *claudecode.Home) {
			h.Managed = claudecode.Managed{
				State: facts.StatePresent, Supplier: claudecode.SupplierCache, EnvReason: facts.ReasonOutsideScope,
				Settings: claudecode.Settings{EnvState: facts.StateUnknown},
			}
		}), updateUnknown, facts.ReasonOutsideScope, ""},
		{"native, an env block of the wrong type in user settings", nativeLauncher, home(func(h *claudecode.Home) {
			h.Settings.EnvState = facts.StateUnknown
		}), updateUnknown, facts.ReasonMalformed, ""},
		{"native, a disabling flag settles it despite an unknown env elsewhere", nativeLauncher, home(func(h *claudecode.Home) {
			h.Managed = managedFlag
			h.Settings.EnvState = facts.StateUnknown
		}), updateDisabled, "", ""},
		{"another launcher is unknown", unmappedLauncher, home(nil), updateUnknown, facts.ReasonLauncherUnmapped, ""},
		{"another launcher stays unknown even with a flag", unmappedLauncher, home(func(h *claudecode.Home) { flagged(&h.Settings, "DISABLE_UPDATES") }), updateUnknown, facts.ReasonLauncherUnmapped, ""},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			u := newInterpreter("").updateOf(tt.home, tt.launcher)
			if u.mode != tt.mode || u.reason != tt.reason || u.channel != tt.channel {
				t.Fatalf("update = %+v, want %s %q %q", u, tt.mode, tt.reason, tt.channel)
			}
		})
	}
	t.Run("a flag is evidence", func(t *testing.T) {
		h := home(func(h *claudecode.Home) { flagged(&h.Settings, "DISABLE_AUTOUPDATER") })
		u := newInterpreter("").updateOf(h, nativeLauncher)
		if len(u.refs) != 1 || u.refs[0].Key != "env.DISABLE_AUTOUPDATER" || u.refs[0].Source != "u" {
			t.Errorf("refs = %+v", u.refs)
		}
	})
	t.Run("two homes with one launcher differ", func(t *testing.T) {
		a := newInterpreter("").updateOf(home(nil), nativeLauncher)
		b := newInterpreter("").updateOf(home(func(h *claudecode.Home) { flagged(&h.Settings, "DISABLE_UPDATES") }), nativeLauncher)
		if a.mode == b.mode {
			t.Errorf("both %s; the update mode is per home", a.mode)
		}
	})
}

func TestUnassessedFacts(t *testing.T) {
	ctx := facts.Context{ID: "ctx"}
	kinds := func(fs []facts.Fact, kind string) []facts.Fact {
		var out []facts.Fact
		for _, f := range fs {
			if f.Kind == kind {
				out = append(out, f)
			}
		}
		return out
	}
	t.Run("projects the state file lists", func(t *testing.T) {
		h := home(func(h *claudecode.Home) { h.State.Unassessed = []string{"/a", "~/b"} })
		got := kinds(newInterpreter("").coverageFacts(claudecode.Collected{}, h, ctx), facts.KindProjectUnassessed)
		if len(got) != 2 || got[0].Subject != "/a" || got[1].Attrs["path"] != "~/b" {
			t.Fatalf("facts = %+v", got)
		}
		if got[0].Evidence.State != facts.EvidenceConfigured || got[0].Evidence.Sources[0].Source != "st" {
			t.Errorf("evidence = %+v", got[0].Evidence)
		}
	})
	t.Run("a state file that was read and lists none", func(t *testing.T) {
		if got := kinds(newInterpreter("").coverageFacts(claudecode.Collected{}, home(nil), ctx), facts.KindProjectUnassessed); len(got) != 0 {
			t.Errorf("facts = %+v", got)
		}
	})
	t.Run("an unreadable state file is one unknown entry, never an empty list", func(t *testing.T) {
		for state, want := range map[facts.State]string{facts.StateUnknown: "malformed", facts.StateNotFound: "state-file-not-found"} {
			h := home(func(h *claudecode.Home) { h.State.State, h.State.Reason = state, facts.ReasonMalformed })
			got := kinds(newInterpreter("").coverageFacts(claudecode.Collected{}, h, ctx), facts.KindProjectUnassessed)
			if len(got) != 1 || got[0].Attrs["reason"] != want || got[0].Evidence.State != facts.EvidenceUnknown {
				t.Errorf("state %s: facts = %+v", state, got)
			}
		}
	})
	t.Run("homes that exist but were not assessed", func(t *testing.T) {
		c := claudecode.Collected{Listed: []facts.Home{
			{Path: "~/.claude", Assessed: true},
			{Path: "~/.claude-work", Note: facts.HomeNotSelected},
			{Path: "~/other", Note: facts.HomeNamedInSettings},
			{Path: "~/.claude-missing", Assessed: true, Note: facts.HomeNotFound},
		}}
		got := kinds(newInterpreter("").coverageFacts(c, home(nil), ctx), facts.KindConfigHomeUnassessed)
		if len(got) != 2 || got[0].Attrs["note"] != "not-selected" || got[1].Attrs["note"] != "named-in-settings" {
			t.Fatalf("facts = %+v", got)
		}
		if got[0].Evidence.Sources[0].Source != facts.ShortID(facts.RoleHome, "~/.claude-work") {
			t.Errorf("the home is its own source: %+v", got[0].Evidence.Sources)
		}
	})
}

func TestManagedLayers(t *testing.T) {
	in := newInterpreter("")
	in.sources["m1"] = facts.Source{ID: "m1", Scope: facts.ScopeManaged}
	in.sources["m2"] = facts.Source{ID: "m2", Scope: facts.ScopeManagedMDM}
	docs := []claudecode.Settings{present("m1", facts.ScopeManaged), present("m2", facts.ScopeManaged)}
	got := in.managedLayers(claudecode.Managed{State: facts.StatePresent, Supplier: claudecode.SupplierFiles, Documents: docs})
	if len(got) != 2 || got[0].s.Source != "m2" || !got[0].managed {
		t.Errorf("the last document is the highest layer: %+v", got)
	}
	got = in.managedLayers(claudecode.Managed{State: facts.StateUnknown, Reason: facts.ReasonManagedProfile, Sources: []string{"m1", "m2"}})
	if len(got) != 2 || got[0].s.Known() || got[1].s.Scope != facts.ScopeManagedMDM || got[0].s.Reason != facts.ReasonManagedProfile {
		t.Errorf("an undecided tier is one unknown layer per source: %+v", got)
	}
	for _, m := range []claudecode.Managed{{State: facts.StateNotFound}, {State: facts.StatePresent, Supplier: claudecode.SupplierNone}} {
		if got := in.managedLayers(m); len(got) != 0 {
			t.Errorf("managed %+v gave layers %+v", m, got)
		}
	}
}

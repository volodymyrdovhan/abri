package interpret

import (
	"fmt"
	"strings"
	"testing"

	"github.com/volodymyrdovhan/abri/internal/agents/claudecode"
	"github.com/volodymyrdovhan/abri/internal/facts"
)

// switches builds the plugin keys of a settings file.
func enabling(s claudecode.Settings, entries map[string]*bool) claudecode.Settings {
	s.Plugins.EnabledState = facts.StatePresent
	pos := 0
	for id, v := range entries {
		sw := claudecode.PluginSwitch{ID: id, Key: "enabledPlugins." + id, Position: pos}
		if v == nil {
			sw.Value = claudecode.Value{State: facts.StateUnknown}
		} else {
			sw.Value = claudecode.Value{State: facts.StatePresent, Bool: *v}
		}
		s.Plugins.Enabled = append(s.Plugins.Enabled, sw)
		pos++
	}
	return s
}

func flag(v bool) *bool { return &v }

func TestFR3B03Enablement(t *testing.T) {
	in := newInterpreter("2.1.292")
	id := "tool@market"
	managed := func(v *bool) layer {
		return layer{s: enabling(present("m", "managed"), map[string]*bool{id: v}), managed: true}
	}
	user := func(v *bool) layer { return layer{s: enabling(present("u", "user"), map[string]*bool{id: v})} }
	project := func(v bool) layer {
		return layer{s: enabling(present("s", "project"), map[string]*bool{id: flag(v)}), project: true}
	}
	trusted := &claudecode.Trust{State: claudecode.Trusted}
	untrusted := &claudecode.Trust{State: claudecode.NotTrusted}
	unknownTrust := &claudecode.Trust{State: claudecode.TrustUnknown}
	tests := []struct {
		name    string
		ls      []layer
		session facts.Session
		trust   *claudecode.Trust
		want    string
		reason  facts.Reason
	}{
		{"nothing sets it", []layer{{s: present("u", "user")}}, facts.SessionInteractive, nil, enabledNotSet, ""},
		{"user enables", []layer{user(flag(true))}, facts.SessionInteractive, nil, enabledYes, ""},
		{"user disables", []layer{user(flag(false))}, facts.SessionInteractive, nil, enabledNo, ""},
		{"managed force enable beats a user disable", []layer{managed(flag(true)), user(flag(false))}, facts.SessionInteractive, nil, enabledYes, ""},
		{"managed force disable beats a user enable", []layer{managed(flag(false)), user(flag(true))}, facts.SessionInteractive, nil, enabledNo, ""},
		{"trusted project overrides user", []layer{project(false), user(flag(true))}, facts.SessionInteractive, trusted, enabledNo, ""},
		{"untrusted project entry waits", []layer{project(true), user(flag(false))}, facts.SessionInteractive, untrusted, enabledNo, ""},
		{"project entry never counts headless", []layer{project(true)}, facts.SessionHeadless, trusted, enabledNotSet, ""},
		{"unknown trust makes a project entry unknown", []layer{project(true)}, facts.SessionInteractive, unknownTrust, enabledUnknown, facts.ReasonStateFileNotFound},
		{"non-boolean value", []layer{user(nil)}, facts.SessionInteractive, nil, enabledUnknown, facts.ReasonMalformed},
		{"unreadable managed source is not absence", []layer{{s: claudecode.Settings{Source: "m", Scope: "managed", State: facts.StateUnknown, Reason: facts.ReasonManagedProfile}, managed: true}, user(flag(true))}, facts.SessionInteractive, nil, enabledUnknown, facts.ReasonManagedProfile},
		{"unreadable user settings", []layer{{s: claudecode.Settings{Source: "u", Scope: "user", State: facts.StateUnknown, Reason: facts.ReasonMalformed}}}, facts.SessionInteractive, nil, enabledUnknown, facts.ReasonMalformed},
		{"enabledPlugins of the wrong type", []layer{{s: func() claudecode.Settings {
			s := present("u", "user")
			s.Plugins.EnabledState = facts.StateUnknown
			return s
		}()}}, facts.SessionInteractive, nil, enabledUnknown, facts.ReasonMalformed},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := in.enablementOf(id, tt.ls, tt.session, tt.trust)
			if got.value != tt.want || got.reason != tt.reason {
				t.Errorf("enablement %q (%s), want %q (%s)", got.value, got.reason, tt.want, tt.reason)
			}
		})
	}
	if got := in.enablementOf("p-"+claudecode.IdentityPlaceholder+"@m", []layer{user(flag(true))}, facts.SessionInteractive, nil); got.value != enabledUnknown || got.reason != facts.ReasonIdentityWithheld {
		t.Errorf("a withheld id cannot be compared: %+v", got)
	}
}

func recordedHome(rec claudecode.PluginRecord, markets ...claudecode.MarketplaceRecord) claudecode.Home {
	return home(func(h *claudecode.Home) {
		h.Plugins = claudecode.PluginInventory{
			Installed: claudecode.RecordFile{Source: "ip", State: facts.StatePresent},
			Known:     claudecode.RecordFile{Source: "km", State: facts.StatePresent},
			Plugins:   []claudecode.PluginRecord{rec}, Marketplaces: markets,
		}
	})
}

func installedRecord() claudecode.PluginRecord {
	return claudecode.PluginRecord{
		ID: "tool@market", Name: "tool", Marketplace: "market", Scope: "user", Source: "ip", Key: "plugins.tool@market[0] #0",
		State: facts.StatePresent, InstallState: facts.StatePresent,
	}
}

func pluginFactsOf(t *testing.T, h claudecode.Home, ls []layer, ctx facts.Context, trust *claudecode.Trust) map[string]facts.Fact {
	t.Helper()
	out := map[string]facts.Fact{}
	for _, f := range newInterpreter("2.1.292").plugins(ctx, h, ls, trust, nil).inventory {
		out[f.Subject] = f
	}
	return out
}

func TestFR3B03Policy(t *testing.T) {
	ctx := facts.Context{ID: "c", Session: facts.SessionInteractive}
	enabled := layer{s: enabling(present("u", "user"), map[string]*bool{"tool@market": flag(true)})}
	market := claudecode.MarketplaceRecord{Name: "market", Kind: "github", Repo: "owner/market", State: facts.StatePresent, Source: "km", Key: "market"}
	policy := func(mutate func(*claudecode.PluginSettings)) layer {
		s := present("m", "managed")
		mutate(&s.Plugins)
		return layer{s: s, managed: true}
	}
	present1 := claudecode.Value{State: facts.StatePresent}
	tests := []struct {
		name    string
		rec     func(*claudecode.PluginRecord)
		ls      []layer
		applies string
		reason  facts.Reason
	}{
		{"enabled and installed", nil, []layer{enabled}, "yes", ""},
		{"installed but not enabled", nil, []layer{{s: present("u", "user")}}, "no", ""},
		{"enabled but missing", func(r *claudecode.PluginRecord) { r.InstallState = facts.StateNotFound }, []layer{enabled}, "unknown", facts.ReasonPluginNotInstalled},
		{"installation not readable", func(r *claudecode.PluginRecord) {
			r.InstallState, r.InstallReason = facts.StateUnknown, facts.ReasonOutsideScope
		}, []layer{enabled}, "unknown", facts.ReasonOutsideScope},
		{"malformed record", func(r *claudecode.PluginRecord) { r.State, r.Reason = facts.StateUnknown, facts.ReasonMalformed }, []layer{enabled}, "unknown", facts.ReasonMalformed},
		{"allowlist present is unknown, not blocked", nil, []layer{policy(func(p *claudecode.PluginSettings) { p.StrictKnown = present1 }), enabled}, "unknown", facts.ReasonPluginPolicyUnproven},
		{"blocklist present is unknown, not blocked", nil, []layer{policy(func(p *claudecode.PluginSettings) { p.Blocked = present1 }), enabled}, "unknown", facts.ReasonPluginPolicyUnproven},
		{"no policy key adds no restriction", nil, []layer{policy(func(*claudecode.PluginSettings) {}), enabled}, "yes", ""},
		{"managed force disable", nil, []layer{{s: enabling(present("m", "managed"), map[string]*bool{"tool@market": flag(false)}), managed: true}, enabled}, "no", ""},
		{"unreadable managed tier", nil, []layer{{s: claudecode.Settings{Source: "m", Scope: "managed", State: facts.StateUnknown, Reason: facts.ReasonManagedProfile}, managed: true}, enabled}, "unknown", facts.ReasonManagedProfile},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			rec := installedRecord()
			if tt.rec != nil {
				tt.rec(&rec)
			}
			got := pluginFactsOf(t, recordedHome(rec, market), tt.ls, ctx, nil)["plugin:0:tool@market"]
			if got.Attrs["applies"] != tt.applies || got.Attrs["reason"] != nilIfEmpty(tt.reason) {
				t.Errorf("applies %v (%v), want %s (%s)", got.Attrs["applies"], got.Attrs["reason"], tt.applies, tt.reason)
			}
			if (tt.applies == "unknown") != (got.Evidence.State == facts.EvidenceUnknown) {
				t.Errorf("evidence %s for applies %s", got.Evidence.State, tt.applies)
			}
			if len(got.Evidence.Sources) == 0 || got.Evidence.Sources[0].Source != "ip" {
				t.Errorf("the record must be the first cited source: %+v", got.Evidence.Sources)
			}
		})
	}
}

func nilIfEmpty(r facts.Reason) any {
	if r == "" {
		return nil
	}
	return string(r)
}

func TestFR3B01DeclaredWithoutRecord(t *testing.T) {
	ctx := facts.Context{ID: "c", Session: facts.SessionInteractive}
	ls := []layer{{s: enabling(present("u", "user"), map[string]*bool{"ghost@market": flag(true), "off@market": flag(false)})}}
	h := home(nil)
	h.Plugins.Installed = claudecode.RecordFile{Source: "ip", State: facts.StateNotFound}
	got := pluginFactsOf(t, h, ls, ctx, nil)
	if f := got["declared:ghost@market"]; f.Attrs["applies"] != "unknown" || f.Attrs["reason"] != string(facts.ReasonPluginNotInstalled) || f.Attrs["installed"] != "not-recorded" {
		t.Errorf("enabled without a record is unknown: %+v", f.Attrs)
	}
	if f := got["declared:off@market"]; f.Attrs["applies"] != "no" {
		t.Errorf("disabled without a record is not applied: %+v", f.Attrs)
	}
	h.Plugins = claudecode.PluginInventory{Override: true, Installed: claudecode.RecordFile{Source: "ip", State: facts.StateUnknown, Reason: facts.ReasonPluginCacheOverride}, Known: claudecode.RecordFile{Source: "km", State: facts.StateUnknown, Reason: facts.ReasonPluginCacheOverride}}
	got = pluginFactsOf(t, h, ls, ctx, nil)
	if f := got["declared:ghost@market"]; f.Attrs["reason"] != string(facts.ReasonPluginCacheOverride) || f.Evidence.State != facts.EvidenceUnknown {
		t.Errorf("an override leaves the inventory unknown: %+v", f.Attrs)
	}
	if f := got["marketplace-records"]; f.Attrs["reason"] != string(facts.ReasonPluginCacheOverride) || f.Evidence.State != facts.EvidenceUnknown {
		t.Errorf("an override leaves the marketplace records unknown: %+v", f)
	}
}

func TestFR3B01ProjectScopedRecordsApplyToTheirProject(t *testing.T) {
	rec := installedRecord()
	rec.Scope, rec.Project = "project", "~/p"
	h := recordedHome(rec)
	enabled := []layer{{s: enabling(present("u", "user"), map[string]*bool{"tool@market": flag(true)})}}
	recordedIn := func(ctx facts.Context) bool {
		_, ok := pluginFactsOf(t, h, enabled, ctx, nil)["plugin:0:tool@market"]
		return ok
	}
	if recordedIn(facts.Context{ID: "user"}) || recordedIn(facts.Context{ID: "other", Project: "~/other"}) {
		t.Error("a project record must appear only in its own project's contexts")
	}
	if !recordedIn(facts.Context{ID: "p", Project: "~/p"}) {
		t.Error("a project record must appear in its own project's contexts")
	}
	if f := pluginFactsOf(t, h, enabled, facts.Context{ID: "user"}, nil)["declared:tool@market"]; f.Attrs["applies"] != "unknown" {
		t.Errorf("a plugin enabled where no installation applies is unknown: %+v", f.Attrs)
	}
}

func TestFR3B05PluginFactsKeepDuplicateLabelsApart(t *testing.T) {
	a, b := installedRecord(), installedRecord()
	a.ID, b.ID = "p-"+claudecode.IdentityPlaceholder+"@m", "p-"+claudecode.IdentityPlaceholder+"@m"
	b.Position = 1
	h := recordedHome(a)
	h.Plugins.Plugins = append(h.Plugins.Plugins, b)
	got := newInterpreter("2.1.292").plugins(facts.Context{ID: "c"}, h, []layer{{s: present("u", "user")}}, nil, nil).inventory
	ids, subjects, plugins := map[string]bool{}, map[string]bool{}, 0
	for _, f := range got {
		ids[f.ID], subjects[f.Subject] = true, true
		if f.Kind == facts.KindPlugin {
			plugins++
		}
		if f.Attrs["enabled"] == enabledYes {
			t.Errorf("a withheld id must not be matched: %+v", f.Attrs)
		}
	}
	if plugins != 2 || len(ids) != len(got) || len(subjects) != len(got) {
		t.Errorf("facts %v: records with equal reduced labels must have distinct ids and subjects", got)
	}
	for _, f := range got {
		if strings.Contains(f.ID+f.Subject, "0123") {
			t.Errorf("identity in %s", f.ID)
		}
	}
}

func TestFR3B06ReconcileVersion(t *testing.T) {
	rec := func(mutate func(*claudecode.PluginRecord)) claudecode.PluginRecord {
		r := installedRecord()
		r.Manifest = claudecode.PluginManifest{Source: "mf", State: facts.StateNotFound}
		mutate(&r)
		return r
	}
	market := claudecode.MarketplaceRecord{Name: "market", Kind: "github", EntriesSource: "me", Entries: []claudecode.MarketplaceEntry{{Name: "tool", Version: "2.0.0", Key: "plugins[0]"}}}
	tests := []struct {
		name         string
		rec          claudecode.PluginRecord
		market       claudecode.MarketplaceRecord
		state, ver   string
		reason       facts.Reason
		conflict     bool
		sourceCount  int
		firstSource  string
		unmatchedRef bool
	}{
		{"manifest wins over marketplace entry and record", rec(func(r *claudecode.PluginRecord) {
			r.Manifest.State, r.Manifest.Version, r.Version = facts.StatePresent, "1.0.0", "1.0.0"
		}), market, versionConfigured, "1.0.0", "", true, 3, "manifest", false},
		{"marketplace entry over the record", rec(func(r *claudecode.PluginRecord) { r.Version = "1.0.0" }), market, versionConfigured, "2.0.0", "", true, 2, "marketplace entry", false},
		{"record alone is inferred", rec(func(r *claudecode.PluginRecord) { r.Version = "1.0.0" }), claudecode.MarketplaceRecord{}, versionInferred, "1.0.0", "", false, 1, "installation record", false},
		{"withheld manifest never equals another", rec(func(r *claudecode.PluginRecord) {
			r.Manifest.State, r.Manifest.Version, r.Manifest.VersionWithheld = facts.StatePresent, claudecode.IdentityPlaceholder, true
			r.Version = "1.0.0"
		}), claudecode.MarketplaceRecord{}, versionWithheld, "", facts.ReasonIdentityWithheld, false, 2, "manifest", false},
		{"a commit stands in for a missing version", rec(func(r *claudecode.PluginRecord) { r.SHARecorded = true }), claudecode.MarketplaceRecord{}, versionWithheld, "", facts.ReasonIdentityWithheld, false, 0, "installation record", false},
		{"git source without a version", rec(func(*claudecode.PluginRecord) {}), claudecode.MarketplaceRecord{Name: "market", Kind: "git"}, versionNotComputed, "", facts.ReasonIdentityWithheld, false, 0, "marketplace source", false},
		{"directory source without a version", rec(func(*claudecode.PluginRecord) {}), claudecode.MarketplaceRecord{Name: "market", Kind: "directory"}, versionUnknown, "", facts.ReasonVersionNotRecorded, false, 0, "", false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := reconcileVersion(tt.rec, tt.market, tt.market.Name != "")
			if got.state != tt.state || got.version != tt.ver || got.reason != tt.reason || got.conflict != tt.conflict || len(got.sources) != tt.sourceCount || got.source != tt.firstSource {
				t.Errorf("%+v", got)
			}
			if len(got.refs) == 0 {
				t.Error("a version must cite a source")
			}
		})
	}
}

func TestFR3B07UpdateDecision(t *testing.T) {
	official := claudecode.MarketplaceRecord{Name: "market", Kind: "github", Repo: officialMarketplaceRepo, State: facts.StatePresent, Source: "km", Key: "market"}
	third := claudecode.MarketplaceRecord{Name: "market", Kind: "github", Repo: "o/r", State: facts.StatePresent, Source: "km", Key: "market"}
	on, off := claudecode.Value{State: facts.StatePresent, Bool: true}, claudecode.Value{State: facts.StatePresent}
	with := func(m claudecode.MarketplaceRecord, mutate func(*claudecode.MarketplaceRecord)) claudecode.MarketplaceRecord {
		mutate(&m)
		return m
	}
	user := func(mutate func(*claudecode.Settings)) []layer {
		s := enabling(present("u", "user"), map[string]*bool{"tool@market": flag(true)})
		mutate(&s)
		return []layer{{s: s}}
	}
	none := func(*claudecode.Settings) {}
	tests := []struct {
		name    string
		version string
		market  claudecode.MarketplaceRecord
		ls      []layer
		result  string
		reason  facts.Reason
		basis   string
	}{
		{"official default is on", "2.1.292", official, user(none), "yes", "", "official marketplace default"},
		{"third-party default is off", "2.1.292", third, user(none), "no", "", "third-party marketplace default"},
		{"recorded on beats the third-party default", "2.1.292", with(third, func(m *claudecode.MarketplaceRecord) { m.AutoUpdate = on }), user(none), "yes", "", "marketplace record autoUpdate"},
		{"recorded off beats the official default", "2.1.292", with(official, func(m *claudecode.MarketplaceRecord) { m.AutoUpdate = off }), user(none), "no", "", "marketplace record autoUpdate"},
		{"a disable flag could turn an update off", "2.1.292", official, user(func(s *claudecode.Settings) { s.PluginUpdateFlags = []string{"DISABLE_UPDATES"} }), "unknown", facts.ReasonUpdateUnproven, "update variable DISABLE_UPDATES"},
		{"a disable flag cannot turn an update on", "2.1.292", third, user(func(s *claudecode.Settings) {
			s.PluginUpdateFlags = []string{"CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC"}
		}), "no", "", "third-party marketplace default"},
		{"the force flag is unknown whatever the default", "2.1.292", third, user(func(s *claudecode.Settings) { s.PluginUpdateFlags = []string{"FORCE_AUTOUPDATE_PLUGINS"} }), "unknown", facts.ReasonUpdateUnproven, "update variable FORCE_AUTOUPDATE_PLUGINS"},
		{"a settings declaration with autoUpdate", "2.1.292", official, user(func(s *claudecode.Settings) {
			s.Plugins.MarketplacesState = facts.StatePresent
			s.Plugins.Marketplaces = []claudecode.MarketplaceRecord{{Name: "market", AutoUpdate: off, Key: "extraKnownMarketplaces.market"}}
		}), "unknown", facts.ReasonUpdateUnproven, "settings override of the marketplace record"},
		{"a settings declaration without autoUpdate is not an override", "2.1.292", official, user(func(s *claudecode.Settings) {
			s.Plugins.MarketplacesState = facts.StatePresent
			s.Plugins.Marketplaces = []claudecode.MarketplaceRecord{{Name: "market", AutoUpdate: claudecode.Value{State: facts.StateNotFound}}}
		}), "yes", "", "official marketplace default"},
		{"an exception", "2.1.292", with(official, func(m *claudecode.MarketplaceRecord) { m.Exception = "headers-helper" }), user(none), "unknown", facts.ReasonUpdateUnproven, "headers-helper exception"},
		{"malformed autoUpdate", "2.1.292", with(official, func(m *claudecode.MarketplaceRecord) { m.AutoUpdate = claudecode.Value{State: facts.StateUnknown} }), user(none), "unknown", facts.ReasonMalformed, "marketplace record autoUpdate"},
		{"unknown origin", "2.1.292", with(official, func(m *claudecode.MarketplaceRecord) { m.Kind = "" }), user(none), "unknown", facts.ReasonOriginUnknown, "marketplace record"},
		{"client version unknown", "", official, user(none), "unknown", facts.ReasonVersionUnknown, "client version"},
		{"client older than the range", "2.1.200", official, user(none), "unknown", facts.ReasonVersionOutsideRange, "client version"},
		{"client newer than the range", "2.1.320", official, user(none), "unknown", facts.ReasonVersionOutsideRange, "client version"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			in := newInterpreter(tt.version)
			rec := installedRecord()
			h := recordedHome(rec, tt.market)
			plug := in.plugins(facts.Context{ID: "c", Session: facts.SessionInteractive}, h, tt.ls, nil, nil)
			var update facts.Fact
			for _, f := range plug.inventory {
				if f.Kind == facts.KindPluginUpdate {
					update = f
				}
			}
			if update.Attrs["result"] != tt.result || update.Attrs["basis"] != tt.basis || update.Attrs["reason"] != nilIfEmpty(tt.reason) {
				t.Errorf("result %v basis %q reason %v; want %s %q %s", update.Attrs["result"], update.Attrs["basis"], update.Attrs["reason"], tt.result, tt.basis, tt.reason)
			}
		})
	}
}

func TestReconcileVersionDoesNotResolveUncomparableEvidence(t *testing.T) {
	rec := installedRecord()
	rec.Manifest = claudecode.PluginManifest{Source: "mf", State: facts.StatePresent, Version: "1.0.0"}
	rec.Version, rec.VersionWithheld = claudecode.IdentityPlaceholder, true
	got := reconcileVersion(rec, claudecode.MarketplaceRecord{}, false)
	if got.state != versionConfigured || got.version != "1.0.0" || got.conflict || got.comparable {
		t.Errorf("a withheld record version leaves the comparison unknown: %+v", got)
	}

	rec = installedRecord()
	rec.Version = "0.9.0"
	rec.Manifest = claudecode.PluginManifest{Source: "mf", Key: "plugin.json", State: facts.StateUnknown, Reason: facts.ReasonMalformed}
	if got := reconcileVersion(rec, claudecode.MarketplaceRecord{}, false); got.state != versionUnknown || got.reason != facts.ReasonMalformed || got.version != "" {
		t.Errorf("an unreadable manifest outranks the record: %+v", got)
	}

	rec = installedRecord()
	rec.Version = "0.9.0"
	rec.Manifest = claudecode.PluginManifest{State: facts.StateNotFound}
	market := claudecode.MarketplaceRecord{Name: "market", EntriesState: facts.StateUnknown, EntriesReason: facts.ReasonOverLimit, EntriesSource: "me"}
	if got := reconcileVersion(rec, market, true); got.state != versionUnknown || got.reason != facts.ReasonOverLimit {
		t.Errorf("an unreadable marketplace manifest outranks the record: %+v", got)
	}
}

func TestReconcileVersionMalformedFields(t *testing.T) {
	market := claudecode.MarketplaceRecord{Name: "market", EntriesSource: "me", Entries: []claudecode.MarketplaceEntry{{Name: "tool", Version: "2.0.0", Key: "plugins[0]"}}}
	malformedEntry := claudecode.MarketplaceRecord{Name: "market", EntriesSource: "me", Entries: []claudecode.MarketplaceEntry{{Name: "tool", VersionMalformed: true, Key: "plugins[0]"}}}
	base := func(mutate func(*claudecode.PluginRecord)) claudecode.PluginRecord {
		r := installedRecord()
		r.Manifest = claudecode.PluginManifest{Source: "mf", State: facts.StatePresent}
		mutate(&r)
		return r
	}
	if got := reconcileVersion(base(func(r *claudecode.PluginRecord) { r.Manifest.VersionMalformed, r.Version = true, "0.9" }), market, true); got.state != versionUnknown || got.reason != facts.ReasonMalformed || got.source != "manifest" {
		t.Errorf("a malformed manifest version must not fall back to lower evidence: %+v", got)
	}
	if got := reconcileVersion(base(func(r *claudecode.PluginRecord) { r.Version = "0.9" }), malformedEntry, true); got.state != versionUnknown || got.source != "marketplace entry" {
		t.Errorf("a malformed entry version must not fall back to the record: %+v", got)
	}
	if got := reconcileVersion(base(func(r *claudecode.PluginRecord) { r.VersionMalformed = true }), claudecode.MarketplaceRecord{}, false); got.state != versionUnknown || got.source != "installation record" {
		t.Errorf("a malformed record version alone is unknown: %+v", got)
	}
	if got := reconcileVersion(base(func(r *claudecode.PluginRecord) { r.Manifest.Version, r.VersionMalformed = "1.0.0", true }), claudecode.MarketplaceRecord{}, false); got.state != versionConfigured || got.comparable {
		t.Errorf("a malformed lower source leaves the comparison unknown: %+v", got)
	}
}

func TestWithheldLabelsNeverJoin(t *testing.T) {
	token := claudecode.IdentityPlaceholder
	rec := installedRecord()
	rec.Name, rec.Marketplace, rec.ID = "p-"+token, "m-"+token, "p-"+token+"@m-"+token
	rec.Manifest = claudecode.PluginManifest{State: facts.StateNotFound}
	market := claudecode.MarketplaceRecord{
		Name: "m-" + token, Kind: "github", Repo: "someone/else", State: facts.StatePresent,
		Entries: []claudecode.MarketplaceEntry{{Name: "p-" + token, Version: "9.9.9"}},
	}
	h := recordedHome(rec, market)
	in := newInterpreter("2.1.292")
	ctx := facts.Context{ID: "c", Session: facts.SessionInteractive}
	plug := in.plugins(ctx, h, []layer{{s: present("u", "user")}}, nil, nil)
	for _, f := range plug.inventory {
		switch f.Kind {
		case facts.KindPlugin:
			if f.Attrs["origin"] != "unknown" {
				t.Errorf("a withheld marketplace name must not give the plugin an origin: %v", f.Attrs["origin"])
			}
		case facts.KindComponentVersion:
			if f.Attrs["component"] == "plugin" && (f.Attrs["version"] == "9.9.9" || f.Attrs["comparable"] != false) {
				t.Errorf("a withheld label must not join the marketplace entry: %+v", f.Attrs)
			}
		}
	}
	// A declaration that shares the withheld label is not hidden by the record that has it.
	ls := []layer{{s: enabling(present("u", "user"), map[string]*bool{rec.ID: flag(true)})}}
	found := false
	for _, f := range in.plugins(ctx, h, ls, nil, nil).inventory {
		found = found || f.Kind == facts.KindPlugin && f.Attrs["declared"] == true
	}
	if !found {
		t.Error("a withheld id must not suppress a declared plugin")
	}
}

// TestFR511PluginIdentityState checks the plugin version record: its state follows the record's
// table entry, a record that never reached its installation is unknown, and the other version
// records of the plugin have none.
func TestFR511PluginIdentityState(t *testing.T) {
	rec := installedRecord()
	rec.Components = []claudecode.PluginComponent{{Kind: "skill", Name: "review", State: facts.StatePresent}}
	h := recordedHome(rec, claudecode.MarketplaceRecord{Name: "market", State: facts.StatePresent})
	user := []layer{{s: present("u", "user")}}

	run := func(handle claudecode.IdentityRef, table ...facts.Identity) (map[string]facts.Fact, interpreter) {
		in := newInterpreter("2.1.292")
		in.table = claudecode.Collected{Identities: table}
		r := h
		r.Plugins.Plugins = []claudecode.PluginRecord{rec}
		r.Plugins.Plugins[0].Identity = handle
		out := map[string]facts.Fact{}
		for _, f := range in.plugins(facts.Context{ID: "c"}, r, user, nil, nil).inventory {
			if f.Kind == facts.KindComponentVersion {
				out[f.Attrs["component"].(string)+":"+f.Attrs["name"].(string)] = f
			}
		}
		return out, in
	}

	seen, in := run(1, facts.NewIdentity(facts.ContentIdentityObserved, "", "PLUGINHASH0123456789", "COMMIT0123456789"))
	plugin := seen["plugin:tool"]
	if plugin.Attrs["contentIdentity"] != "observed" || plugin.Attrs["contentIdentityReason"] != nil {
		t.Errorf("plugin identity = %v %v", plugin.Attrs["contentIdentity"], plugin.Attrs["contentIdentityReason"])
	}
	if id, ok := in.found[plugin.ID]; !ok || id.State() != facts.ContentIdentityObserved || id.InstallCommit() != "COMMIT0123456789" {
		t.Errorf("the plugin identity was not kept: %v", in.found)
	}
	component := seen["skill:review"]
	if component.Attrs["contentIdentity"] != "none" {
		t.Errorf("a declared component has no identity of its own, got %v", component.Attrs["contentIdentity"])
	}
	if _, kept := in.found[component.ID]; kept || len(in.found) != 1 {
		t.Errorf("only the plugin's identity is kept: %v", in.found)
	}
	for _, f := range seen {
		if strings.Contains(fmt.Sprintf("%+v", f), "PLUGINHASH") || strings.Contains(fmt.Sprintf("%+v", f), "COMMIT0123") {
			t.Errorf("a digest reached %s", f.Subject)
		}
	}

	unknown, in := run(1, facts.NewIdentity(facts.ContentIdentityUnknown, facts.IdentityReasonMember, "", ""))
	if f := unknown["plugin:tool"]; f.Attrs["contentIdentity"] != "unknown" || f.Attrs["contentIdentityReason"] != "member-unknown" {
		t.Errorf("unknown aggregate = %v %v", f.Attrs["contentIdentity"], f.Attrs["contentIdentityReason"])
	}
	if id := in.found[unknown["plugin:tool"].ID]; id.State() != facts.ContentIdentityUnknown {
		t.Errorf("the unknown identity was not kept: %v", id.State())
	}

	unreached, _ := run(0)
	if f := unreached["plugin:tool"]; f.Attrs["contentIdentity"] != "unknown" || f.Attrs["contentIdentityReason"] != "file-not-read" {
		t.Errorf("record without a handle = %v %v", f.Attrs["contentIdentity"], f.Attrs["contentIdentityReason"])
	}
}

package drift

import (
	"slices"
	"testing"

	"github.com/volodymyrdovhan/abri/internal/facts"
)

func observed(hash, commit string) facts.Identity {
	return facts.NewIdentity(facts.ContentIdentityObserved, "", hash, commit)
}

func withIdentities(s Side, scheme int, names string, ids map[string]facts.Identity) Side {
	s.Identities, s.Scheme, s.NameList = ids, scheme, names
	return s
}

func TestIdentityComparison(t *testing.T) {
	const id = "fact"
	none := facts.NewIdentity(facts.ContentIdentityNone, "", "", "")
	unknown := facts.NewIdentity(facts.ContentIdentityUnknown, facts.IdentityReasonMember, "", "")
	tests := []struct {
		name         string
		a, b         map[string]facts.Identity
		aScheme      int
		bScheme      int
		aNames       string
		bNames       string
		wantChanged  bool
		wantNotCompd []facts.NotComparedReason
	}{
		{name: "nothing observed", a: map[string]facts.Identity{id: none}, b: map[string]facts.Identity{id: none}},
		{
			name: "unknown on both sides", a: map[string]facts.Identity{id: unknown}, b: map[string]facts.Identity{id: unknown},
			wantNotCompd: []facts.NotComparedReason{facts.NotComparedIdentityUnavailable},
		},
		{
			name: "unknown against none", a: map[string]facts.Identity{id: unknown}, b: map[string]facts.Identity{id: none},
			wantNotCompd: []facts.NotComparedReason{facts.NotComparedIdentityUnavailable},
		},
		{name: "no entries", a: map[string]facts.Identity{}, b: map[string]facts.Identity{}},
		{name: "same hash", a: map[string]facts.Identity{id: observed("h1", "")}, b: map[string]facts.Identity{id: observed("h1", "")}},
		{name: "different hash", a: map[string]facts.Identity{id: observed("h1", "")}, b: map[string]facts.Identity{id: observed("h2", "")}, wantChanged: true},
		{name: "different commit only", a: map[string]facts.Identity{id: observed("h1", "c1")}, b: map[string]facts.Identity{id: observed("h1", "c2")}, wantChanged: true},
		{name: "same commit and hash", a: map[string]facts.Identity{id: observed("h1", "c1")}, b: map[string]facts.Identity{id: observed("h1", "c1")}},
		{
			name: "commit on one side only", a: map[string]facts.Identity{id: observed("h1", "")}, b: map[string]facts.Identity{id: observed("h1", "c1")},
			wantNotCompd: []facts.NotComparedReason{facts.NotComparedIdentityUnavailable},
		},
		{
			name: "hash changed and commit unavailable", a: map[string]facts.Identity{id: observed("h1", "")}, b: map[string]facts.Identity{id: observed("h2", "c1")},
			wantChanged: true, wantNotCompd: []facts.NotComparedReason{facts.NotComparedIdentityUnavailable},
		},
		{
			name: "observed becomes unknown", a: map[string]facts.Identity{id: observed("h1", "")}, b: map[string]facts.Identity{id: unknown},
			wantNotCompd: []facts.NotComparedReason{facts.NotComparedIdentityUnavailable},
		},
		{
			name: "unknown becomes observed", a: map[string]facts.Identity{id: unknown}, b: map[string]facts.Identity{id: observed("h1", "")},
			wantNotCompd: []facts.NotComparedReason{facts.NotComparedIdentityUnavailable},
		},
		{
			name: "none becomes observed", a: map[string]facts.Identity{id: none}, b: map[string]facts.Identity{id: observed("h1", "")},
			wantNotCompd: []facts.NotComparedReason{facts.NotComparedIdentityUnavailable},
		},
		{
			name: "missing on one side", a: map[string]facts.Identity{}, b: map[string]facts.Identity{id: observed("h1", "")},
			wantNotCompd: []facts.NotComparedReason{facts.NotComparedIdentityUnavailable},
		},
		{
			name: "scheme changed", a: map[string]facts.Identity{id: observed("h1", "")}, b: map[string]facts.Identity{id: observed("h2", "")},
			aScheme: 1, bScheme: 2, wantNotCompd: []facts.NotComparedReason{facts.NotComparedSchemeChanged},
		},
		{
			name: "names changed", a: map[string]facts.Identity{id: observed("h1", "")}, b: map[string]facts.Identity{id: observed("h2", "")},
			aNames: "n1", bNames: "n2", wantNotCompd: []facts.NotComparedReason{facts.NotComparedNamesChanged},
		},
		{
			name: "scheme change on a kind with no identity", a: map[string]facts.Identity{id: none}, b: map[string]facts.Identity{id: none},
			aScheme: 1, bScheme: 2,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if tt.aScheme == 0 && tt.bScheme == 0 {
				tt.aScheme, tt.bScheme = 1, 1
			}
			if tt.aNames == "" && tt.bNames == "" {
				tt.aNames, tt.bNames = "n", "n"
			}
			from := withIdentities(mkSide(), tt.aScheme, tt.aNames, tt.a)
			to := withIdentities(mkSide(), tt.bScheme, tt.bNames, tt.b)
			got := compareIdentity(id, from, to, facts.Fact{}, facts.Fact{})
			if got.changed != tt.wantChanged || !slices.Equal(got.notCompared, tt.wantNotCompd) {
				t.Errorf("result = %+v, want changed %v not compared %v", got, tt.wantChanged, tt.wantNotCompd)
			}
		})
	}
}

// pluginFact is a plugin version record; its identity is keyed by its fact id.
func pluginFact(version string) facts.Fact {
	return mkFact(facts.KindComponentVersion, "plugin", map[string]any{"version": version, "state": "configured", "contentIdentity": "observed"})
}

func TestIdentityChangeGivesSameVersionNewContent(t *testing.T) {
	f := pluginFact("1.2.0")
	from := withIdentities(mkSide(f), 1, "n", map[string]facts.Identity{f.ID: observed("h1", "c1")})
	to := withIdentities(mkSide(f), 1, "n", map[string]facts.Identity{f.ID: observed("h2", "c1")})
	c := only(t, Compare(from, to, testTable()))
	if !c.ContentChanged || c.Direction != facts.DirectionUnknown || c.DirectionReason != facts.ExplainContent ||
		c.Version == nil || c.Version.Class != facts.VersionClassSameVersionNew || c.Version.From != "1.2.0" || c.Version.To != "1.2.0" {
		t.Errorf("content change = %+v", c)
	}
	// An install commit alone gives the same class even when the aggregate is unchanged.
	from = withIdentities(mkSide(f), 1, "n", map[string]facts.Identity{f.ID: observed("h1", "c1")})
	to = withIdentities(mkSide(f), 1, "n", map[string]facts.Identity{f.ID: observed("h1", "c2")})
	c = only(t, Compare(from, to, testTable()))
	if !c.ContentChanged || c.Version == nil || c.Version.Class != facts.VersionClassSameVersionNew {
		t.Errorf("install commit change = %+v", c)
	}
}

func TestContentChangeOfAFileHasNoVersion(t *testing.T) {
	f := mkFact(facts.KindInstruction, "CLAUDE.md", map[string]any{"kind": "memory", "contentIdentity": "observed"})
	from := withIdentities(mkSide(f), 1, "n", map[string]facts.Identity{f.ID: observed("h1", "")})
	to := withIdentities(mkSide(f), 1, "n", map[string]facts.Identity{f.ID: observed("h2", "")})
	c := only(t, Compare(from, to, testTable()))
	if !c.ContentChanged || c.Version != nil || c.Direction != facts.DirectionUnknown || len(c.Attributes) != 0 {
		t.Errorf("file content change = %+v", c)
	}
}

func TestSchemeChangeStillReportsVersionChange(t *testing.T) {
	a, b := pluginFact("1.2.0"), pluginFact("1.3.0")
	from := withIdentities(mkSide(a), 1, "n", map[string]facts.Identity{a.ID: observed("h1", "")})
	to := withIdentities(mkSide(b), 2, "n", map[string]facts.Identity{a.ID: observed("h2", "")})
	r := Compare(from, to, testTable())
	c := only(t, r)
	if c.ContentChanged || c.Version == nil || c.Version.Class != facts.VersionClassUpgraded {
		t.Errorf("version change with a scheme change = %+v", c)
	}
	if len(r.NotCompared) != 1 || r.NotCompared[0].Reason != facts.NotComparedSchemeChanged || r.NotCompared[0].FactID != a.ID {
		t.Errorf("not compared = %+v", r.NotCompared)
	}
}

func TestNotComparedIsNeverAChange(t *testing.T) {
	f := pluginFact("1.2.0")
	from := withIdentities(mkSide(f), 1, "n", map[string]facts.Identity{f.ID: observed("h1", "")})
	to := withIdentities(mkSide(f), 1, "other", map[string]facts.Identity{f.ID: observed("h2", "")})
	r := Compare(from, to, testTable())
	if len(r.Changes) != 0 || len(r.NotCompared) != 1 || r.NotCompared[0].Reason != facts.NotComparedNamesChanged {
		t.Errorf("report = %+v", r)
	}
}

// TestIdentityMissingFromBothMapsButClaimed: a fact whose own entry says its identity is observed
// or unknown is not silently skipped when the snapshots hold no identity for it.
func TestIdentityMissingFromBothMapsButClaimed(t *testing.T) {
	side := withIdentities(Side{}, 1, "n", map[string]facts.Identity{})
	claimed := func(state string) facts.Fact { return facts.Fact{Attrs: map[string]any{"contentIdentity": state}} }
	for state, want := range map[string]bool{"observed": true, "unknown": true, "none": false, "": false} {
		got := compareIdentity("f", side, side, claimed(state), claimed(state))
		if (len(got.notCompared) == 1 && got.notCompared[0] == facts.NotComparedIdentityUnavailable) != want {
			t.Errorf("contentIdentity %q: %+v, want unavailable %v", state, got, want)
		}
	}
}

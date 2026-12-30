package drift

import (
	"testing"

	"github.com/volodymyrdovhan/abri/internal/facts"
)

func TestVersionParse(t *testing.T) {
	good := []string{"1", "1.2", "1.2.3", "1.2.3.4", "0.0.0", "1.2.3-rc.1", "1.2.3-alpha+build.5", "1.2.3+a", "2.1.292"}
	for _, s := range good {
		if _, ok := parse(s); !ok {
			t.Errorf("%q must parse", s)
		}
	}
	bad := []string{"", "v1.2.3", "1.2.", ".1", "1..2", "latest", "1.2.3-", "1.02.3-x", "1.2.3-01", "99999999999999999999.1", "abc1234", "1.0.0-99999999999999999999"}
	for _, s := range bad {
		if _, ok := parse(s); ok {
			t.Errorf("%q must not parse", s)
		}
	}
}

func TestVersionCompare(t *testing.T) {
	tests := []struct {
		a, b string
		want int
	}{
		{"1.2.3", "1.2.4", -1},
		{"1.10.0", "1.9.0", 1},
		{"2", "2.0.0", 0},
		{"1.2", "1.2.0", 0},
		{"1.2.3+a", "1.2.3+b", 0},
		{"1.2.3-rc.1", "1.2.3", -1},
		{"1.2.3", "1.2.3-rc.1", 1},
		{"1.2.3-alpha", "1.2.3-beta", -1},
		{"1.2.3-rc.2", "1.2.3-rc.10", -1},
		{"1.2.3-rc.1", "1.2.3-rc.1.1", -1},
		{"1.2.3-1", "1.2.3-a", -1},
		{"1.2.3.4", "1.2.3", 1},
		{"1.2.3-rc.1", "1.2.3.0", -1},
	}
	for _, tt := range tests {
		a, _ := parse(tt.a)
		b, _ := parse(tt.b)
		if got := compare(a, b); got != tt.want {
			t.Errorf("compare(%s, %s) = %d, want %d", tt.a, tt.b, got, tt.want)
		}
		if got := compare(b, a); got != -tt.want {
			t.Errorf("compare(%s, %s) = %d, want %d", tt.b, tt.a, got, -tt.want)
		}
	}
}

func componentFact(version, state string) facts.Fact {
	return mkFact(facts.KindComponentVersion, "plugin", map[string]any{"version": version, "state": state})
}

func ecosystemFact(ecosystem, reference string) facts.Fact {
	return mkFact(facts.KindComponentVersion, "plugin", map[string]any{"component": "mcp-server", "version": reference, "state": "configured", "ecosystem": ecosystem})
}

func agent(version string) facts.Fact {
	return mkFact(facts.KindAgentVersion, "claude-code", map[string]any{"version": version})
}

func TestVersionClasses(t *testing.T) {
	tests := []struct {
		name     string
		from, to facts.Fact
		class    facts.VersionClass
		reason   string
		nilClass bool
	}{
		{"plugin upgraded", componentFact("1.2.0", "configured"), componentFact("1.3.0", "configured"), facts.VersionClassUpgraded, "", false},
		{"plugin downgraded", componentFact("1.3.0", "inferred"), componentFact("1.2.0", "inferred"), facts.VersionClassDowngraded, "", false},
		{"agent upgraded", agent("2.1.292"), agent("2.1.300"), facts.VersionClassUpgraded, "", false},
		{"agent downgraded", agent("2.1.300"), agent("2.1.292"), facts.VersionClassDowngraded, "", false},
		{"not comparable", componentFact("nightly", "configured"), componentFact("1.2.0", "configured"), facts.VersionClassChangedOrderUnknown, facts.VersionReasonNotComparable, false},
		{"build metadata only", componentFact("1.2.3+a", "configured"), componentFact("1.2.3+b", "configured"), facts.VersionClassChangedOrderUnknown, facts.VersionReasonEqualPrecedence, false},
		{"trailing zero", componentFact("1.2", "configured"), componentFact("1.2.0", "configured"), facts.VersionClassChangedOrderUnknown, facts.VersionReasonEqualPrecedence, false},
		{"plugin became unknown", componentFact("1.2.0", "configured"), componentFact("", "unknown"), facts.VersionClassBecameUnknown, "", false},
		{"plugin became known", componentFact("", "unknown"), componentFact("1.2.0", "inferred"), facts.VersionClassBecameKnown, "", false},
		{"agent became unknown", agent("2.1.292"), agent("unknown"), facts.VersionClassBecameUnknown, "", false},
		{"agent became known", agent("unknown"), agent("2.1.292"), facts.VersionClassBecameKnown, "", false},
		{"withheld becomes known", componentFact("", "withheld"), componentFact("1.0.0", "configured"), facts.VersionClassBecameKnown, "", false},
		{"known becomes withheld", componentFact("1.0.0", "configured"), componentFact("", "withheld"), facts.VersionClassBecameUnknown, "", false},
		{"placeholder in the version is not known", componentFact("1.0.0", "configured"), componentFact("1.0.0-<identity>", "configured"), facts.VersionClassBecameUnknown, "", false},
		{"another ecosystem", ecosystemFact("npm", "tool@1.2.3"), ecosystemFact("python", "tool@2.0.0"), facts.VersionClassChangedOrderUnknown, facts.VersionReasonNotComparable, false},
		{"another ecosystem, same reference", ecosystemFact("npm", "tool@1.2.3"), ecosystemFact("python", "tool@1.2.3"), facts.VersionClassChangedOrderUnknown, facts.VersionReasonNotComparable, false},
		{"same version", componentFact("1.2.0", "configured"), componentFact("1.2.0", "configured"), "", "", true},
		{"both withheld", componentFact("", "withheld"), componentFact("", "withheld"), "", "", true},
		{"both unknown", componentFact("", "unknown"), componentFact("", "unknown"), "", "", true},
		{"both not computed", componentFact("", "not-computed"), componentFact("", "not-computed"), "", "", true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := classify(tt.from, tt.to)
			if tt.nilClass {
				if got != nil {
					t.Fatalf("class = %+v, want none", got)
				}
				return
			}
			if got == nil || got.Class != tt.class || got.Reason != tt.reason {
				t.Fatalf("class = %+v, want %s (%q)", got, tt.class, tt.reason)
			}
		})
	}
}

func TestVersionChangeOnFacts(t *testing.T) {
	from := mkSide(componentFact("1.2.0", "configured"), agent("2.1.292"))
	to := mkSide(componentFact("1.3.0", "configured"), agent("2.1.300"))
	r := Compare(from, to, testTable())
	if len(r.Changes) != 2 {
		t.Fatalf("changes = %+v", r.Changes)
	}
	for _, c := range r.Changes {
		if c.Direction != facts.DirectionUnknown || c.DirectionReason != facts.ExplainVersion || c.Version == nil || c.Version.Class != facts.VersionClassUpgraded {
			t.Errorf("version change = %+v", c)
		}
		if len(c.Attributes) != 0 {
			t.Errorf("the version is reported through its class, not as an attribute: %+v", c.Attributes)
		}
	}
}

func TestEqualPrecedenceOnFacts(t *testing.T) {
	r := Compare(mkSide(componentFact("1.2", "configured")), mkSide(componentFact("1.2.0", "configured")), testTable())
	c := only(t, r)
	if c.Version == nil || c.Version.Class != facts.VersionClassChangedOrderUnknown || c.Version.Reason != facts.VersionReasonEqualPrecedence {
		t.Errorf("equal precedence = %+v", c.Version)
	}
}

// TestPipReferenceIsOrdered: a pip style pin is split at "==".
func TestPipReferenceIsOrdered(t *testing.T) {
	c := only(t, Compare(mkSide(ecosystemFact("python", "tool==1.2.3")), mkSide(ecosystemFact("python", "tool==1.10.0")), testTable()))
	if c.Version == nil || c.Version.Class != facts.VersionClassUpgraded {
		t.Errorf("version change = %+v", c.Version)
	}
}

// TestServerVersionIsAPackageReference: an MCP server's version is the package reference in its
// launch command, so two references are ordered by their versions when the package is the same and
// are not comparable when it is not (spec FR-509).
func TestServerVersionIsAPackageReference(t *testing.T) {
	server := func(ref string) Side {
		return mkSide(ecosystemFact("npm", ref))
	}
	for _, tt := range []struct {
		from, to string
		class    facts.VersionClass
		reason   string
	}{
		{"tool@1.2.3", "tool@1.3.0", facts.VersionClassUpgraded, ""},
		{"@acme/tool@1.3.0", "@acme/tool@1.2.3", facts.VersionClassDowngraded, ""},
		{"tool@1.2.3", "other@1.2.4", facts.VersionClassChangedOrderUnknown, facts.VersionReasonNotComparable},
		{"@acme/tool@1.2.3", "@acme/tool@latest", facts.VersionClassChangedOrderUnknown, facts.VersionReasonNotComparable},
		{"@acme/tool@1.2.3+a", "@acme/tool@1.2.3+b", facts.VersionClassChangedOrderUnknown, facts.VersionReasonEqualPrecedence},
		{"tool", "tool@1.0.0", facts.VersionClassChangedOrderUnknown, facts.VersionReasonNotComparable},
	} {
		c := only(t, Compare(server(tt.from), server(tt.to), testTable()))
		if c.Version == nil || c.Version.Class != tt.class || c.Version.Reason != tt.reason {
			t.Errorf("%s to %s = %+v, want %s (%q)", tt.from, tt.to, c.Version, tt.class, tt.reason)
		}
	}
}

package drift

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/volodymyrdovhan/abri/internal/facts"
)

func fact(kind, subject string, attrs map[string]any) facts.Fact {
	return facts.NewFact(kind, "c", subject, attrs, facts.Evidence{State: facts.EvidenceConfigured})
}

// serverSide is one server as a scan records it: the server, its package runner and its version.
// An older scan has no ecosystem on the version record.
func serverSide(launcher, reference, ecosystem, command string) Side {
	version := map[string]any{"component": "mcp-server", "version": reference, "state": "configured", "of": "s"}
	if ecosystem != "" {
		version["ecosystem"] = ecosystem
	}
	return mkSide(
		fact(facts.KindMCPServer, "s", map[string]any{"name": "s", "command": command, "launcher": launcher, "package": reference}),
		fact(facts.KindPackageRunner, "s", map[string]any{"launcher": launcher, "package": reference}),
		fact(facts.KindComponentVersion, "version:server:s", version),
	)
}

// TestOlderSnapshotValuesStayOut: what an older Abri kept in a snapshot does not reach a change
// report, whether it is the earlier or the later side.
func TestOlderSnapshotValuesStayOut(t *testing.T) {
	hook := func(command string) []facts.Fact {
		return []facts.Fact{
			fact(facts.KindHook, "h", map[string]any{"name": "h", "command": command}),
			fact(facts.KindExtensionCapability, "hook:h:runs-command", map[string]any{"extensionKind": "hook", "extension": "Stop " + command + " (~/hooks.json)"}),
		}
	}
	finding := func(subject, label string) facts.Finding {
		return facts.Finding{
			ID: subject, Context: "c", Rule: facts.RuleRef{ID: "R"}, Subjects: []string{subject},
			Items: []facts.FindingItem{{ID: subject, Subject: subject, Label: label}},
		}
	}
	old := serverSide("uvx", "/private/CANARY/tool@1.2.3", "", "/Users/CANARY")
	old.Scan.Facts = append(old.Scan.Facts, hook("/private/CANARY/run.sh")...)
	old.Scan.Findings = []facts.Finding{
		finding("s", "/private/CANARY/tool@1.2.3"), finding("h", "h /private/CANARY/run.sh"),
		finding("hook:h:runs-command", "Stop /private/CANARY/run.sh (~/hooks.json): runs a command"),
	}
	now := serverSide("uvx", "unknown", "", "server")
	now.Scan.Facts = append(now.Scan.Facts, hook("run.sh")...)
	for name, r := range map[string]facts.ChangeReport{
		"older first": Compare(old, now, testTable()), "older last": Compare(now, old, testTable()),
	} {
		data, err := json.Marshal(r)
		if err != nil {
			t.Fatal(err)
		}
		if strings.Contains(string(data), "CANARY") {
			t.Errorf("%s: %s", name, data)
		}
	}
	if got := old.Scan.Facts[0].Attrs["command"]; got != "/Users/CANARY" {
		t.Errorf("the compared scan was changed: %v", got)
	}
}

// TestOlderVersionRecords: the ecosystem of an older record comes from its server, and without one
// the order is unknown.
func TestOlderVersionRecords(t *testing.T) {
	version := func(r facts.ChangeReport) *facts.VersionChange {
		t.Helper()
		for _, c := range r.Changes {
			if c.Kind == facts.KindComponentVersion {
				return c.Version
			}
		}
		t.Fatalf("no version change in %+v", r.Changes)
		return nil
	}
	for _, tt := range []struct {
		name     string
		from, to Side
		class    facts.VersionClass
	}{
		{"npm then python", serverSide("npx", "tool@1.0.0", "", "npx"), serverSide("uvx", "tool@2.0.0", "python", "uvx"), facts.VersionClassChangedOrderUnknown},
		{"npm then npm", serverSide("npx", "tool@1.0.0", "", "npx"), serverSide("npx", "tool@2.0.0", "npm", "npx"), facts.VersionClassUpgraded},
		{"go upgraded", serverSide("go run", "example.org/tool@v1.2.3", "go", "go"), serverSide("go run", "example.org/tool@v1.3.0", "go", "go"), facts.VersionClassUpgraded},
		{"go downgraded", serverSide("go run", "example.org/tool@v1.3.0", "", "go"), serverSide("go run", "example.org/tool@v1.2.3", "go", "go"), facts.VersionClassDowngraded},
	} {
		if got := version(Compare(tt.from, tt.to, testTable())); got == nil || got.Class != tt.class {
			t.Errorf("%s: %+v, want %s", tt.name, got, tt.class)
		}
	}
	bare := func(ref, ecosystem string) Side {
		f := componentFact(ref, "configured")
		f.Attrs["component"], f.Attrs["ecosystem"] = "mcp-server", ecosystem
		return mkSide(f)
	}
	if got := version(Compare(bare("tool@1.0.0", ""), bare("tool@2.0.0", "python"), testTable())); got.Class == facts.VersionClassUpgraded {
		t.Errorf("a record with no ecosystem and no server was ordered: %+v", got)
	}
}

// TestOlderCommandChanges: a changed program stays in the report when the earlier scan kept its
// folders, by name where that is safe and else as unknown.
func TestOlderCommandChanges(t *testing.T) {
	side := func(command string) Side {
		return mkSide(fact(facts.KindHook, "h", map[string]any{"name": "h", "command": command}))
	}
	for _, tt := range []struct{ from, to, before, after string }{
		{"/usr/local/bin/safe-tool", "different-tool", "safe-tool", "different-tool"},
		{"/private/CANARY", "different-tool", "<unknown>", "different-tool"},
		{"/private/CANARY", "<unknown>", "<unknown>", "<unknown>"},
		{"different-tool", "/private/CANARY", "different-tool", "<unknown>"},
		{"/usr/local/bin/safe-tool", "safe-tool", "", ""},
		{"/private/CANARY/safe-tool", "safe-tool", "", ""},
		{"/private/CANARY", "/private/CANARY", "", ""},
	} {
		r := Compare(side(tt.from), side(tt.to), testTable())
		var before, after string
		for _, c := range r.Changes {
			for _, a := range c.Attributes {
				if a.Name == "command" {
					before, after = a.Before, a.After
				}
			}
		}
		if before != tt.before || after != tt.after {
			t.Errorf("%s to %s: %q to %q, want %q to %q", tt.from, tt.to, before, after, tt.before, tt.after)
		}
		if data, err := json.Marshal(r); err != nil || strings.Contains(string(data), "private") {
			t.Errorf("%s to %s: %v %s", tt.from, tt.to, err, data)
		}
	}
}

// TestOlderAssignmentsAndMarks: an assignment an older Abri kept gives no program name, and a value
// of a configuration cannot pose as a withheld one.
func TestOlderAssignmentsAndMarks(t *testing.T) {
	side := func(command, other string) Side {
		return mkSide(fact(facts.KindHook, "h", map[string]any{"name": "h", "command": command, "matcher": other}))
	}
	data, err := json.Marshal(Compare(side("CONFIG=/private/CANARY.py", "a"), side("runner", "a"), testTable()))
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(data), "CANARY") {
		t.Errorf("an assignment is shown: %s", data)
	}
	r := Compare(side("run", "\x00a"), side("run", "\x00b"), testTable())
	if len(r.Changes) != 1 {
		t.Errorf("a change of a value starting with NUL is lost: %+v", r.Changes)
	}
}

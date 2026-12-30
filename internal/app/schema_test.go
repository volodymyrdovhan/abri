package app_test

import (
	"bytes"
	"encoding/json"
	"os"
	"slices"
	"testing"
	"time"

	"github.com/santhosh-tekuri/jsonschema/v6"

	"github.com/volodymyrdovhan/abri/internal/facts"
)

// TestScanMatchesSchema validates every fixture scan, as JSON, against the published scan schema
// (SC-011, epic FR-017 ahead of the JSON output of phase 4).
func TestScanMatchesSchema(t *testing.T) {
	schema, err := jsonschema.NewCompiler().Compile("../../schema/scan-2.schema.json")
	if err != nil {
		t.Fatal(err)
	}
	// The scans come from the cache that the report tests share, so the fixtures are scanned once.
	for _, r := range renderedFixtures(t) {
		name := r.name
		data, err := json.Marshal(r.scan)
		if err != nil {
			t.Fatal(err)
		}
		inst, err := jsonschema.UnmarshalJSON(bytes.NewReader(data))
		if err != nil {
			t.Fatal(err)
		}
		if err := schema.Validate(inst); err != nil {
			t.Errorf("%s: the scan does not match the scan schema: %v", name, err)
		}
	}
}

func TestExtensionFactsCarrySources(t *testing.T) {
	for _, name := range []string{"canary-3a-config", "canary-3a-state", "canary-3a-project", "canary-3a-managed", "mcp-managed-mdm-unknown"} {
		scan := runFixture(t, name).scan
		sources := map[string]bool{}
		for _, s := range scan.Sources {
			sources[s.ID] = true
		}
		for _, f := range scan.Facts {
			if f.Kind != facts.KindMCPServer && f.Kind != facts.KindHook && f.Kind != facts.KindExtensionRoute && f.Kind != facts.KindExfilPath && f.Kind != facts.KindPackageRunner && f.Kind != facts.KindRepositoryEntry {
				continue
			}
			if len(f.Evidence.Sources) == 0 {
				t.Errorf("%s: %s has no source", name, f.Kind)
			}
			for _, ref := range f.Evidence.Sources {
				if !sources[ref.Source] || ref.Key == "" {
					t.Errorf("%s: %s has invalid source %+v", name, f.Kind, ref)
				}
			}
		}
	}
}

// schemaFactEnum returns the enum at the given path of properties in the scan schema's fact definition.
func schemaFactEnum(t *testing.T, path ...string) []string {
	t.Helper()
	data, err := os.ReadFile("../../schema/scan-2.schema.json")
	if err != nil {
		t.Fatal(err)
	}
	var node any
	if err := json.Unmarshal(data, &node); err != nil {
		t.Fatal(err)
	}
	for _, key := range append([]string{"$defs", "fact", "properties"}, path...) {
		m, ok := node.(map[string]any)
		if !ok || m[key] == nil {
			t.Fatalf("the schema has no %q on the way to %v", key, path)
		}
		node = m[key]
	}
	var out []string
	for _, v := range node.(map[string]any)["enum"].([]any) {
		out = append(out, v.(string))
	}
	return out
}

// TestFR403KindAndScopeEnums fails, naming the value, when the code defines or emits a fact kind or
// scope that the schema's enums leave out (spec FR-403, SC-401).
func TestFR403KindAndScopeEnums(t *testing.T) {
	kinds := schemaFactEnum(t, "kind")
	scopes := schemaFactEnum(t, "attrs", "properties", "scope")
	for _, k := range facts.Kinds() {
		if !slices.Contains(kinds, k) {
			t.Errorf("fact kind %q is missing from the schema", k)
		}
	}
	for _, k := range kinds {
		if !slices.Contains(facts.Kinds(), k) {
			t.Errorf("schema kind %q is not in facts.Kinds", k)
		}
	}
	for _, sc := range facts.Scopes() {
		if !slices.Contains(scopes, sc) {
			t.Errorf("scope %q is missing from the schema", sc)
		}
	}
	for _, r := range renderedFixtures(t) {
		name := r.name
		for _, f := range r.scan.Facts {
			if !slices.Contains(kinds, f.Kind) {
				t.Errorf("%s: emitted kind %q is missing from the schema", name, f.Kind)
			}
			if sc, ok := f.Attrs["scope"].(string); ok && !slices.Contains(scopes, sc) {
				t.Errorf("%s: emitted scope %q is missing from the schema", name, sc)
			}
		}
	}
}

// TestFR403ComponentVersionShapes validates the version facts of plugins, marketplaces, declared
// components and MCP servers against the closed definition, and shows that a content hash or an
// install commit is refused (spec FR-403, FR-411).
func TestFR403ComponentVersionShapes(t *testing.T) {
	schema, err := jsonschema.NewCompiler().Compile("../../schema/scan-2.schema.json")
	if err != nil {
		t.Fatal(err)
	}
	validate := func(scan facts.Scan) error {
		data, err := json.Marshal(scan)
		if err != nil {
			t.Fatal(err)
		}
		inst, err := jsonschema.UnmarshalJSON(bytes.NewReader(data))
		if err != nil {
			t.Fatal(err)
		}
		return schema.Validate(inst)
	}
	seen := map[string]bool{}
	var sample facts.Scan
	// Plugins, marketplaces, declared components and a plugin's MCP server.
	for _, name := range []string{"plugin-inventory-kinds", "plugin-version-sha-withheld", "plugin-version-unknown-local", "plugin-inventory-user", "mcp-managed-version-boundary"} {
		scan := runFixture(t, name).scan
		for _, f := range scan.Facts {
			if f.Kind != facts.KindComponentVersion {
				continue
			}
			component, _ := f.Attrs["component"].(string)
			if !seen[component] {
				seen[component] = true
				if sample.Facts == nil {
					sample = scan
				}
			}
			// Only a plugin has a content identity of its own (spec FR-511).
			state, reason := f.Attrs["contentIdentity"], f.Attrs["contentIdentityReason"]
			switch {
			case component != "plugin" && state != string(facts.ContentIdentityNone):
				t.Errorf("%s: %s version fact has contentIdentity %v, want none", name, component, state)
			case component == "plugin" && state != string(facts.ContentIdentityObserved) && state != string(facts.ContentIdentityUnknown):
				t.Errorf("%s: plugin version fact has contentIdentity %v, want observed or unknown", name, state)
			case (state == string(facts.ContentIdentityUnknown)) != (reason != nil):
				t.Errorf("%s: %s has contentIdentity %v with reason %v", name, component, state, reason)
			}
		}
	}
	for _, component := range []string{"plugin", "marketplace", "mcp-server"} {
		if !seen[component] {
			t.Errorf("no fixture holds a %s version fact", component)
		}
	}
	declared := false
	for component := range seen {
		declared = declared || (component != "plugin" && component != "marketplace" && component != "mcp-server")
	}
	if !declared {
		t.Error("no fixture holds a declared-component version fact")
	}
	for _, extra := range []string{"contentHash", "installCommit"} {
		scan := sample
		scan.Facts = slices.Clone(sample.Facts)
		for i, f := range scan.Facts {
			if f.Kind == facts.KindComponentVersion {
				attrs := map[string]any{extra: "0123456789abcdef"}
				for k, v := range f.Attrs {
					attrs[k] = v
				}
				scan.Facts[i].Attrs = attrs
				break
			}
		}
		if err := validate(scan); err == nil {
			t.Errorf("the schema accepted a version fact with %s", extra)
		}
	}
}

// schemaDefEnum returns the enum of one top-level definition in the scan schema.
func schemaDefEnum(t *testing.T, def string) []string {
	t.Helper()
	data, err := os.ReadFile("../../schema/scan-2.schema.json")
	if err != nil {
		t.Fatal(err)
	}
	var doc struct {
		Defs map[string]struct {
			Enum []string `json:"enum"`
		} `json:"$defs"`
	}
	if err := json.Unmarshal(data, &doc); err != nil {
		t.Fatal(err)
	}
	return doc.Defs[def].Enum
}

// TestFR511IdentityEnums fails, naming the value, when the schema's content identity states or
// reasons differ from the ones the code defines.
func TestFR511IdentityEnums(t *testing.T) {
	for def, want := range map[string][]string{
		"contentIdentity":       facts.ContentIdentityStates(),
		"contentIdentityReason": facts.IdentityReasons(),
	} {
		got := schemaDefEnum(t, def)
		for _, v := range want {
			if !slices.Contains(got, v) {
				t.Errorf("%s: %q is defined but missing from the schema", def, v)
			}
		}
		for _, v := range got {
			if !slices.Contains(want, v) {
				t.Errorf("%s: %q is in the schema but not defined", def, v)
			}
		}
	}
}

// TestFR512ChangeEnums fails, naming the value, when the schema's enums for the change report
// differ from the states, reasons, directions and classes the code defines (spec FR-513).
func TestFR512ChangeEnums(t *testing.T) {
	for def, want := range map[string][]string{
		"comparable":        facts.ComparableStates(),
		"comparisonReason":  facts.ComparisonReasons(),
		"changeSide":        facts.ChangeSides(),
		"changeKind":        facts.ChangeKinds(),
		"direction":         facts.Directions(),
		"versionClass":      facts.VersionClasses(),
		"notComparedReason": facts.NotComparedReasons(),
	} {
		got := schemaDefEnum(t, def)
		for _, v := range want {
			if !slices.Contains(got, v) {
				t.Errorf("%s: %q is defined but missing from the schema", def, v)
			}
		}
		for _, v := range got {
			if !slices.Contains(want, v) {
				t.Errorf("%s: %q is in the schema but not defined", def, v)
			}
		}
	}
}

// TestFR513ChangeReportSchema checks the closed `changes` definition: every comparable state of a
// scan validates, a scan without `changes` or with a digest field in it does not, and a state
// that carries the wrong members is refused (spec FR-512, FR-513).
func TestFR513ChangeReportSchema(t *testing.T) {
	schema, err := jsonschema.NewCompiler().Compile("../../schema/scan-2.schema.json")
	if err != nil {
		t.Fatal(err)
	}
	base := runFixture(t, "identity-files").scan
	validate := func(mutate func(m map[string]any), c facts.ChangeReport) error {
		scan := base
		scan.Changes = c
		data, err := json.Marshal(scan)
		if err != nil {
			t.Fatal(err)
		}
		var m map[string]any
		if err := json.Unmarshal(data, &m); err != nil {
			t.Fatal(err)
		}
		if mutate != nil {
			mutate(m)
		}
		data, err = json.Marshal(m)
		if err != nil {
			t.Fatal(err)
		}
		inst, err := jsonschema.UnmarshalJSON(bytes.NewReader(data))
		if err != nil {
			t.Fatal(err)
		}
		return schema.Validate(inst)
	}
	at := base.ScannedAt
	yes := facts.NewChangeReport(facts.ComparableYes, "", "")
	yes.From, yes.To = at.Add(-time.Hour), at
	yes.Limitations, yes.Integrity = []string{facts.LimitationReducedValues}, facts.ChangeIntegrityNote
	yes.Changes = []facts.Change{{
		FactID: "f", Kind: facts.KindMCPServer, Context: "c", ContextLabel: "your account", Subject: "s", Sources: []facts.FindingSource{},
		Change: facts.ChangeKindAdded, Direction: facts.DirectionWidened, DirectionReason: "why", Attributes: []facts.AttributeChange{},
		Version: &facts.VersionChange{Class: facts.VersionClassUpgraded, From: "1", To: "2"},
	}}
	yes.NotCompared = []facts.NotCompared{{FactID: "g", Kind: facts.KindInstruction, Subject: "CLAUDE.md", Reason: facts.NotComparedSchemeChanged}}
	yes.VersionNote = &facts.VersionNote{RulePack: &facts.VersionPair{From: "0.7.0", To: "0.8.0"}}
	// A phase 5 report has no `name`; this version writes one. Both validate (spec FR-610).
	named := yes
	named.Changes = slices.Clone(yes.Changes)
	named.Changes[0].Name = "beta"
	good := map[string]facts.ChangeReport{
		"yes":                     yes,
		"yes with a name":         named,
		"first-scan":              facts.NewChangeReport(facts.ComparableFirstScan, "", ""),
		"no-snapshots":            facts.NewChangeReport(facts.ComparableNoSnapshots, "", ""),
		"no":                      facts.NewChangeReport(facts.ComparableNo, facts.ComparisonCorrupt, facts.SideTo),
		"not-compared incomplete": facts.NewChangeReport(facts.ComparableNotCompared, facts.ComparisonScanIncomplete, ""),
		"not-compared refused":    facts.NewChangeReport(facts.ComparableNotCompared, facts.ComparisonStateDirectoryRefused, ""),
		"not-compared off":        facts.NewChangeReport(facts.ComparableNotCompared, facts.ComparisonNoSnapshot, ""),
	}
	for name, c := range good {
		if err := validate(nil, c); err != nil {
			t.Errorf("%s: %v", name, err)
		}
	}

	outsideYes := facts.NewChangeReport(facts.ComparableFirstScan, "", "")
	outsideYes.Changes = yes.Changes
	bad := map[string]struct {
		mutate func(m map[string]any)
		c      facts.ChangeReport
	}{
		"no changes member": {func(m map[string]any) { delete(m, "changes") }, yes},
		"a digest in a change": {func(m map[string]any) {
			m["changes"].(map[string]any)["changes"].([]any)[0].(map[string]any)["contentHash"] = "abc"
		}, yes},
		"a digest in the report": {func(m map[string]any) { m["changes"].(map[string]any)["installCommit"] = "abc" }, yes},
		"a digest in not compared": {func(m map[string]any) {
			m["changes"].(map[string]any)["notCompared"].([]any)[0].(map[string]any)["contentHash"] = "abc"
		}, yes},
		"a name that is not a string": {func(m map[string]any) {
			m["changes"].(map[string]any)["changes"].([]any)[0].(map[string]any)["name"] = 3
		}, named},
		"a state outside the enum":    {func(m map[string]any) { m["changes"].(map[string]any)["comparable"] = "maybe" }, yes},
		"yes without its integrity":   {func(m map[string]any) { m["changes"].(map[string]any)["integrity"] = "" }, yes},
		"no without a side":           {func(m map[string]any) { delete(m["changes"].(map[string]any), "side") }, good["no"]},
		"no with a scan reason":       {func(m map[string]any) { m["changes"].(map[string]any)["reason"] = "scan-incomplete" }, good["no"]},
		"not-compared with a side":    {func(m map[string]any) { m["changes"].(map[string]any)["side"] = "from" }, good["not-compared off"]},
		"first-scan with a reason":    {func(m map[string]any) { m["changes"].(map[string]any)["reason"] = "corrupt" }, good["first-scan"]},
		"changes outside a yes state": {nil, outsideYes},
	}
	for name, tc := range bad {
		if err := validate(tc.mutate, tc.c); err == nil {
			t.Errorf("the schema accepted %s", name)
		}
	}
}

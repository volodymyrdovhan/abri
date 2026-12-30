package report

import (
	"bytes"
	"encoding/json"
	"strings"
	"testing"

	"github.com/volodymyrdovhan/abri/internal/facts"
	"github.com/volodymyrdovhan/abri/internal/schematest"
)

func testDiff(changes facts.ChangeReport) Diff {
	return NewDiff(
		facts.Tool{Name: "abri", Version: "test"}, facts.RulePack{Version: "0.8.0", RuleCount: 21},
		DiffScope{ConfigHomes: []string{"~/.claude"}, Projects: []string{"~/projects/app"}}, changes,
	)
}

func diffStates() map[string]facts.ChangeReport {
	states := changeStates()
	// Only a comparison has the versions installed now, and the report that `diff` writes alone is
	// where "no snapshots" and "first scan" are the usual answer.
	withInstalled := comparedChanges()
	withInstalled.VersionNote.Installed = &facts.InstalledVersions{
		Tool:     &facts.VersionPair{From: "0.2.0", To: "0.3.0"},
		RulePack: &facts.VersionPair{From: "0.8.0", To: "0.9.0"},
	}
	states["yes-installed"] = withInstalled
	delete(states, "not-compared-off")
	delete(states, "not-compared-incomplete")
	delete(states, "not-compared-state-refused")
	return states
}

// TestDiffGoldens renders each state a comparison can be in, in the three formats of `abri diff`,
// and compares each with its golden file (spec FR-514).
func TestDiffGoldens(t *testing.T) {
	for name, changes := range diffStates() {
		t.Run(name, func(t *testing.T) {
			d := testDiff(changes)
			var term strings.Builder
			if err := (DiffTerminal{}).Render(&term, d); err != nil {
				t.Fatal(err)
			}
			goldenCheck(t, "diff-"+name+".txt", term.String())
			page, err := DiffHTML(d)
			if err != nil {
				t.Fatal(err)
			}
			goldenCheck(t, "diff-"+name+".html", strings.Replace(string(page), stylesheet, "{stylesheet}", 1))
			data, err := DiffJSON(d)
			if err != nil {
				t.Fatal(err)
			}
			goldenCheck(t, "diff-"+name+".json", string(data))
			if err := schematest.Valid(t, schematest.ChangesSchema(t), data); err != nil {
				t.Errorf("the document does not match its schema: %v", err)
			}
		})
	}
}

// TestDiffSchemaIsClosed: the document validates only with the members the schema names, and its
// changes member is the scan schema's closed definition.
func TestDiffSchemaIsClosed(t *testing.T) {
	schema := schematest.ChangesSchema(t)
	good, err := DiffJSON(testDiff(comparedChanges()))
	if err != nil {
		t.Fatal(err)
	}
	if err := schematest.Valid(t, schema, good); err != nil {
		t.Fatal(err)
	}
	for name, mutate := range map[string]func(m map[string]any){
		"an extra member": func(m map[string]any) { m["contentHash"] = "abc" },
		"no scope":        func(m map[string]any) { delete(m, "scope") },
		"a digest in changes": func(m map[string]any) {
			m["changes"].(map[string]any)["changes"].([]any)[0].(map[string]any)["contentHash"] = "abc"
		},
		"another schema name": func(m map[string]any) { m["schema"] = "urn:abri:schema:changes:1" },
	} {
		var m map[string]any
		if err := json.Unmarshal(good, &m); err != nil {
			t.Fatal(err)
		}
		mutate(m)
		data, err := json.Marshal(m)
		if err != nil {
			t.Fatal(err)
		}
		if err := schematest.Valid(t, schema, data); err == nil {
			t.Errorf("the schema accepted %s", name)
		}
	}
}

// TestDiffEscapesSavedValues: text taken from saved scans reaches no format raw.
func TestDiffEscapesSavedValues(t *testing.T) {
	hostile := "evil\x1b[31m" + string(rune(0x202e))
	r := comparedChanges()
	r.Changes[0].Subject, r.Changes[0].Name = hostile, hostile
	r.VersionNote.Installed = &facts.InstalledVersions{RulePack: &facts.VersionPair{From: hostile, To: hostile}}
	d := testDiff(r)
	d.Scope = DiffScope{ConfigHomes: []string{hostile}, Projects: []string{hostile}}
	var term strings.Builder
	if err := (DiffTerminal{}).Render(&term, d); err != nil {
		t.Fatal(err)
	}
	page, err := DiffHTML(d)
	if err != nil {
		t.Fatal(err)
	}
	data, err := DiffJSON(d)
	if err != nil {
		t.Fatal(err)
	}
	for format, out := range map[string]string{"terminal": term.String(), "html": strings.Replace(string(page), stylesheet, "", 1), "json": string(data)} {
		for _, bad := range []string{"\x1b", string(rune(0x202e))} {
			if strings.Contains(out, bad) {
				t.Errorf("%s holds the raw character %U", format, []rune(bad)[0])
			}
		}
	}
}

// TestDiffReadsPhase5Documents: a change report saved before names existed has no `name`, still
// matches the schema, and the comparison shows the kind label in its place (spec FR-610).
func TestDiffReadsPhase5Documents(t *testing.T) {
	r := comparedChanges()
	for i := range r.Changes {
		r.Changes[i].Name = ""
	}
	data, err := DiffJSON(testDiff(r))
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Contains(data, []byte(`"name": "github"`)) {
		t.Fatal("the phase 5 document carries a name")
	}
	if err := schematest.Valid(t, schematest.ChangesSchema(t), data); err != nil {
		t.Errorf("a phase 5 document does not match the schema: %v", err)
	}
	var d Diff
	if err := json.Unmarshal(data, &d); err != nil {
		t.Fatal(err)
	}
	var term strings.Builder
	if err := (DiffTerminal{}).Render(&term, d); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(term.String(), "added "+kindLabel[facts.KindMCPServer]+": "+kindLabel[facts.KindMCPServer]+" (") {
		t.Errorf("the comparison does not fall back to the kind label:\n%s", term.String())
	}
	filled, err := DiffJSON(testDiff(comparedChanges()))
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Contains(filled, []byte(`"name": "github"`)) {
		t.Errorf("a named entry does not carry its name:\n%s", filled)
	}
}

// TestDiffIsDeterministic: the same pair gives byte-identical documents (spec NFR-504).
func TestDiffIsDeterministic(t *testing.T) {
	render := func() [3][]byte {
		d := testDiff(comparedChanges())
		var term bytes.Buffer
		if err := (DiffTerminal{}).Render(&term, d); err != nil {
			t.Fatal(err)
		}
		page, _ := DiffHTML(d)
		data, _ := DiffJSON(d)
		return [3][]byte{term.Bytes(), page, data}
	}
	a, b := render(), render()
	for i := range a {
		if !bytes.Equal(a[i], b[i]) {
			t.Errorf("format %d differs between two renderings", i)
		}
	}
}

// TestDiffPageStructure: the comparison page has the skip link, the contents list that reaches the
// changes section, one region per direction group and the same policy as the scan report.
func TestDiffPageStructure(t *testing.T) {
	page, err := DiffHTML(testDiff(comparedChanges()))
	if err != nil {
		t.Fatal(err)
	}
	doc := string(page)
	for _, want := range []string{
		`<a class="skip" href="#main">`, `<main id="main" tabindex="-1">`, `<li><a href="#changes">Changes since the last scan</a></li>`,
		`<h2 id="changes">Changes since the last scan</h2>`, `role="region" aria-label="Widened: the agent can do more" tabindex="0"`,
		`default-src 'none'`, `<title>Abri comparison</title>`,
	} {
		if !strings.Contains(doc, want) {
			t.Errorf("the page lacks %s", want)
		}
	}
	// The only addresses the comparison holds are the guides of its findings' checks.
	rest := strings.ReplaceAll(doc, `<a href="https://abriscan.com/" target="_blank" rel="noreferrer noopener">`, "")
	for _, url := range guides {
		rest = strings.ReplaceAll(rest, `<a href="`+url+`" target="_blank" rel="noreferrer noopener">`, "")
	}
	for _, bad := range []string{"<script", "http://", "https://"} {
		if strings.Contains(rest, bad) {
			t.Errorf("the page holds %q", bad)
		}
	}
}

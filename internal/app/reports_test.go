package app_test

import (
	"bytes"
	"crypto/sha256"
	"encoding/json"
	"html"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/volodymyrdovhan/abri/internal/facts"
	"github.com/volodymyrdovhan/abri/internal/report"
)

// secondClock is a scan time different from fixtureClock, so two runs differ in the one thing the
// reports are allowed to differ in.
var secondClock = fixtureClock.Add(37*time.Minute + 11*time.Second)

// renderedFixture holds one fixture's two scans of unchanged input at different times. No report
// document is kept: two copies of every report were most of what this package held in memory. The
// first run's are rendered from its scan when a test reads them, and the second run's are only ever
// compared with those, so their digests are enough.
type renderedFixture struct {
	name      string
	scannedAt [2]string
	// jsonAgain and htmlAgain are the digests of the second run's documents with its scan time
	// replaced, as timeless does.
	jsonAgain, htmlAgain [sha256.Size]byte
	// scan, terminal and root belong to the first run; root is the temporary tree that the
	// documents replace with {fixture}.
	scan       facts.Scan
	identities facts.Identities
	terminal   string
	stderr     string
	root       string
}

// json is the first run's JSON report, with the temporary root replaced.
func (r renderedFixture) json(t *testing.T) []byte {
	t.Helper()
	return document(t, r.name, r.root, r.scan, report.JSON)
}

// html is the first run's HTML report, with the temporary root replaced.
func (r renderedFixture) html(t *testing.T) []byte {
	t.Helper()
	return document(t, r.name, r.root, r.scan, report.HTML)
}

// document renders a scan and replaces its temporary root, so that two runs can be compared.
func document(t *testing.T, name, root string, scan facts.Scan, render func(facts.Scan) ([]byte, error)) []byte {
	t.Helper()
	data, err := render(scan)
	if err != nil {
		t.Fatalf("%s: %v", name, err)
	}
	return bytes.ReplaceAll(data, []byte(root), []byte("{fixture}"))
}

// timeless is a report with the given scan time replaced.
func timeless(doc []byte, scannedAt string) string {
	return strings.ReplaceAll(string(doc), scannedAt, "TIME")
}

// htmlTime is a scan time as the HTML report writes it.
func htmlTime(at time.Time) string { return at.Format("2006-01-02 15:04:05") + " UTC" }

var (
	renderOnce sync.Once
	rendered   []renderedFixture
)

// renderedFixtures scans every fixture twice and renders both reports once for all report tests,
// because a scan of the whole set takes minutes.
func renderedFixtures(t *testing.T) []renderedFixture {
	t.Helper()
	renderOnce.Do(func() {
		names := fixtureNames(t)
		rendered = make([]renderedFixture, len(names))
		// The fixtures are scanned in parallel subtests, which the enclosing run waits for, so the
		// cache is complete when it returns and each scan has a test of its own to fail.
		t.Run("scan every fixture", func(t *testing.T) {
			for n, name := range names {
				t.Run(name, func(t *testing.T) {
					t.Parallel()
					var r renderedFixture
					r.name = name
					for i, at := range []time.Time{fixtureClock, secondClock} {
						// The first run is the one every test of this fixture shares; the
						// second is a scan of its own.
						var run fixtureRun
						if i == 0 {
							run = runFixture(t, name)
						} else {
							run = runFixtureAt(t, name, nil, at)
						}
						r.scannedAt[i] = at.UTC().Format(time.RFC3339)
						if i == 0 {
							r.scan, r.terminal, r.root = run.scan, run.output, run.root
							r.identities, r.stderr = run.identities, run.stderr
							continue
						}
						r.jsonAgain = sha256.Sum256([]byte(timeless(document(t, name, run.root, run.scan, report.JSON), r.scannedAt[i])))
						r.htmlAgain = sha256.Sum256([]byte(timeless(document(t, name, run.root, run.scan, report.HTML), htmlTime(at))))
					}
					rendered[n] = r
				})
			}
		})
	})
	if len(rendered) == 0 {
		t.Fatal("no fixture was rendered")
	}
	return rendered
}

// TestSC402JSONDeterministic checks that two scans of unchanged input differ in the JSON report
// only by the scan time and the collection stamps that equal it (spec NFR-403, SC-402).
func TestSC402JSONDeterministic(t *testing.T) {
	for _, r := range renderedFixtures(t) {
		first := r.json(t)
		a := timeless(first, r.scannedAt[0])
		if sha256.Sum256([]byte(a)) != r.jsonAgain {
			t.Errorf("%s: two JSON reports differ by more than the scan time", r.name)
		}
		if strings.Contains(a, r.scannedAt[1]) || strings.Count(string(first), r.scannedAt[0]) == 0 {
			t.Errorf("%s: the scan time is missing from the report or leaks across runs", r.name)
		}
	}
}

// TestSC403JSONBytes checks every fixture's JSON for raw controls and raw hidden characters, and
// that it decodes (spec SC-403).
func TestSC403JSONBytes(t *testing.T) {
	for _, r := range renderedFixtures(t) {
		data := r.json(t)
		for i, b := range data {
			if b < 0x20 && b != '\n' || b == 0x7f {
				t.Fatalf("%s: raw control byte 0x%02x at %d", r.name, b, i)
			}
		}
		for _, c := range string(data) {
			if c >= 0x80 && c <= 0x9f || c >= 0x200b && c <= 0x200f || c >= 0x2028 && c <= 0x202e ||
				c == 0x2060 || c >= 0x2066 && c <= 0x2069 || c == 0xfeff || c == 0x061c || c >= 0xe0000 && c <= 0xe007f {
				t.Fatalf("%s: raw hidden character %U", r.name, c)
			}
		}
		var doc map[string]any
		if err := json.Unmarshal(data, &doc); err != nil {
			t.Fatalf("%s: the report is not JSON: %v", r.name, err)
		}
	}
}

// TestSC402HTMLDeterministic checks that two scans of unchanged input differ in the HTML report
// only by the scan time (spec NFR-403, SC-402).
func TestSC402HTMLDeterministic(t *testing.T) {
	for _, r := range renderedFixtures(t) {
		a := timeless(r.html(t), htmlTime(fixtureClock))
		if sha256.Sum256([]byte(a)) != r.htmlAgain {
			t.Errorf("%s: two HTML reports differ by more than the scan time", r.name)
		}
		if !strings.Contains(a, "TIME") {
			t.Errorf("%s: the scan time is missing from the HTML report", r.name)
		}
	}
}

var (
	handlerAttribute = regexp.MustCompile(`(?i)\son[a-z]+\s*=`)
	openingTag       = regexp.MustCompile(`<[a-zA-Z][^>]*>`)
	urlAttribute     = regexp.MustCompile(`(?i)\s(href|src|action|formaction|data|poster|srcset|xlink:href|ping)\s*=\s*"([^"]*)"`)
	ruleSourceURL    = regexp.MustCompile(`^https://[a-z0-9.-]+/[A-Za-z0-9_./#-]*$`)
	guideURL         = regexp.MustCompile(`^https://abriscan\.com/checks/(c[cx]|ag)-[a-z]+-[0-9]{3}/$`)
)

// TestSC403HTMLBytes checks every fixture's HTML for raw controls and hidden characters, scripts,
// event handlers, inline styles and links that are neither a rule source nor a check's guide (spec SC-403).
func TestSC403HTMLBytes(t *testing.T) {
	for _, r := range renderedFixtures(t) {
		doc := string(r.html(t))
		for i, c := range doc {
			if c < 0x20 && c != '\n' || c == 0x7f || c >= 0x80 && c <= 0x9f || c >= 0x200b && c <= 0x200f ||
				c >= 0x2028 && c <= 0x202e || c == 0x2060 || c >= 0x2066 && c <= 0x2069 || c == 0xfeff || c == 0x061c ||
				c >= 0xe0000 && c <= 0xe007f {
				t.Fatalf("%s: raw control or hidden character %U at %d", r.name, c, i)
			}
		}
		lower := strings.ToLower(doc)
		for _, bad := range []string{"<script", "<iframe", "<object", "<embed", "<form", "<img", "<base", " style=", "@import", "url(", `<meta http-equiv="refresh`} {
			if strings.Contains(lower, bad) {
				t.Errorf("%s: the document holds %q", r.name, bad)
			}
		}
		// The one link element is the icon, held in the document.
		if strings.Count(lower, "<link") != 1 || !strings.Contains(lower, `<link rel="icon" href="data:image/svg+xml;base64,`) {
			t.Errorf("%s: the document holds a link element other than its icon", r.name)
		}
		// Inspected text may hold the characters of an attribute, but only as escaped text; a real
		// tag is what the template wrote.
		for _, tag := range openingTag.FindAllString(doc, -1) {
			if handlerAttribute.MatchString(tag) {
				t.Errorf("%s: the tag %s holds an event handler attribute", r.name, tag)
			}
		}
		ids := map[string]bool{}
		for _, m := range regexp.MustCompile(`\sid="([^"]*)"`).FindAllStringSubmatch(doc, -1) {
			ids[m[1]] = true
		}
		sources := map[string]bool{}
		for _, rule := range r.scan.Rules {
			for _, src := range rule.Sources {
				sources[src.URL] = true
			}
		}
		for _, m := range urlAttribute.FindAllStringSubmatch(doc, -1) {
			switch url := html.UnescapeString(m[2]); {
			case strings.HasPrefix(url, "#") && ids[url[1:]]:
			case sources[url] && ruleSourceURL.MatchString(url):
			case guideURL.MatchString(url):
			case url == "https://abriscan.com/", strings.HasPrefix(url, "data:image/svg+xml;base64,"):
			default:
				t.Errorf("%s: %s=%q is not a page fragment, a rule source or a guide", r.name, m[1], m[2])
			}
		}
	}
}

// TestFR406Parity checks that every finding, unknown and "not assessed" line of the terminal report
// is also in the HTML report (spec FR-406, output specification principle 2).
func TestFR406Parity(t *testing.T) {
	summaries := map[string]bool{
		"No Claude Code configuration found.":                               true,
		"No confirmed findings; some results could not be decided (below).": true,
		"No findings.": true,
	}
	for _, r := range renderedFixtures(t) {
		text := html.UnescapeString(string(r.html(t)))
		// The cached document has the temporary tree replaced; the scan still holds it.
		inDoc := func(s string) string { return strings.ReplaceAll(s, r.root, "{fixture}") }
		for _, f := range r.scan.Findings {
			// A finding that differs from another only in its session is shown once, with both
			// sessions named where its text names its own, so that part may differ.
			own := ""
			for _, c := range r.scan.Contexts {
				if c.ID == f.Context {
					own = report.Escape(c.Describe())
				}
			}
			for _, want := range []string{report.Escape(f.Title), f.Rule.ID, report.Escape(f.Explain.Simple), report.Escape(f.Explain.Technical), report.Escape(f.Explain.Expert)} {
				want = inDoc(want)
				parts := strings.Split(want, own)
				if own == "" {
					parts = []string{want}
				}
				for i, part := range parts {
					parts[i] = regexp.QuoteMeta(part)
				}
				if !regexp.MustCompile(strings.Join(parts, `[^\n]+?`)).MatchString(text) {
					t.Errorf("%s: finding %s: %q is not in the HTML", r.name, f.Rule.ID, want)
				}
			}
			for _, src := range f.Sources {
				if src.Key == "not found" {
					continue
				}
				if want := inDoc(report.Escape(src.Path) + ", " + report.Escape(src.Key)); !strings.Contains(text, want) {
					t.Errorf("%s: finding %s: source %q is not in the HTML", r.name, f.Rule.ID, want)
				}
			}
		}
		for _, a := range r.scan.Agents {
			if a.State == facts.StateUnknown && !strings.Contains(text, "Not assessed: "+report.Escape(a.Name)) {
				t.Errorf("%s: the unassessed agent %s is not in the HTML", r.name, a.Name)
			}
		}
		for _, line := range strings.Split(r.terminal, "\n") {
			if summaries[line] && !strings.Contains(text, line) {
				t.Errorf("%s: the summary sentence %q is not in the HTML", r.name, line)
			}
		}
	}
}

// TestHostileHTMLGolden compares the HTML of the hostile fixture with its golden file; the
// stylesheet is left out, because its own test pins it (spec SC-403). Run with
// ABRI_UPDATE_GOLDENS=1 to rewrite it, then review the change.
func TestHostileHTMLGolden(t *testing.T) {
	const name = "hostile-html"
	run := runFixture(t, name)
	page, err := report.HTML(run.scan)
	if err != nil {
		t.Fatal(err)
	}
	got := strings.ReplaceAll(string(page), run.root, "{fixture}")
	start := strings.Index(got, "<style>") + len("<style>")
	end := strings.Index(got, "</style>")
	got = got[:start] + "{stylesheet}" + got[end:]
	path := filepath.Join(fixturesDir, name, "expected.html")
	if os.Getenv("ABRI_UPDATE_GOLDENS") == "1" {
		write(t, path, got)
	}
	if want := read(t, path); got != want {
		t.Errorf("the HTML differs from expected.html:\n--- got\n%s\n--- want\n%s", got, want)
	}
}

// TestSC409InventoryParity checks the version inventory over the fixtures that cover every
// component kind: each version the scan records appears in the terminal (with --versions), the
// HTML and the JSON; every entry carries content identity "none" and the standing limitation; and no
// commit or digest appears in any output (spec FR-409, FR-411, SC-409).
func TestSC409InventoryParity(t *testing.T) {
	commit := regexp.MustCompile(`\b[0-9a-f]{40}\b|\b[0-9a-f]{64}\b`)
	for _, name := range []string{
		"plugin-inventory-kinds", "plugin-inventory-user", "plugin-version-consistent", "plugin-version-marketplace-entry",
		"plugin-version-manifest-marketplace-conflict", "plugin-version-sha-only", "plugin-version-sha-withheld",
		"plugin-version-not-computed", "plugin-version-unknown-local", "plugin-runner-pinned", "plugin-runner-stores", "supply-npx-exact",
	} {
		run := runFixture(t, name)
		var terminal bytes.Buffer
		if err := (report.Terminal{Versions: true}).Render(&terminal, run.scan); err != nil {
			t.Fatal(err)
		}
		page, err := report.HTML(run.scan)
		if err != nil {
			t.Fatal(err)
		}
		data, err := report.JSON(run.scan)
		if err != nil {
			t.Fatal(err)
		}
		htmlText := html.UnescapeString(string(page))
		var decoded struct {
			Facts []struct {
				Kind  string         `json:"kind"`
				Attrs map[string]any `json:"attrs"`
			} `json:"facts"`
		}
		if err := json.Unmarshal(data, &decoded); err != nil {
			t.Fatal(err)
		}
		versions := 0
		for _, f := range decoded.Facts {
			if f.Kind != facts.KindComponentVersion {
				continue
			}
			versions++
			// Reports hold the state only, never a digest (spec FR-411, FR-511): a plugin has an
			// identity or an unknown one with its reason, every other entry has none.
			state := f.Attrs["contentIdentity"]
			if f.Attrs["component"] == "plugin" {
				if state != "observed" && state != "unknown" {
					t.Errorf("%s: plugin %v has content identity %v, want observed or unknown", name, f.Attrs["name"], state)
				}
			} else if state != "none" {
				t.Errorf("%s: %v has content identity %v, want none", name, f.Attrs["name"], state)
			}
		}
		if versions == 0 {
			t.Errorf("%s: no version facts", name)
		}
		// The MCP server table above has rows of its own.
		_, table, _ := strings.Cut(string(page), "<caption>Version of every component")
		table, _, _ = strings.Cut(table, "</table>")
		if got := strings.Count(table, "<tr><td>"); got != versions {
			t.Errorf("%s: the HTML table has %d rows for %d version facts", name, got, versions)
		}
		if !strings.Contains(htmlText, "A change to Claude Code, a marketplace or an MCP server that keeps the same version cannot be seen") {
			t.Errorf("%s: the HTML lacks the standing limitation", name)
		}
		for _, f := range run.scan.Facts {
			if f.Kind != facts.KindComponentVersion {
				continue
			}
			state, _ := f.Attrs["state"].(string)
			version, _ := f.Attrs["version"].(string)
			if version == "" || state == "withheld" || state == "not-computed" {
				continue
			}
			want := report.Escape(version)
			for what, out := range map[string]string{"terminal": terminal.String(), "HTML": htmlText, "JSON": string(data)} {
				if !strings.Contains(out, want) {
					t.Errorf("%s: version %q is missing from the %s report", name, version, what)
				}
			}
		}
		for what, out := range map[string]string{"terminal": terminal.String(), "HTML": htmlText, "JSON": string(data)} {
			for _, m := range commit.FindAllString(out, -1) {
				// A commit or digest that the fixture planted must never be shown.
				t.Errorf("%s: the %s report holds %q, which looks like a commit or a digest", name, what, m)
			}
		}
	}
}

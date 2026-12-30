package report

import (
	"math"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"testing"

	"github.com/volodymyrdovhan/abri/internal/facts"
)

// htmlScan is the sample scan with the things the HTML needs: finding IDs, a rule catalogue and the
// notices.
func htmlScan() facts.Scan {
	s := sampleScan()
	s.Findings[0].ID, s.Findings[1].ID = "aaaa000011112222", "bbbb000011112222"
	s.Findings[0].Explain = facts.Explain{Simple: "Simple words.", Technical: "Technical words.", Expert: "Expert words."}
	s.Findings[1].Title = "A rule that could not decide"
	s.Findings[1].Explain = facts.Explain{Simple: "Unknown simple.", Technical: "Unknown technical.", Expert: "Unknown expert."}
	s.Rules = []facts.RuleInfo{{
		ID: "CC-EXEC-001", Version: 1, Title: "Commands",
		Sources: []facts.RuleLink{{URL: "https://code.claude.com/docs/en/permissions", Section: "Manage permissions", Reviewed: "2026-10-26"}},
	}}
	s.Notices = facts.Notices{Assessment: facts.NoticeAssessment, Sensitive: facts.NoticeSensitive}
	s.Schema = facts.ScanSchema
	return s
}

func render(t *testing.T, s facts.Scan) string {
	t.Helper()
	data, err := HTML(s)
	if err != nil {
		t.Fatal(err)
	}
	return string(data)
}

func TestFR404TemplateAssembly(t *testing.T) {
	for _, bad := range []string{"</style", "{{", "/*", "@@"} {
		if strings.Contains(stylesheet, bad) {
			t.Errorf("the stylesheet holds %q, which the template or the policy hash cannot carry", bad)
		}
	}
	doc := render(t, htmlScan())
	_, afterOpen, _ := strings.Cut(doc, "<style>")
	body, _, ok := strings.Cut(afterOpen, "</style>")
	if !ok || body != stylesheet {
		t.Fatalf("the style element does not hold the stylesheet byte for byte")
	}
	want := "default-src 'none'; img-src data:; style-src '" + styleHash(stylesheet) + "'; base-uri 'none'; form-action 'none'"
	if !strings.Contains(doc, `<meta http-equiv="Content-Security-Policy" content="`+want+`">`) {
		t.Errorf("the policy is not %q", want)
	}
	for _, bad := range []string{"<script", "<iframe", "<img", "<form", "<object", "<embed", " style=", " on"} {
		if strings.Contains(strings.ToLower(doc), bad) && bad != " on" {
			t.Errorf("the document holds %q", bad)
		}
	}
	if regexp.MustCompile(`(?i)\son[a-z]+=`).MatchString(doc) {
		t.Error("the document holds an event handler attribute")
	}
	if strings.Count(doc, "<link") != 1 || !strings.Contains(doc, `<link rel="icon" href="data:image/svg+xml;base64,`) {
		t.Error("the only link element is the icon, held in the document")
	}
	if !strings.Contains(doc, `lang="en-GB"`) || !strings.Contains(doc, `<meta charset="utf-8">`) {
		t.Error("the document lacks its language or character set")
	}
}

func TestHTMLLinks(t *testing.T) {
	s := htmlScan()
	s.Findings[0].Title = `<a href="https://evil.example/">x</a>`
	s.Findings[0].Sources[0].Path = "javascript:alert(1)"
	doc := render(t, s)
	hrefs := regexp.MustCompile(`href="([^"]*)"`).FindAllStringSubmatch(doc, -1)
	ids := regexp.MustCompile(`\bid="([^"]*)"`).FindAllStringSubmatch(doc, -1)
	have := map[string]bool{}
	for _, m := range ids {
		have[m[1]] = true
	}
	for _, m := range hrefs {
		switch {
		case strings.HasPrefix(m[1], "#"):
			if !have[strings.TrimPrefix(m[1], "#")] {
				t.Errorf("fragment link %q has no target", m[1])
			}
		case m[1] == "https://code.claude.com/docs/en/permissions":
		case guideAddress.MatchString(m[1]):
		case m[1] == "https://abriscan.com/", strings.HasPrefix(m[1], "data:image/svg+xml;base64,"):
		default:
			t.Errorf("unexpected link %q", m[1])
		}
	}
	if !strings.Contains(doc, `rel="noreferrer noopener"`) {
		t.Error("rule links must not pass a referrer or an opener")
	}
	if !strings.Contains(doc, "javascript:alert(1)") {
		t.Error("inspected text holding javascript: must stay visible as text")
	}
}

// colour reads the custom properties of a CSS block as sRGB triples.
func colours(t *testing.T, block string) map[string][3]float64 {
	t.Helper()
	out := map[string][3]float64{}
	for _, m := range regexp.MustCompile(`--([a-z-]+):#([0-9a-f]{6})`).FindAllStringSubmatch(block, -1) {
		v, err := strconv.ParseUint(m[2], 16, 32)
		if err != nil {
			t.Fatal(err)
		}
		out[m[1]] = [3]float64{float64(v >> 16 & 0xff), float64(v >> 8 & 0xff), float64(v & 0xff)}
	}
	return out
}

func luminance(c [3]float64) float64 {
	lin := func(v float64) float64 {
		v /= 255
		if v <= 0.03928 {
			return v / 12.92
		}
		return math.Pow((v+0.055)/1.055, 2.4)
	}
	return 0.2126*lin(c[0]) + 0.7152*lin(c[1]) + 0.0722*lin(c[2])
}

func contrast(a, b [3]float64) float64 {
	la, lb := luminance(a), luminance(b)
	if la < lb {
		la, lb = lb, la
	}
	return (la + 0.05) / (lb + 0.05)
}

// TestFR407ContrastTokens computes the WCAG contrast of every colour pair the stylesheet uses, in
// both schemes: text at least 4.5:1, borders and focus at least 3:1 (spec FR-407).
func TestFR407ContrastTokens(t *testing.T) {
	light, dark, ok := strings.Cut(stylesheet, "@media (prefers-color-scheme:dark)") //nolint:misspell // the CSS media feature is spelt this way
	if !ok {
		t.Fatal("the stylesheet has no dark scheme")
	}
	for name, block := range map[string]string{"light": light, "dark": dark} {
		tokens := colours(t, block)
		if name == "dark" {
			// The dark block overrides every token.
			if len(tokens) != len(colours(t, light)) {
				t.Errorf("the dark scheme sets %d tokens, the light scheme %d", len(tokens), len(colours(t, light)))
			}
		}
		for _, surface := range []string{"bg", "surface"} {
			for _, text := range []string{"fg", "muted", "link"} {
				if got := contrast(tokens[text], tokens[surface]); got < 4.5 {
					t.Errorf("%s: %s on %s has contrast %.2f, want at least 4.5", name, text, surface, got)
				}
			}
			for _, edge := range []string{"border", "focus", "sev-critical", "sev-high", "sev-medium", "sev-low", "sev-info"} {
				if got := contrast(tokens[edge], tokens[surface]); got < 3 {
					t.Errorf("%s: %s on %s has contrast %.2f, want at least 3", name, edge, surface, got)
				}
			}
		}
	}
}

func headingLevels(doc string) []int {
	var out []int
	for _, m := range regexp.MustCompile(`<h([1-6])[ >]`).FindAllStringSubmatch(doc, -1) {
		n, _ := strconv.Atoi(m[1])
		out = append(out, n)
	}
	return out
}

func TestFR407Structure(t *testing.T) {
	doc := render(t, htmlScan())
	levels := headingLevels(doc)
	if len(levels) == 0 || levels[0] != 1 || slices.Index(levels[1:], 1) >= 0 {
		t.Errorf("the page needs exactly one h1, first: %v", levels)
	}
	for i := 1; i < len(levels); i++ {
		if levels[i] > levels[i-1]+1 {
			t.Errorf("heading level jumps from %d to %d", levels[i-1], levels[i])
		}
	}
	if !strings.Contains(doc, `<a class="skip" href="#main">`) || !strings.Contains(doc, `<main id="main"`) {
		t.Error("the skip link and its target are missing")
	}
	if strings.Count(doc, "<legend>Explanation level</legend>") != 1 {
		t.Error("the page needs one legend for its level group")
	}
	for _, m := range regexp.MustCompile(`<input type="radio"[^>]* id="([^"]+)"`).FindAllStringSubmatch(doc, -1) {
		if !strings.Contains(doc, `<label for="`+m[1]+`">`) {
			t.Errorf("radio %s has no label", m[1])
		}
	}
	for _, m := range regexp.MustCompile(`<div class="scroll"([^>]*)>`).FindAllStringSubmatch(doc, -1) {
		if !strings.Contains(m[1], `tabindex="0"`) || !strings.Contains(m[1], "aria-label=") {
			t.Errorf("a scrolling region must take focus and have a name: %s", m[1])
		}
	}
	for _, sev := range []string{"CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO"} {
		if sev == "HIGH" && !strings.Contains(doc, `>`+sev+`</span>`) {
			t.Error("severity must be written as a word")
		}
	}
}

func TestHTMLLevels(t *testing.T) {
	doc := render(t, htmlScan())
	for _, text := range []string{"Simple words.", "Technical words.", "Expert words.", "Unknown simple.", "Unknown technical.", "Unknown expert."} {
		if !strings.Contains(doc, text) {
			t.Errorf("the level text %q is missing", text)
		}
	}
	if got := strings.Count(doc, " checked>"); got != 1 {
		t.Errorf("exactly one level is selected, got %d checked", got)
	}
	if !strings.Contains(doc, `name="level" id="level-simple" checked`) {
		t.Error("Simple must be the selected level")
	}
	if got := strings.Count(doc, `type="radio"`); got != 3 {
		t.Errorf("want one group of three radios, got %d", got)
	}
}

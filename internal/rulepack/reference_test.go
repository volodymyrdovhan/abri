package rulepack

import (
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/volodymyrdovhan/abri/internal/facts"
	"github.com/volodymyrdovhan/abri/internal/linuxhost"
	"github.com/volodymyrdovhan/abri/internal/rules"
	rulefiles "github.com/volodymyrdovhan/abri/rules"
)

// updateReference rewrites docs/user/rules.md from the rule files, as -update does for the goldens.
var updateReference = flag.Bool("update", false, "rewrite docs/user/rules.md from the rule files")

const (
	userDocsDir   = "../../docs/user"
	referencePath = userDocsDir + "/rules.md"

	// userDocsVersion is the Abri version the user documentation describes (spec FR-707). Every page
	// states it, and the release changes it in one place.
	userDocsVersion = "0.1.0-rc.3"
)

// versionLine is the line every page of docs/user/ carries.
var versionLine = "This page describes Abri " + userDocsVersion + "."

// markdownEscape keeps pack text from becoming markup or breaking a table row: rule texts are
// trusted pack content, but the page is generated, so it is written through one escape.
var markdownEscape = strings.NewReplacer("|", `\|`, "<", "&lt;", "`", "\\`")

// renderReference writes the rule reference: an index, then one section per rule in ID order
// (spec FR-708). The rule ID is the heading, so a report's rule ID links to a stable anchor.
func renderReference(pack rules.PackDefinition) string {
	defs := slices.Clone(pack.Rules)
	slices.SortFunc(defs, func(a, b rules.Definition) int { return strings.Compare(a.ID, b.ID) })

	var b strings.Builder
	b.WriteString("# Rule reference\n\n")
	b.WriteString(versionLine + "\n\n")
	fmt.Fprintf(&b, "Rule pack %s holds %d rules. Each rule answers one question about what the AI agent can do. ", pack.Version, len(defs))
	b.WriteString("Text in {braces} is filled in from your own scan when a finding is shown. ")
	b.WriteString("This page is generated from the rule files; do not edit it by hand.\n\n")

	b.WriteString("| Rule | Severity | What it checks |\n| --- | --- | --- |\n")
	for _, d := range defs {
		fmt.Fprintf(&b, "| [%s](#%s) | %s | %s |\n", d.ID, strings.ToLower(d.ID), markdownEscape.Replace(d.Severity), markdownEscape.Replace(d.Title))
	}

	for _, d := range defs {
		fmt.Fprintf(&b, "\n## %s\n\n**%s**\n\n", d.ID, markdownEscape.Replace(d.Title))
		fmt.Fprintf(&b, "- Rule version: %d\n", d.Version)
		fmt.Fprintf(&b, "- Severity: %s\n", markdownEscape.Replace(d.Severity))
		fmt.Fprintf(&b, "- Applies to: %s, %s versions %s, on %s\n",
			markdownEscape.Replace(d.Applies.Client), facts.AgentName(d.Applies.Client), markdownEscape.Replace(d.Applies.Versions), markdownEscape.Replace(strings.Join(d.Applies.Platforms, ", ")))
		fmt.Fprintf(&b, "- Question: %s\n\n", markdownEscape.Replace(d.Question))
		fmt.Fprintf(&b, "**What it means.** %s\n\n", markdownEscape.Replace(d.Explain.Simple))
		fmt.Fprintf(&b, "**Why it matters.** %s\n\n", markdownEscape.Replace(d.Impact))
		b.WriteString("**What it cannot see.**\n\n")
		for _, l := range d.Limitations {
			fmt.Fprintf(&b, "- %s\n", markdownEscape.Replace(l))
		}
		b.WriteString("\n**Sources.**\n\n")
		for _, s := range d.Sources {
			fmt.Fprintf(&b, "- [%s](%s), reviewed %s\n", markdownEscape.Replace(s.Section), s.URL, s.Reviewed)
		}
	}
	return b.String()
}

// The page lists the platforms as the shipped binaries apply them: linuxhost adds Linux at wiring
// time.
func shippedReference(t *testing.T) string {
	t.Helper()
	pack, err := linuxhost.Rules(Loader{FS: rulefiles.Files}).Load()
	if err != nil {
		t.Fatal(err)
	}
	return renderReference(pack)
}

// TestRuleReference fails when docs/user/rules.md differs from a fresh rendering of the rule files
// (spec FR-708, SC-705); -update rewrites it.
func TestRuleReference(t *testing.T) {
	want := shippedReference(t)
	if *updateReference {
		if err := os.WriteFile(referencePath, []byte(want), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	got, err := os.ReadFile(referencePath)
	if err != nil {
		t.Fatal(err)
	}
	if string(got) != want {
		t.Fatalf("%s is out of date with the rule files; regenerate it with: go test ./internal/rulepack -run TestRuleReference -update", referencePath)
	}

	t.Run("covers every rule", func(t *testing.T) {
		pack, err := Loader{FS: rulefiles.Files}.Load()
		if err != nil {
			t.Fatal(err)
		}
		for _, d := range pack.Rules {
			if !strings.Contains(want, "\n## "+d.ID+"\n") {
				t.Errorf("no section for %s", d.ID)
			}
			for _, field := range []string{d.Title, d.Question, d.Explain.Simple, d.Impact} {
				if strings.TrimSpace(field) == "" {
					t.Errorf("%s has an empty field the reference needs", d.ID)
				}
			}
		}
	})

	t.Run("stale title fails", func(t *testing.T) {
		pack, err := Loader{FS: rulefiles.Files}.Load()
		if err != nil {
			t.Fatal(err)
		}
		pack.Rules[0].Title += " (changed)"
		if renderReference(pack) == string(got) {
			t.Fatal("a changed rule title did not change the rendering, so a stale page would pass")
		}
	})

	t.Run("pack text cannot break the page", func(t *testing.T) {
		pack := rules.PackDefinition{Version: "0.0.1", Rules: []rules.Definition{{
			ID: "CC-TEST-001", Title: "a | b <script>`x`", Severity: "low", Question: "q?",
			Explain: rules.Explain{Simple: "x | y"}, Impact: "i", Limitations: []string{"l | m"},
			Sources: []rules.Source{{URL: "https://example.com/a", Section: "s | t", Reviewed: "2026-01-01"}},
		}}}
		out := renderReference(pack)
		for _, bad := range []string{"<script>", "a | b", "x | y", "l | m", "s | t"} {
			if strings.Contains(out, bad) {
				t.Errorf("the page holds unescaped %q", bad)
			}
		}
	})
}

// TestUserDocsVersion checks that every page of docs/user/ states the version it describes and
// that they all state the same one (spec FR-707).
func TestUserDocsVersion(t *testing.T) {
	pages, err := filepath.Glob(userDocsDir + "/*.md")
	if err != nil {
		t.Fatal(err)
	}
	if len(pages) == 0 {
		t.Fatalf("no pages in %s", userDocsDir)
	}
	for _, page := range pages {
		raw, err := os.ReadFile(page)
		if err != nil {
			t.Fatal(err)
		}
		if !slices.Contains(strings.Split(string(raw), "\n"), versionLine) {
			t.Errorf("%s lacks the line %q", filepath.Base(page), versionLine)
		}
	}
}

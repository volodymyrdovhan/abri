package app_test

import (
	"bufio"
	"fmt"
	"os"
	"slices"
	"strings"
	"testing"

	"go.yaml.in/yaml/v3"

	"github.com/volodymyrdovhan/abri/internal/facts"
	"github.com/volodymyrdovhan/abri/internal/rulepack"
	rulefiles "github.com/volodymyrdovhan/abri/rules"
)

const (
	referenceManifest = "../../testdata/reference-set.yaml"
	referencePinned   = "../../testdata/reference-set.pinned"
	// The reference set holds at least 25 whole configurations, 10 of them counterexamples
	// (spec FR-601, SC-601).
	referenceMinimum         = 25
	referenceCounterexamples = 10
)

// referenceHeader opens the manifest, which the update mode rewrites.
const referenceHeader = `# The reference set (spec FR-601): whole configurations with every result each must give.
# positive_for and counterexample_for are written by hand; expected is regenerated with
# ABRI_UPDATE_GOLDENS=1 and reviewed against them.
`

// referenceEntry is one whole configuration of the reference set and every result it must give.
type referenceEntry struct {
	ID                string              `yaml:"id"`
	Summary           string              `yaml:"summary"`
	PositiveFor       []string            `yaml:"positive_for,omitempty"`
	CounterexampleFor []string            `yaml:"counterexample_for,omitempty"`
	Expected          []referenceExpected `yaml:"expected"`
}

// referenceExpected is one result: a rule's finding or unknown in a context, about its subjects.
type referenceExpected struct {
	Rule    string        `yaml:"rule"`
	Context string        `yaml:"context"`
	Subject string        `yaml:"subject"`
	Outcome facts.Outcome `yaml:"outcome"`
}

func (e referenceExpected) String() string {
	return fmt.Sprintf("%s %s in %s (%s)", e.Rule, e.Outcome, e.Context, e.Subject)
}

func loadReferenceSet(t *testing.T) ([]referenceEntry, []string) {
	t.Helper()
	data, err := os.ReadFile(referenceManifest)
	if err != nil {
		t.Fatal(err)
	}
	var entries []referenceEntry
	if err := yaml.Unmarshal(data, &entries); err != nil {
		t.Fatalf("reference-set.yaml: %v", err)
	}
	f, err := os.Open(referencePinned)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = f.Close() }()
	var pinned []string
	lines := bufio.NewScanner(f)
	for lines.Scan() {
		if line := strings.TrimSpace(lines.Text()); line != "" && !strings.HasPrefix(line, "#") {
			pinned = append(pinned, line)
		}
	}
	if err := lines.Err(); err != nil {
		t.Fatal(err)
	}
	return entries, pinned
}

// resultsOf is every result a scan gives, in the manifest's terms.
func resultsOf(scan facts.Scan) []referenceExpected {
	var out []referenceExpected
	for _, f := range scan.Findings {
		out = append(out, referenceExpected{Rule: f.Rule.ID, Context: f.Context, Subject: strings.Join(f.Subjects, ", "), Outcome: f.Outcome})
	}
	return out
}

// checkReferenceSet is every check of the set that needs no scan: the counts, the coverage of the
// shipped rules, the rules named, and the pinned list. It returns the problems found.
func checkReferenceSet(entries []referenceEntry, pinned, shipped []string) []string {
	var problems []string
	counter := 0
	positive, negative, ids := map[string]bool{}, map[string]bool{}, map[string]bool{}
	for _, e := range entries {
		ids[e.ID] = true
		if len(e.CounterexampleFor) > 0 {
			counter++
		}
		for _, list := range [][]string{e.PositiveFor, e.CounterexampleFor} {
			for _, rule := range list {
				if !slices.Contains(shipped, rule) {
					problems = append(problems, fmt.Sprintf("%s names %s, which the rule pack does not ship", e.ID, rule))
				}
			}
		}
		for _, rule := range e.PositiveFor {
			positive[rule] = true
		}
		for _, rule := range e.CounterexampleFor {
			negative[rule] = true
		}
	}
	if len(entries) < referenceMinimum || counter < referenceCounterexamples {
		problems = append(problems, fmt.Sprintf("%d entries with %d counterexamples, want at least %d with %d", len(entries), counter, referenceMinimum, referenceCounterexamples))
	}
	for _, rule := range shipped {
		if !positive[rule] {
			problems = append(problems, rule+" has no positive entry")
		}
		if !negative[rule] {
			problems = append(problems, rule+" has no counterexample entry")
		}
	}
	for _, id := range pinned {
		if !ids[id] {
			problems = append(problems, "pinned "+id+" is not in the manifest")
		}
	}
	return problems
}

// compareReference compares a scan's results with an entry's: the exact set, the positive rules
// fire, and the counterexample rules do not. It returns the problems found, each naming the entry.
func compareReference(e referenceEntry, got []referenceExpected) []string {
	var problems []string
	for _, want := range e.Expected {
		if !slices.Contains(got, want) {
			problems = append(problems, fmt.Sprintf("%s: missing %s", e.ID, want))
		}
	}
	for _, have := range got {
		if !slices.Contains(e.Expected, have) {
			problems = append(problems, fmt.Sprintf("%s: unexpected %s", e.ID, have))
		}
	}
	fires := func(rule string) bool {
		return slices.ContainsFunc(got, func(r referenceExpected) bool { return r.Rule == rule && r.Outcome == facts.OutcomeFinding })
	}
	for _, rule := range e.PositiveFor {
		if !fires(rule) {
			problems = append(problems, fmt.Sprintf("%s: %s does not fire", e.ID, rule))
		}
	}
	for _, rule := range e.CounterexampleFor {
		if fires(rule) {
			problems = append(problems, fmt.Sprintf("%s: counterexample %s fires", e.ID, rule))
		}
	}
	return problems
}

// TestSC001ReferenceSet runs every whole configuration of the reference set and compares each rule
// result exactly with the manifest (spec FR-601, SC-601).
func TestSC001ReferenceSet(t *testing.T) {
	pack, err := rulepack.Loader{FS: rulefiles.Files}.Load()
	if err != nil {
		t.Fatal(err)
	}
	var shipped []string
	for _, r := range pack.Rules {
		shipped = append(shipped, r.ID)
	}
	entries, pinned := loadReferenceSet(t)
	if *update || os.Getenv("ABRI_UPDATE_GOLDENS") == "1" {
		// Only the expected results are rewritten; the summaries and the positive and
		// counterexample rules stay as written, and the checks below hold the results to them.
		for i := range entries {
			entries[i].Expected = resultsOf(runFixture(t, entries[i].ID).scan)
		}
		data, err := yaml.Marshal(entries)
		if err != nil {
			t.Fatal(err)
		}
		write(t, referenceManifest, referenceHeader+string(data))
	}
	for _, p := range checkReferenceSet(entries, pinned, shipped) {
		t.Error(p)
	}

	scans := map[string][]referenceExpected{}
	for _, e := range entries {
		t.Run(e.ID, func(t *testing.T) {
			got := resultsOf(runFixture(t, e.ID).scan)
			scans[e.ID] = got
			for _, p := range compareReference(e, got) {
				t.Error(p)
			}
		})
	}

	// The checks must notice a lost entry and a lost expected result (SC-601 "makes it fail").
	t.Run("mutation", func(t *testing.T) {
		if len(entries) < 2 || len(entries[0].Expected) == 0 {
			t.Fatal("the manifest is too small to mutate")
		}
		dropped := slices.Clone(entries[1:])
		if len(checkReferenceSet(dropped, []string{entries[0].ID}, shipped)) == 0 {
			t.Error("dropping an entry that the pinned list names passes the checks")
		}
		short := entries[0]
		short.Expected = slices.Clone(short.Expected[1:])
		if len(compareReference(short, scans[short.ID])) == 0 {
			t.Error("dropping an expected result passes the comparison")
		}
	})
}

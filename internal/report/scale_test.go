package report

import (
	"bytes"
	"fmt"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/volodymyrdovhan/abri/internal/facts"
)

// scaledScan builds a scan of n findings and three facts per finding, every string long and
// hostile: escape sequences, markup, quotes and a bidirectional control, repeated so that each string
// is about 36 bytes times repeat.
func scaledScan(n, repeat int) facts.Scan {
	hostile := strings.Repeat("a\x1b[31m<script>x</script>&\"'\u202e\\", repeat)
	s := stateScan(stateRow{name: "scale", configured: true})
	s.Contexts = nil
	for i := 0; i < 20; i++ {
		s.Contexts = append(s.Contexts, facts.Context{ID: "c" + strconv.Itoa(i), Agent: "claude-code", ConfigHome: "~/.claude", Project: "~/p" + strconv.Itoa(i), Session: facts.SessionInteractive, Trusted: "true"})
	}
	consequences := []string{"personal-files", "secrets", "ai-permissions", "internet", "extensions"}
	for i := 0; i < n; i++ {
		ctx := "c" + strconv.Itoa(i%20)
		s.Findings = append(s.Findings, facts.Finding{
			ID: fmt.Sprintf("%016x", i), Rule: facts.RuleRef{ID: "CC-EXEC-001", Version: 3}, Title: hostile, Category: "execution", Context: ctx,
			Outcome: facts.OutcomeFinding, Severity: facts.SeverityHigh, Evidence: facts.EvidenceConfigured, Consequence: consequences[i%5],
			Explain:     facts.Explain{Simple: hostile, Technical: hostile, Expert: hostile},
			Sources:     []facts.FindingSource{{Path: hostile, Key: hostile, Scope: "user", Decides: true}, {Path: hostile, Key: "k" + strconv.Itoa(i)}},
			Limitations: []string{"limit " + strconv.Itoa(i)},
		})
		s.Facts = append(s.Facts,
			facts.NewFact(facts.KindMCPServer, ctx, "srv"+strconv.Itoa(i), map[string]any{"name": hostile, "applies": "yes", "source": hostile}, facts.Evidence{}),
			facts.NewFact(facts.KindInstruction, ctx, "project:s"+strconv.Itoa(i)+":CLAUDE.md", map[string]any{"kind": "instruction", "origin": "project", "path": hostile, "phase": "startup", "applies": "yes", "read": "present", "sourceId": "s" + strconv.Itoa(i)}, facts.Evidence{}),
			facts.NewFact(facts.KindComponentVersion, ctx, "version:plugin:"+strconv.Itoa(i), map[string]any{"component": "plugin", "name": hostile, "plugin": hostile, "state": "unknown", "version": "", "source": "none", "reason": "version-not-recorded", "contentIdentity": "none"}, facts.Evidence{}),
		)
	}
	return s
}

// renderAll renders the three outputs and returns their sizes and how long they took.
func renderAll(t *testing.T, s facts.Scan) (sizes [3]int, took time.Duration) {
	t.Helper()
	start := time.Now()
	var term bytes.Buffer
	if err := (Terminal{Versions: true}).Render(&term, s); err != nil {
		t.Fatal(err)
	}
	jsonReport, err := JSON(s)
	if err != nil {
		t.Fatal(err)
	}
	htmlReport, err := HTML(s)
	if err != nil {
		t.Fatal(err)
	}
	took = time.Since(start)
	t.Logf("terminal %d bytes, JSON %d bytes, HTML %d bytes in %v", term.Len(), len(jsonReport), len(htmlReport), took)
	return [3]int{term.Len(), len(jsonReport), len(htmlReport)}, took
}

// best is the shortest of three renderings, which absorbs the noise of a shared machine.
func best(t *testing.T, s facts.Scan) (sizes [3]int, took time.Duration) {
	t.Helper()
	took = time.Hour
	for range 3 {
		var d time.Duration
		sizes, d = renderAll(t, s)
		took = min(took, d)
	}
	return sizes, took
}

// TestSC410Scaling checks that the cost of the three outputs grows in proportion to the scan: a
// scan twice the size gives outputs at most 2.2 times as large in at most 3 times the time, and a
// scan at the limits of hostile input renders within two seconds (spec NFR-402, SC-410).
func TestSC410Scaling(t *testing.T) {
	small, smallTime := best(t, scaledScan(250, 5))
	large, largeTime := best(t, scaledScan(500, 5))
	for i, name := range []string{"terminal", "JSON", "HTML"} {
		if ratio := float64(large[i]) / float64(small[i]); ratio > 2.2 {
			t.Errorf("%s: doubling the scan multiplies the size by %.2f, want at most 2.2", name, ratio)
		}
	}
	if ratio := float64(largeTime) / float64(smallTime); ratio > 3 {
		t.Errorf("doubling the scan multiplies the time by %.2f (%v to %v), want at most 3", ratio, smallTime, largeTime)
	}

	// 400 findings with 1,200 facts, each string 180 bytes: about 5 MB of output in the three reports,
	// many times a real report. The shortest of three renderings is compared, as above, because the
	// packages of a CI run share the machine, and the limit widens under the race detector.
	_, took := best(t, scaledScan(400, 5))
	if limit := raceSlowdown * 2 * time.Second; took > limit {
		t.Errorf("a scan of 400 findings with 1,200 facts and long hostile strings takes %v, want at most %v", took, limit)
	}
}

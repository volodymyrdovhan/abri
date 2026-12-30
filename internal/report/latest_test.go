package report

import (
	"bytes"
	"strings"
	"testing"
	"time"

	"github.com/volodymyrdovhan/abri/internal/facts"
)

// TestFR013LatestEscaping checks that a hostile value in the latest section reaches no output raw.
func TestFR013LatestEscaping(t *testing.T) {
	hostile := "a\x1b[2J\u202e<script>"
	at := time.Date(2026, 12, 29, 10, 0, 0, 0, time.UTC)
	latest := &facts.LatestReport{Status: facts.LatestChecked, CheckedAt: &at, Hosts: []string{"pypi.org"}, Packages: []facts.LatestPackage{
		{Registry: hostile, Name: hostile, Pinned: hostile, Latest: hostile, Result: facts.ResultOlder},
	}}
	var terminal bytes.Buffer
	if err := (Terminal{Latest: latest}).Render(&terminal, facts.Scan{}); err != nil {
		t.Fatal(err)
	}
	page, err := HTMLWithLatest(facts.Scan{}, latest)
	if err != nil {
		t.Fatal(err)
	}
	data, err := JSONWithLatest(facts.Scan{}, latest)
	if err != nil {
		t.Fatal(err)
	}
	for name, out := range map[string]string{"terminal": terminal.String(), "html": string(page), "json": string(data)} {
		if strings.ContainsAny(out, "\x1b\u202e") || name != "terminal" && strings.Contains(out, "a\x1b") {
			t.Errorf("%s holds a raw control character", name)
		}
		if name == "html" && strings.Contains(out, "<script>") {
			t.Errorf("%s holds raw markup", name)
		}
	}
	if !strings.Contains(terminal.String(), `\x1b[2J\u202e`) {
		t.Errorf("the terminal does not show the escapes:\n%s", terminal.String())
	}
}

// TestFR013LatestReasons checks that every result and reason has words.
func TestFR013LatestReasons(t *testing.T) {
	for _, result := range facts.LatestResults() {
		if latestResults[result] == "" {
			t.Errorf("no words for %q", result)
		}
	}
	for _, reason := range facts.LatestReasons() {
		if latestReasons[reason] == "" {
			t.Errorf("no words for %q", reason)
		}
	}
}

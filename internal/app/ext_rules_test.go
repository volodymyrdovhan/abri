package app_test

import (
	"encoding/json"
	"os"
	"regexp"
	"strings"
	"testing"

	"github.com/volodymyrdovhan/abri/internal/facts"
)

// extItems are the item labels of the CC-EXT-001 finding of the user's interactive context, or of
// the first context that has one, with its outcome.
func extFinding(scan facts.Scan) (facts.Outcome, []string) {
	for _, f := range scan.Findings {
		if f.Rule.ID != "CC-EXT-001" {
			continue
		}
		var labels []string
		for _, it := range f.Items {
			labels = append(labels, it.Label)
		}
		return f.Outcome, labels
	}
	return "", nil
}

// TestFR6B08Fixtures proves CC-EXT-001 on whole scans: each capability has a positive case, nothing
// is listed where no extension applies, and an extension whose applicability is undecided is listed
// as unknown, never as a capability (spec FR-6B08, SC-6B05).
func TestFR6B08Fixtures(t *testing.T) {
	tests := []struct {
		fixture string
		want    facts.Outcome
		item    string // text one item label holds
	}{
		{"ext-stdio-server", facts.OutcomeFinding, "starts a program on this computer when it connects"},
		{"mcp-https", facts.OutcomeFinding, "connects to a remote endpoint"},
		{"ext-command-hook", facts.OutcomeFinding, "runs a command when its event happens"},
		{"hook-http-external", facts.OutcomeFinding, "sends its event, with the tool input, to a web address"},
		{"ext-skill-tools", facts.OutcomeFinding, "pre-approves tools without asking while it runs"},
		{"ext-skill-shell", facts.OutcomeFinding, "runs shell commands when it is invoked"},
		{"plugin-mcp-https", facts.OutcomeFinding, "connects to a remote endpoint"},
		{"ext-project-server-trust-unknown", facts.OutcomeUnknown, "starts a program"},
		{"mcp-managed-mdm-unknown", facts.OutcomeUnknown, ""},
		{"guard-ssh-default-mode", "", ""},
		{"mcp-disabled-http", "", ""},
		{"empty-home-absent", "", ""},
	}
	for _, tt := range tests {
		t.Run(tt.fixture, func(t *testing.T) {
			t.Parallel()
			scan := runFixture(t, tt.fixture).scan
			got, labels := extFinding(scan)
			if got != tt.want {
				t.Fatalf("CC-EXT-001 outcome %q, want %q (items %v)", got, tt.want, labels)
			}
			if tt.item != "" && !strings.Contains(strings.Join(labels, "\n"), tt.item) {
				t.Errorf("items %v lack %q", labels, tt.item)
			}
		})
	}
}

// TestFR6B08UnknownIsNotAPositiveItem checks that an extension of undecided applicability is never
// listed in a finding as a capability that holds: its finding is an unknown outcome.
func TestFR6B08UnknownIsNotAPositiveItem(t *testing.T) {
	scan := runFixture(t, "ext-project-server-trust-unknown").scan
	for _, f := range scan.Findings {
		if f.Rule.ID == "CC-EXT-001" && f.Outcome == facts.OutcomeFinding {
			t.Errorf("an undecided extension was reported as a capability: %+v", f)
		}
	}
}

// TestFR6B08Canaries checks that no command, URL or header of an extension reaches a CC-EXT-001
// finding: the fixtures that plant canaries in servers and hooks (the phase 3 canary fixtures) are
// scanned and every canary value is searched for in the extension findings, whole (spec SC-6B05).
func TestFR6B08Canaries(t *testing.T) {
	data, err := os.ReadFile("../../testdata/canaries.yaml")
	if err != nil {
		t.Fatal(err)
	}
	line := regexp.MustCompile(`fixture: (canary-3a-[a-z]+), kind: (?:header-argument|url-password|settings-env), value: ([A-Za-z0-9]+)`)
	values := map[string][]string{}
	for _, m := range line.FindAllStringSubmatch(string(data), -1) {
		values[m[1]] = append(values[m[1]], m[2])
	}
	if len(values) == 0 {
		t.Fatal("no extension canaries in the manifest")
	}
	for fixture, canaries := range values {
		t.Run(fixture, func(t *testing.T) {
			t.Parallel()
			scan := runFixture(t, fixture).scan
			var ext []facts.Finding
			for _, f := range scan.Findings {
				if f.Rule.ID == "CC-EXT-001" {
					ext = append(ext, f)
				}
			}
			data, _ := json.Marshal(ext)
			for _, c := range canaries {
				if strings.Contains(string(data), c) {
					t.Errorf("canary %s reached a CC-EXT-001 finding", c)
				}
			}
		})
	}
}

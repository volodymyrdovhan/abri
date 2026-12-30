package app_test

import (
	"slices"
	"strings"
	"testing"

	"github.com/volodymyrdovhan/abri/internal/facts"
)

// trustOf returns the interactive context of the scan's only named project.
func trustOf(t *testing.T, scan facts.Scan) facts.Context {
	t.Helper()
	for _, c := range scan.Contexts {
		if c.Project != "" && c.Session == facts.SessionInteractive {
			return c
		}
	}
	t.Fatal("no interactive project context in the scan")
	return facts.Context{}
}

// TestSC6B01TrustMatrix proves each row of the spec's trust matrix: the documentation puts the
// trust of a pinned configuration home in the .claude.json inside it, so an absent entry there
// means "not trusted", and a missing file means unknown (spec FR-6B01, research P114, P115).
func TestSC6B01TrustMatrix(t *testing.T) {
	tests := []struct {
		fixture string
		trusted string
		reason  facts.Reason
		// state is the display path of the state file the trust rests on.
		state string
	}{
		{"trust-state-missing", "unknown", facts.ReasonStateFileNotFound, "~/.claude.json"},
		{"repo-headless-trusted", "true", "", "~/.claude.json"},
		{"repo-interactive-untrusted", "false", "", "~/.claude.json"},
		{"trust-pinned-no-entry", "false", "", "~/work-claude/.claude.json"},
		{"trust-pinned-true", "true", "", "~/work-claude/.claude.json"},
		{"trust-pinned-false", "false", "", "~/work-claude/.claude.json"},
		{"trust-pinned-state-missing", "unknown", facts.ReasonStateFileNotFound, "~/work-claude/.claude.json"},
	}
	for _, tt := range tests {
		t.Run(tt.fixture, func(t *testing.T) {
			t.Parallel()
			scan := runFixture(t, tt.fixture).scan
			ctx := trustOf(t, scan)
			if ctx.Trusted != tt.trusted || ctx.TrustReason != tt.reason {
				t.Fatalf("trust = %q (%q), want %q (%q)", ctx.Trusted, ctx.TrustReason, tt.trusted, tt.reason)
			}
			var pinned, other []string
			for _, s := range scan.Sources {
				if !strings.HasSuffix(s.Path, ".claude.json") {
					continue
				}
				if s.Path == tt.state {
					pinned = append(pinned, s.Path)
				} else {
					other = append(other, s.Path)
				}
			}
			if len(pinned) == 0 && tt.trusted != "unknown" {
				t.Fatalf("the state file %s is not among the sources: %v", tt.state, other)
			}
			if tt.trusted != "unknown" && slices.Contains(other, "~/.claude.json") && strings.HasPrefix(tt.state, "~/work-claude") {
				t.Fatalf("a pinned home's trust must not read the default state file: %v", other)
			}
		})
	}
}

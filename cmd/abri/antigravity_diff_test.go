package main

import (
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/volodymyrdovhan/abri/internal/facts"
	"github.com/volodymyrdovhan/abri/internal/schematest"
)

// A scan, a rescan and `abri diff` of an invented Antigravity home show what changed in it and in
// which direction, and nothing about another agent (spec v0.1-9 SC-005).
func TestAntigravityChangeAndDirection(t *testing.T) {
	const (
		settings = ".gemini/antigravity-cli/settings.json"
		servers  = ".gemini/config/mcp_config.json"
		strict   = `{"agentMode": "", "toolPermission": "strict"}`
		always   = `{"agentMode": "", "toolPermission": "always-proceed"}`
		review   = `{"agentMode": ""}`
	)
	type files map[string]string
	for _, tt := range []struct {
		name          string
		before, after files
		// want is the direction of the first entry of each kind; none means no entry at all.
		want map[string]facts.Direction
	}{
		{"wider", files{settings: strict}, files{settings: always}, map[string]facts.Direction{
			facts.KindPermissionMode: facts.DirectionWidened, facts.KindCapabilityShell: facts.DirectionWidened,
			facts.KindCapabilityNetwork: facts.DirectionWidened, facts.KindCapabilityFileEdit: facts.DirectionWidened,
			facts.KindCapabilityFileRead: facts.DirectionWidened,
		}},
		{"narrower", files{settings: always}, files{settings: strict}, map[string]facts.Direction{
			facts.KindPermissionMode: facts.DirectionNarrowed, facts.KindCapabilityShell: facts.DirectionNarrowed,
			facts.KindCapabilityNetwork: facts.DirectionNarrowed, facts.KindCapabilityFileEdit: facts.DirectionNarrowed,
			facts.KindCapabilityFileRead: facts.DirectionNarrowed,
		}},
		// Auto mode may be on, which no file shows, so the direction is not known either.
		{"mode removed", files{settings: review}, files{settings: `{}`}, map[string]facts.Direction{
			facts.KindPermissionMode: facts.DirectionUnknown, facts.KindCapabilityShell: facts.DirectionUnknown,
			facts.KindSandbox: facts.DirectionUnknown,
		}},
		{"server added", files{settings: review}, files{settings: review, servers: `{"mcpServers": {"a": {"command": "/opt/a"}}}`}, map[string]facts.Direction{
			facts.KindMCPServer: facts.DirectionWidened,
		}},
		{"folder opened to edits", files{settings: `{"agentMode": "accept-edits"}`}, files{settings: `{"agentMode": "accept-edits", "permissions": {"allow": ["write_file(/srv)"]}}`}, map[string]facts.Direction{
			facts.KindCapabilityFileEdit: facts.DirectionWidened,
		}},
		{"nothing", files{settings: review}, files{settings: review}, nil},
	} {
		t.Run(tt.name, func(t *testing.T) {
			h := tracked(t)
			h.putFile(t, "work/README.md", "x")
			project := filepath.Join(h.home, "work")
			put := func(fs files) {
				for name, content := range fs {
					h.putFile(t, name, content)
				}
			}
			put(tt.before)
			h.firstScan(t, "--project", project)
			put(tt.after)
			h.d.now = func() time.Time { return time.Date(2026, 12, 26, 12, 0, 0, 0, time.UTC) }
			dir := h.tree(t)
			scanJSON, diffJSON := filepath.Join(dir, "scan.json"), filepath.Join(dir, "diff.json")
			h.firstScan(t, "--project", project, "--json", scanJSON)
			code, terminal, stderr := h.run("diff", "--project", project, "--json", diffJSON)
			if code != exitOK || stderr != "" {
				t.Fatalf("diff: exit %d, stderr %q", code, stderr)
			}
			if n := strings.Count(terminal, "~/work\n"); n != 1 {
				t.Errorf("the project is named %d times:\n%s", n, terminal)
			}
			got, scanned := diffDocument(t, diffJSON).Changes, changesOf(t, scanJSON)
			if got.Comparable != facts.ComparableYes || !reflect.DeepEqual(got, scanned) {
				t.Errorf("the diff is not the second scan's change report:\n%+v\n%+v", got, scanned)
			}
			if err := schematest.Valid(t, schematest.ChangesSchema(t), []byte(mustRead(t, diffJSON))); err != nil {
				t.Error(err)
			}
			for _, ch := range got.Changes {
				if !strings.HasPrefix(ch.Context, facts.AgentAntigravity+"/") {
					t.Errorf("a change outside Antigravity: %+v", ch)
				}
			}
			if tt.want == nil && len(got.Changes) > 0 {
				t.Errorf("changes without a change: %+v", got.Changes)
			}
			for kind, direction := range tt.want {
				i := slices.IndexFunc(got.Changes, func(ch facts.Change) bool { return ch.Kind == kind })
				if i < 0 {
					t.Errorf("no %s entry in %+v", kind, got.Changes)
				} else if ch := got.Changes[i]; ch.Direction != direction {
					t.Errorf("%s is %s (%s), want %s", kind, ch.Direction, ch.DirectionReason, direction)
				}
			}
			if len(tt.want) > 0 && !strings.Contains(terminal, "Antigravity") {
				t.Errorf("the terminal does not name the agent:\n%s", terminal)
			}
		})
	}
}

package interpret

import (
	"testing"
	"time"

	"github.com/volodymyrdovhan/abri/internal/agents/codex"
	"github.com/volodymyrdovhan/abri/internal/facts"
)

// A sandbox that may not start makes the mode unknown, not the folders the files make writable.
func TestWritableRootsOfAnUnverifiedSandbox(t *testing.T) {
	for _, tc := range []struct {
		name    string
		mode    string
		host    bool
		applies string
		reason  string
	}{
		{"verified", "workspace-write", false, "yes", ""},
		{"unverified", "workspace-write", true, "unknown", string(facts.ReasonSandboxUnverified)},
		{"read-only", "read-only", true, "", ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			user := codex.Document{
				Source:   facts.Source{ID: "u", State: facts.StatePresent},
				Settings: codex.Settings{SandboxMode: &tc.mode, WritableRoots: []string{"/srv/shared"}},
			}
			res := Interpret(codex.Collected{Profile: facts.StateNotFound, Homes: []codex.Home{{Path: "~/.codex", User: user}}}, Options{Now: time.Unix(0, 0).UTC(), HostSandbox: tc.host})
			var found []facts.Fact
			for _, f := range res.Facts {
				if f.Kind == facts.KindDirectoryAdditional {
					found = append(found, f)
				}
			}
			if tc.applies == "" {
				if len(found) != 0 {
					t.Fatalf("facts: %+v", found)
				}
				return
			}
			reason := ""
			if len(found) == 1 {
				reason, _ = found[0].Attrs["reason"].(string)
			}
			if len(found) != 1 || found[0].Attrs["path"] != "/srv/shared" || found[0].Attrs["applies"] != tc.applies || reason != tc.reason {
				t.Fatalf("facts: %+v", found)
			}
		})
	}
}

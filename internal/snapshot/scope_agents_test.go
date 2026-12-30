package snapshot

import (
	"slices"
	"testing"

	"github.com/volodymyrdovhan/abri/internal/facts"
)

// The default home of Codex or Antigravity adds nothing to a scope, so its key is the one from before Codex; any
// other selection is labelled, has its own key and falls back to the unlabelled one.
func TestScopeKeyOfAgentHomes(t *testing.T) {
	homes, projects := []string{"/u/.claude"}, []string{"/u/work"}
	for _, label := range []string{facts.CodexHomeScope, facts.AntigravityHomeScope} {
		labelled := append(slices.Clone(homes), label+"/u/other")
		if ScopeKey(labelled, projects) == ScopeKey(homes, projects) {
			t.Errorf("%s: a labelled home does not change the key", label)
		}
		rest, ok := Unlabelled(labelled)
		if !ok || ScopeKey(rest, projects) != ScopeKey(homes, projects) {
			t.Errorf("unlabelled %q, %v", rest, ok)
		}
	}
	if _, ok := Unlabelled(homes); ok {
		t.Error("Claude Code homes alone are unlabelled already")
	}
}

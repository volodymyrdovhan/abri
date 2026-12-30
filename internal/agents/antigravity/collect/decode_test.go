package collect

import (
	"testing"

	"github.com/volodymyrdovhan/abri/internal/agents/antigravity"
)

// A rule without a target is one the CLI cannot parse, which it ignores.
func TestRuleWithoutTarget(t *testing.T) {
	for _, text := range []string{"command( )", "command()", "unsandboxed(\t)", "read_file( )", "read_url( )", "mcp( )"} {
		if r, ok := rule(text, antigravity.DecisionAllow, nil); ok {
			t.Errorf("%q gives %+v", text, r)
		}
	}
}

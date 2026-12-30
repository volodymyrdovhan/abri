package interpret

import (
	"slices"
	"strings"

	"github.com/volodymyrdovhan/abri/internal/agents/claudecode"
)

// Permission rule lists.
const (
	listAllow = "allow"
	listAsk   = "ask"
	listDeny  = "deny"
)

// toolRule is one permission rule of a tool other than Bash, such as Read(~/.ssh/**), a bare
// WebFetch or WebFetch(domain:example.com).
type toolRule struct {
	text string
	tool string
	spec string
	// bare is true for the tool alone, or with (*): it matches every use.
	bare bool
	list string
	l    layer
}

// parseToolRule splits a rule into its tool and specifier. A rule that is not of the form
// Tool or Tool(spec) has no tool.
func parseToolRule(text string) (tool, spec string, bare, ok bool) {
	open := strings.IndexByte(text, '(')
	if open < 0 {
		return text, "", true, text != ""
	}
	if open == 0 || !strings.HasSuffix(text, ")") {
		return "", "", false, false
	}
	spec = text[open+1 : len(text)-1]
	return text[:open], spec, spec == "" || spec == "*", true
}

// rulesOf returns the rules of the given tools in the given list, across the layers, highest
// layer first. A list that is not read contributes nothing; callers decide what an unread list
// means.
func rulesOf(ls []layer, list string, tools ...string) []toolRule {
	var out []toolRule
	for _, l := range ls {
		var items []string
		switch list {
		case listAllow:
			items = l.s.Allow.Items
		case listAsk:
			items = l.s.Ask.Items
		case listDeny:
			items = l.s.Deny.Items
		}
		for _, text := range items {
			if tool, spec, bare, ok := parseToolRule(text); ok && slices.Contains(tools, tool) {
				out = append(out, toolRule{text: text, tool: tool, spec: spec, bare: bare, list: list, l: l})
			}
		}
	}
	return out
}

// pathEntry resolves a Read or Edit rule's specifier against the file it was written in.
func (r toolRule) pathEntry() claudecode.PathEntry {
	return r.l.s.Bases.Rule(r.spec)
}

// webFetchHost is the host of a WebFetch(domain:host) rule, or "" for any other form.
func (r toolRule) webFetchHost() string {
	host, _ := strings.CutPrefix(r.spec, "domain:")
	if r.tool != "WebFetch" || host == r.spec {
		return ""
	}
	return host
}

// Tools whose permission rules the 2b resolvers read.
var (
	editTools = []string{"Edit", "Write", "NotebookEdit", "MultiEdit"}
	readTools = []string{"Read"}
)

package report

import (
	"encoding/json"
	"slices"
	"strings"

	"github.com/volodymyrdovhan/abri/internal/facts"
)

// contextMark stands for a finding's own context in its texts while findings are compared, so two
// findings that differ only in the context they were evaluated in have the same key.
const contextMark = "\x00context\x00"

// mergeContexts joins the findings of the scan that differ only in their context, such as one MCP
// server found in interactive sessions and in claude -p runs, into the first of them, and says for
// each joined finding where it applies. The scan itself keeps one finding per context; this only
// changes what the terminal and the HTML show. A coverage finding is about one configuration home
// and is never joined.
func mergeContexts(found []facts.Finding, contexts map[string]facts.Context) ([]facts.Finding, map[string]string) {
	out := make([]facts.Finding, 0, len(found))
	where := map[string]string{}
	index := map[string]int{}
	joined := map[string][]facts.Context{}
	for _, f := range found {
		c, ok := contexts[f.Context]
		if !ok || f.Category == coverageCategory {
			out = append(out, f)
			continue
		}
		key := mergeKey(f, c)
		if at, seen := index[key]; seen {
			id := out[at].ID
			joined[id] = append(joined[id], c)
			continue
		}
		index[key] = len(out)
		joined[f.ID] = []facts.Context{c}
		out = append(out, f)
	}
	for i, f := range out {
		cs := joined[f.ID]
		if len(cs) < 2 {
			continue
		}
		in, own := describeAll(cs), cs[0].Describe()
		out[i].Explain = facts.Explain{
			Simple:    strings.ReplaceAll(f.Explain.Simple, own, in),
			Technical: strings.ReplaceAll(f.Explain.Technical, own, in),
			Expert:    strings.ReplaceAll(f.Explain.Expert, own, in),
		}
		where[f.ID] = in
	}
	return out, where
}

// mergeKey is everything about a finding but its id and context. The explanations are compared with
// the context's own description replaced, so a text that names the context still matches.
func mergeKey(f facts.Finding, c facts.Context) string {
	own := c.Describe()
	mark := func(text string) string { return strings.ReplaceAll(text, own, contextMark) }
	type item struct {
		Subject, Label, Detail string
		Sources                []facts.FindingSource
	}
	items := make([]item, len(f.Items))
	for i, it := range f.Items {
		items[i] = item{it.Subject, it.Label, it.Detail, it.Sources}
	}
	f.Explain = facts.Explain{Simple: mark(f.Explain.Simple), Technical: mark(f.Explain.Technical), Expert: mark(f.Explain.Expert)}
	key, err := json.Marshal(struct {
		Finding facts.Finding
		Items   []item
	}{withoutContext(f), items})
	if err != nil {
		return f.ID
	}
	return string(key)
}

// withoutContext blanks what only the context decides: the ids and the context.
func withoutContext(f facts.Finding) facts.Finding {
	f.ID, f.Context, f.Items = "", "", nil
	return f
}

// describeAll says where a joined finding applies: the account or project once, then its kinds of
// session, interactive first, as "your account, interactive sessions and claude -p runs".
func describeAll(cs []facts.Context) string {
	var who []string
	sessions := map[string][]facts.Session{}
	for _, c := range cs {
		w := c.Who()
		if !slices.Contains(who, w) {
			who = append(who, w)
		}
		if !slices.Contains(sessions[w], c.Session) {
			sessions[w] = append(sessions[w], c.Session)
		}
	}
	parts := make([]string, len(who))
	for i, w := range who {
		// Interactive first, whatever order the contexts came in.
		slices.SortStableFunc(sessions[w], func(a, b facts.Session) int {
			return strings.Compare(string(b), string(a))
		})
		names := make([]string, len(sessions[w]))
		for j, s := range sessions[w] {
			names[j] = s.Describe()
		}
		parts[i] = w + ", " + strings.Join(names, " and ")
	}
	return strings.Join(parts, "; ")
}

// placed is an inventory entry and where it applies.
type placed struct {
	fact facts.Fact
	in   string
}

// placeEntries joins the facts of an inventory whose lines differ only in their context, such as one
// MCP server in interactive sessions and in claude -p runs, into the first of them, in order. key
// is the line without its context. Two identical lines of one context are two entries: they are
// two servers or hooks, and only a line of another context joins an entry.
func placeEntries[K comparable](list []facts.Fact, contexts map[string]facts.Context, key func(facts.Fact) K) []placed {
	var out []placed
	var joined [][]facts.Context
	index := map[K][]int{}
	for _, f := range list {
		c, ok := contexts[f.Context]
		if !ok {
			out = append(out, placed{f, describe(contexts, f.Context)})
			joined = append(joined, nil)
			continue
		}
		k := key(f)
		at := slices.IndexFunc(index[k], func(i int) bool {
			return !slices.ContainsFunc(joined[i], func(o facts.Context) bool { return o.ID == c.ID })
		})
		if at >= 0 {
			joined[index[k][at]] = append(joined[index[k][at]], c)
			continue
		}
		index[k] = append(index[k], len(out))
		out = append(out, placed{f, c.Describe()})
		joined = append(joined, []facts.Context{c})
	}
	for i := range out {
		if len(joined[i]) > 1 {
			out[i].in = describeAll(joined[i])
		}
	}
	return out
}

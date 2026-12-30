package interpret

import (
	"slices"
	"strings"

	"github.com/volodymyrdovhan/abri/internal/agents/claudecode"
	"github.com/volodymyrdovhan/abri/internal/facts"
)

// routeSets are the possible results of each route to one credential category (spec FR-6B02):
// the file tools, the commands of the file-reader table, and any other command. A route's set is
// the union over the category's locations that exist; a location whose existence or readability
// could not be decided adds unknown to every route. stands says who stands in the way of the
// category (spec FR-6B03).
type routeSets struct {
	tools, readers, commands resultSet
	stands                   string
}

// standsMaybeOpen says a route may run without asking if auto mode is available to the account,
// and is otherwise left to a prompt or a refusal: the read is allowed or not, depending on a fact
// no file shows (spec FR-6B02, research S23).
const standsMaybeOpen = "maybe-open"

// standsOf says who stands in the way of one location. A route that is certainly allowed makes it
// open. A route that is allowed or not, with nothing undecided, makes it maybe-open. Otherwise it
// is the summary of every result together, where a known prompt or reviewer is reported beside an
// undecided member.
func standsOf(tools, readers, commands resultSet) string {
	all := tools.union(readers).union(commands)
	for _, route := range []resultSet{tools, readers, commands} {
		if len(route) == 1 && route[0] == resultAllowed {
			return standsOpen
		}
	}
	if all.has(resultAllowed) {
		if all.has(resultUnknown) {
			return standsUnknown
		}
		return standsMaybeOpen
	}
	return summarise(all)
}

// joinRoutes joins the route sets computed with the sandbox's automatic approval on and off (phase
// 6c FR-6C01): a route whose sets are equal keeps them, a route whose sets differ is unknown, and
// who stands in the way is unknown unless both branches agree.
func joinRoutes(on, off routeSets) routeSets {
	join := func(a, b resultSet) resultSet {
		if slices.Equal(a, b) {
			return b
		}
		return newSet(resultUnknown)
	}
	out := routeSets{tools: join(on.tools, off.tools), readers: join(on.readers, off.readers), commands: join(on.commands, off.commands), stands: off.stands}
	if on.stands != off.stands {
		out.stands = standsUnknown
	}
	return out
}

// sensitiveRoutes computes the route sets of one category from the same decisions CC-FILE-001 reads:
// a Read deny rule stops the file tools and the file-reader commands but not other commands, the
// sandbox stops a command it covers, and what is left is the mode's prompt, reviewer or refusal.
// The category's summary takes the most exposed of its locations: open, then maybe-open, then the
// prompts and reviewers over every location, then unknown, then none.
func (in interpreter) sensitiveRoutes(c categoryFact, x sensitiveInput) routeSets {
	var rs routeSets
	var prompts resultSet
	open, maybe, unknown := false, false, false
	for _, loc := range c.locations {
		if loc.State == facts.StateNotFound {
			continue
		}
		if loc.State == facts.StateUnknown || loc.Readable != claudecode.ReadableYes {
			u := newSet(resultUnknown)
			rs.tools, rs.readers, rs.commands = rs.tools.union(u), rs.readers.union(u), rs.commands.union(u)
			unknown = true
			continue
		}
		// A Read deny rule stops the file tools and the file-reading commands, not other commands.
		denied := len(readDenied(loc, x.ls)) > 0
		shell := in.viaShell(loc, x)
		tools := in.toolsRoute(loc, x, denied)
		// A reading command is a command: it runs wherever any command does, and a Read deny rule
		// stops it besides.
		readers := in.commandRoute(loc, x, in.viaFileReader(loc, x).better(shell), denied)
		commands := in.commandRoute(loc, x, shell, false)
		rs.tools, rs.readers, rs.commands = rs.tools.union(tools), rs.readers.union(readers), rs.commands.union(commands)
		switch s := standsOf(tools, readers, commands); s {
		case standsOpen:
			open = true
		case standsMaybeOpen:
			maybe = true
		case standsUnknown:
			unknown = true
		case standsNone:
		default:
			prompts = prompts.union(tools).union(readers).union(commands)
		}
	}
	switch {
	case open:
		rs.stands = standsOpen
	case maybe:
		rs.stands = standsMaybeOpen
	case len(prompts) > 0:
		rs.stands = summarise(prompts)
	case unknown:
		rs.stands = standsUnknown
	default:
		rs.stands = standsNone
	}
	return rs
}

// toolsRoute is the result of reading one location with the file tools; denied says a Read deny rule
// covers it.
func (in interpreter) toolsRoute(loc claudecode.Sensitive, x sensitiveInput, denied bool) resultSet {
	if denied {
		return newSet(resultDenied)
	}
	switch r := in.viaFileTools(loc, x); r.v {
	case triYes:
		return newSet(resultAllowed)
	case triUnknown:
		if !x.fr.autoOnly {
			return newSet(resultUnknown)
		}
	case triNo:
		// The read block refuses reads outside the working directories in every mode (research S22).
		switch x.fr.blocked {
		case triYes:
			return newSet(resultDenied)
		case triUnknown:
			return newSet(resultDenied, resultUnknown)
		case triNo:
		}
	}
	return fileReadResults(x.mode, x.session).refuse(x.mode.promptsRefused)
}

// fileReadResults is the set of results for a file-tool read outside the working directories that
// no rule grants, before a refusal. Auto mode runs such a read without a prompt (research S23), so
// where auto mode may or may not be available the read is allowed or follows Manual mode.
func fileReadResults(mode modeResult, session facts.Session) resultSet {
	prompt := promptResult(session)
	switch {
	case mode.effective == effectiveUnknown:
		return newSet(resultUnknown)
	case mode.start == modeBypass:
		return newSet(resultAllowed)
	case mode.start == modeDontAsk:
		return newSet(resultDenied)
	case mode.start == modeAuto && mode.effective == effectiveDepends:
		return prompt.union(newSet(resultAllowed))
	case mode.start == modeAuto:
		return newSet(resultAllowed)
	}
	return prompt
}

// commandRoute is the result of reading one location with a command. reach is the route's own
// answer to "can it read without asking" (viaShell or viaFileReader); a Read deny rule also stops
// a file-reader command (research S21, S44), which is what denied says for the commands that read
// files. Otherwise the command is one no rule grants, so its result is the residual set, unless the
// sandbox stops the read after it is approved.
func (in interpreter) commandRoute(loc claudecode.Sensitive, x sensitiveInput, reach reachOf, denied bool) resultSet {
	if denied {
		return newSet(resultDenied)
	}
	base := x.shell.residual
	switch reach.v {
	case triYes:
		return newSet(resultAllowed)
	case triUnknown:
		return withoutAllowed(base).union(newSet(resultUnknown))
	case triNo:
	}
	if x.sb.state == sandboxYes || x.sb.state == sandboxNetworkOnly {
		switch blocked, _ := in.sandboxBlocks(loc, x); blocked {
		case triYes:
			return blockify(base)
		case triUnknown:
			return withoutAllowed(base).union(newSet(resultUnknown))
		case triNo:
		}
	}
	return withoutAllowed(base)
}

// blockify turns every result that would let the command run into blocked: after the person or the
// reviewer approves it, the sandbox still stops the read. A refusal and an undecided result stay.
func blockify(s resultSet) resultSet {
	var out resultSet
	for _, r := range s {
		switch r {
		case resultAllowed, resultAsks, resultReviewed:
			out = out.union(newSet(resultBlocked))
		default:
			out = out.union(newSet(r))
		}
	}
	return out
}

// withoutAllowed drops allowed from a set: a route that reach says cannot read without asking does
// not hold it.
func withoutAllowed(s resultSet) resultSet {
	var out resultSet
	for _, r := range s {
		if r != resultAllowed {
			out = out.union(newSet(r))
		}
	}
	return out
}

// blockedBy lists the Read deny rules that cover an existing location of the category, with the
// routes each one stops and the settings key that holds it (spec FR-6B07). The rule text is the
// reduced one the parse boundary produced.
func (in interpreter) blockedBy(c categoryFact, x sensitiveInput) []any {
	out := []any{}
	seen := map[string]bool{}
	for _, loc := range c.locations {
		if loc.State == facts.StateNotFound {
			continue
		}
		for _, r := range readDenyRules(loc, x.ls) {
			key := r.l.s.Source + "\x00" + r.text
			if seen[key] {
				continue
			}
			seen[key] = true
			out = append(out, map[string]any{
				"kind": "deny-rule", "rule": r.text, "routes": "the file tools and the file-reading commands",
				"source": r.l.s.Source, "key": "permissions.deny: " + r.text,
			})
		}
	}
	return out
}

// standsText says in plain words who stands in the way of a credential, for the item of a
// guardrail finding.
func standsText(stands string) string {
	switch stands {
	case standsPrompt:
		return "only your answer to a prompt stands in the way"
	case standsReviewer:
		return "only Claude Code's automatic reviewer stands in the way"
	case standsPromptOrReviewer:
		return "only your answer to a prompt, or Claude Code's automatic reviewer where it is on, stands in the way"
	case standsMaybeOpen:
		return "if auto mode is available to you, Claude Code can read it without asking; otherwise only your answer to a prompt stands in the way"
	case standsOpen:
		return "Claude Code can read it without asking"
	case standsNone:
		return "a deny rule, the sandbox or the refusal of prompts stops every route"
	}
	return "what stands in the way could not be decided"
}

// resultWords says what a result means for one route, in plain words.
var resultWords = map[string]string{
	resultAllowed:  "run without asking",
	resultAsks:     "need your answer to a prompt",
	resultReviewed: "go to the automatic reviewer",
	resultDenied:   "are refused",
	resultBlocked:  "are stopped by the sandbox",
	resultUnknown:  "could not be decided",
}

// words says what happens on each route, for the detail of an item: the file tools, the commands
// that read files and any other command, each with its possible results.
func (r routeSets) words() string {
	parts := make([]string, 0, 3)
	for _, route := range []struct {
		name string
		set  resultSet
	}{{"the file tools", r.tools}, {"file-reading commands", r.readers}, {"other commands", r.commands}} {
		if len(route.set) == 0 {
			continue
		}
		var means []string
		for _, res := range route.set {
			means = append(means, resultWords[res])
		}
		parts = append(parts, route.name+" "+strings.Join(means, " or "))
	}
	return strings.Join(parts, "; ")
}

// standsShort is standsText as a few words, for the label of an item.
func standsShort(stands string) string {
	switch stands {
	case standsPrompt:
		return "only a prompt stands in the way"
	case standsReviewer:
		return "only the automatic reviewer stands in the way"
	case standsPromptOrReviewer:
		return "a prompt or the automatic reviewer stands in the way"
	case standsMaybeOpen:
		return "may be read without asking if auto mode is available, otherwise only a prompt"
	case standsOpen:
		return "can be read without asking"
	case standsNone:
		return "every route is stopped"
	}
	return "what stands in the way could not be decided"
}

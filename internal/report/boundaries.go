package report

import (
	"encoding/json"
	"slices"
	"strings"

	"github.com/volodymyrdovhan/abri/internal/facts"
)

// Boundary kinds and states of the "Boundaries found" block (spec FR-6B07).
const (
	boundaryDenyRule       = "deny-rule"
	boundarySandbox        = "sandbox"
	boundaryPromptsRefused = "prompts-refused"
	boundaryAsksFirst      = "asks-first"
	boundaryManagedPolicy  = "managed-policy"

	boundaryInPlace  = "in-place"
	boundaryUnknown  = "unknown"
	boundaryNoneSeen = "none-found"
)

// BoundariesNote closes the block: what it lists is what the files show, and a session can
// override it.
const BoundariesNote = "A session started with another mode or a flag, or a mod where no managed policy applies, can override what is listed here, and Abri does not test that any of it works."

// Boundary is one thing the settings put between the agent and an action, as the files show it. An
// unknown boundary is listed as unknown, never as in place. The block gives no advice.
type Boundary struct {
	Kind  string `json:"kind"`
	State string `json:"state"`
	Label string `json:"label"`
	// Covers says what it stops, for a boundary that stops something.
	Covers  string                `json:"covers,omitempty"`
	Note    string                `json:"note,omitempty"`
	Sources []facts.FindingSource `json:"sources"`
}

// boundaryGroup is a set of contexts that show the same boundaries.
type boundaryGroup struct {
	agent string
	where string
	items []Boundary
}

// boundaryGroups lists the boundaries of every context, joining the contexts whose lists are the
// same, such as the interactive sessions and the claude -p runs of one account. A context that is
// not assessed has none. The order is the scan's.
func boundaryGroups(s facts.Scan) []boundaryGroup {
	var out []boundaryGroup
	index := map[string]int{}
	joined := [][]facts.Context{}
	ix := newBoundaryIndex(s)
	for _, c := range s.Contexts {
		items := ix.of(c)
		if len(items) == 0 {
			continue
		}
		// Two agents' boundaries are never joined, even when they read the same.
		key, err := json.Marshal(items)
		if err != nil {
			continue
		}
		key = append(key, c.Agent...)
		at, seen := index[string(key)]
		if !seen {
			at = len(out)
			index[string(key)] = at
			out = append(out, boundaryGroup{agent: c.Agent, items: items})
			joined = append(joined, nil)
		}
		joined[at] = append(joined[at], c)
	}
	for i := range out {
		out[i].where = describeAll(joined[i])
	}
	return out
}

// boundaryIndex is a scan's sources by id and its facts by context, built once so that the
// boundaries of every context do not each walk the whole scan.
type boundaryIndex struct {
	scan      facts.Scan
	paths     map[string]facts.Source
	byContext map[string][]facts.Fact
}

func newBoundaryIndex(s facts.Scan) boundaryIndex {
	ix := boundaryIndex{scan: s, paths: make(map[string]facts.Source, len(s.Sources)), byContext: map[string][]facts.Fact{}}
	for _, src := range s.Sources {
		ix.paths[src.ID] = src
	}
	for _, f := range s.Facts {
		ix.byContext[f.Context] = append(ix.byContext[f.Context], f)
	}
	return ix
}

// of lists the boundaries of one context: the deny rules that cover an existing credential
// location, the sandbox, prompts turned into refusals, and the managed policy of its home. A
// boundary whose state cannot be decided is listed as unknown.
func (ix boundaryIndex) of(c facts.Context) []Boundary {
	own := ix.byContext[c.ID]
	var out []Boundary
	if c.Agent == facts.AgentCodex {
		return append(codexBoundaries(own, ix.paths), managedBoundary(ix.scan, c)...)
	}
	if c.Agent == facts.AgentAntigravity {
		return antigravityBoundaries(own, ix.paths)
	}
	out = append(out, denyBoundaries(own, ix.paths)...)
	out = append(out, sandboxBoundary(own, ix.paths)...)
	out = append(out, promptBoundary(own, ix.paths)...)
	out = append(out, managedBoundary(ix.scan, c)...)
	return out
}

// sourcesOf turns references into finding sources, keeping those whose key passes keep.
func sourcesOf(refs []facts.SourceRef, paths map[string]facts.Source, keep func(string) bool) []facts.FindingSource {
	out := []facts.FindingSource{}
	for _, r := range refs {
		if !keep(r.Key) {
			continue
		}
		src := paths[r.Source]
		fs := facts.FindingSource{Path: src.Path, Key: r.Key, Scope: src.Scope, Decides: r.Decides, Absent: r.Absent}
		if !slices.Contains(out, fs) {
			out = append(out, fs)
		}
	}
	return out
}

// denyBoundaries lists each Read deny rule that covers an existing credential location, once, with
// the categories it covers. It covers the file tools and the commands of the file-reader table, not
// the shell in general. A deny list that could not be read is listed as unknown.
func denyBoundaries(own []facts.Fact, paths map[string]facts.Source) []Boundary {
	type rule struct {
		text, source, key string
		categories        []string
	}
	var rules []*rule
	for _, f := range own {
		if f.Kind != facts.KindResourceSensitive {
			continue
		}
		list, _ := f.Attrs["blockedBy"].([]any)
		for _, e := range list {
			m, ok := e.(map[string]any)
			if !ok {
				continue
			}
			text, _ := m["rule"].(string)
			source, _ := m["source"].(string)
			key, _ := m["key"].(string)
			at := slices.IndexFunc(rules, func(r *rule) bool { return r.text == text && r.source == source })
			if at < 0 {
				rules = append(rules, &rule{text: text, source: source, key: key})
				at = len(rules) - 1
			}
			if label := attr(f, "label"); label != "" && !slices.Contains(rules[at].categories, label) {
				rules[at].categories = append(rules[at].categories, label)
			}
		}
	}
	var out []Boundary
	for _, r := range rules {
		src := paths[r.source]
		out = append(out, Boundary{
			Kind: boundaryDenyRule, State: boundaryInPlace, Label: "Deny rule " + r.text,
			Covers:  "the file tools and the file-reading commands (cat, head, tail, sed, tee), for " + strings.Join(r.categories, ", "),
			Note:    "Other commands are not covered unless a sandbox blocks them.",
			Sources: []facts.FindingSource{{Path: src.Path, Key: r.key, Scope: src.Scope}},
		})
	}
	for _, f := range own {
		if f.Kind == facts.KindDenyRules && f.Attrs["denyKnown"] == false {
			out = append(out, Boundary{
				Kind: boundaryDenyRule, State: boundaryUnknown, Label: "A deny list could not be read",
				Note:    "A rule in it could cover a credential location, so none can be counted as missing or in place: " + reason(facts.Reason(attr(f, "reason"))) + ".",
				Sources: sourcesOf(f.Evidence.Sources, paths, func(string) bool { return true }),
			})
		}
	}
	return out
}

// sandboxBoundary is the sandbox, as configured: on, on for the network only, on with a retry
// outside it, or undecided. Off is no boundary.
func sandboxBoundary(own []facts.Fact, paths map[string]facts.Source) []Boundary {
	for _, f := range own {
		if f.Kind != facts.KindSandbox {
			continue
		}
		state := attr(f, "state")
		b := Boundary{Kind: boundarySandbox, State: boundaryInPlace, Sources: sourcesOf(f.Evidence.Sources, paths, func(k string) bool { return strings.HasPrefix(k, "sandbox.") })}
		switch state {
		case "yes":
			b.Label = "Sandbox, as configured"
			b.Covers = "commands Claude Code runs in it" + sandboxLimits(f)
		case "network-only":
			b.Label = "Sandbox for the network only, as configured"
			b.Covers = "the network access of commands; file isolation is off"
		case "partial":
			b.Label = "Sandbox, as configured, with a retry outside it"
			b.Covers = "commands Claude Code runs in it"
			b.Note = "A command it blocks can be retried outside it without asking."
		case "unknown":
			b.State = boundaryUnknown
			b.Label = "Whether the sandbox is on could not be decided"
			b.Note = reason(facts.Reason(attr(f, "reason"))) + "."
			b.Sources = sourcesOf(f.Evidence.Sources, paths, func(string) bool { return true })
			return []Boundary{b}
		default:
			return nil
		}
		if attr(f, "failIfUnavailable") != "yes" {
			b.Note = strings.TrimSpace(b.Note + " If it cannot start, commands run outside it (sandbox.failIfUnavailable is not true).")
		}
		return []Boundary{b}
	}
	return nil
}

// sandboxLimits says what the sandbox's reach facts add: reads outside the working folders blocked,
// the network held to an allow list.
func sandboxLimits(f facts.Fact) string {
	var parts []string
	if attr(f, "blockReads") == "yes" {
		parts = append(parts, "reads outside the working folders are blocked")
	}
	if attr(f, "strictAllowlist") == "yes" {
		parts = append(parts, "the network is held to the allowed hosts")
	}
	if len(parts) == 0 {
		return ""
	}
	return "; " + strings.Join(parts, "; ")
}

// promptBoundary is a prompt turned into a refusal: dontAsk mode, or denyInsteadOfPrompting. No
// other mode is a boundary. Undecided is listed as unknown.
func promptBoundary(own []facts.Fact, paths map[string]facts.Source) []Boundary {
	for _, f := range own {
		if f.Kind != facts.KindPermissionMode {
			continue
		}
		keep := func(k string) bool {
			return k == "permissions.defaultMode" || k == "permissions.denyInsteadOfPrompting" ||
				attr(f, "promptsRefused") == "unknown"
		}
		b := Boundary{Kind: boundaryPromptsRefused, State: boundaryInPlace, Sources: sourcesOf(f.Evidence.Sources, paths, keep)}
		switch {
		case attr(f, "promptsRefused") == "yes":
			b.Label = "Prompts are refused (permissions.denyInsteadOfPrompting is true)"
			b.Covers = "a call that would wait for your answer is denied"
			if attr(f, "effective") == "depends-on-auto-availability" || attr(f, "mode") == "auto" ||
				attr(f, "mode") == "plan" && attr(f, "planReview") != "no" {
				b.Note = "Claude Code's automatic reviewer can still approve a call where auto mode applies."
			}
		case attr(f, "mode") == "dontAsk":
			b.Label = "Prompts are refused (dontAsk mode)"
			b.Covers = "a call that would wait for your answer is denied"
		case attr(f, "promptsRefused") == "unknown":
			b.State = boundaryUnknown
			b.Label = "Whether prompts are refused could not be decided"
			b.Note = reason(facts.Reason(attr(f, "promptReason"))) + "."
		default:
			return nil
		}
		return []Boundary{b}
	}
	return nil
}

// managedBoundary is the managed policy of the context's home: found, none found, or unknown. It is
// a line of the block, not a finding.
func managedBoundary(s facts.Scan, c facts.Context) []Boundary {
	for _, h := range s.Scope.ConfigHomes {
		if h.Path != c.ConfigHome || h.Agent != "" && c.Agent != "" && h.Agent != c.Agent || !h.Assessed || h.Managed == nil {
			continue
		}
		m := h.Managed
		b := Boundary{Kind: boundaryManagedPolicy, Label: "Managed policy: " + managedText(m), Sources: []facts.FindingSource{}}
		switch m.State {
		case facts.StateNotFound:
			b.State = boundaryNoneSeen
		case facts.StateUnknown:
			b.State = boundaryUnknown
		case facts.StatePresent:
			b.State = boundaryInPlace
		}
		return []Boundary{b}
	}
	return nil
}

// codexBoundaries are what Codex's files put between it and an action: the command rules that
// forbid a prefix, its sandbox, and the refusal of a command that would have to leave it. An
// undecided one is listed as unknown, and an unknown one is never counted as in place.
func codexBoundaries(own []facts.Fact, paths map[string]facts.Source) []Boundary {
	all := func(string) bool { return true }
	var out []Boundary
	var mode, approval, network facts.Fact
	allowed, mayAllow := false, false
	for _, f := range own {
		switch f.Kind {
		case facts.KindSandbox:
			mode = f
		case facts.KindPermissionMode:
			approval = f
		case facts.KindCapabilityNetwork:
			network = f
		case facts.KindCommandRule:
			// An allow rule that could not be decided, or a file that was not read, may let a command out.
			decision := attr(f, "decision")
			mayAllow = mayAllow || attr(f, "effective") == "unknown" && (decision == "allow" || decision == "unknown")
			switch {
			case attr(f, "effective") == "allow" && attr(f, "applies") != "no":
				allowed = true
			case attr(f, "effective") == "forbidden" && attr(f, "decision") == "forbidden" && attr(f, "applies") == "yes":
				out = append(out, Boundary{
					Kind: boundaryDenyRule, State: boundaryInPlace, Label: "Command rule forbids " + attr(f, "prefix"),
					Covers: "commands that start with these words", Sources: sourcesOf(f.Evidence.Sources, paths, all),
				})
			case decision == "forbidden" && attr(f, "effective") == "unknown" && attr(f, "applies") == "yes":
				out = append(out, Boundary{
					Kind: boundaryDenyRule, State: boundaryUnknown, Label: "Whether the command rule for " + attr(f, "prefix") + " is in force could not be decided",
					Note:    "Codex uses no rule file at all when it cannot parse one of them, and Abri could not read or understand one.",
					Sources: sourcesOf(f.Evidence.Sources, paths, all),
				})
			case attr(f, "effective") == "unknown" && attr(f, "prefix") == "":
				out = append(out, Boundary{
					Kind: boundaryDenyRule, State: boundaryUnknown, Label: "A command rule file could not be read",
					Note:    "A rule in it could forbid a command: " + reason(facts.Reason(attr(f, "reason"))) + ".",
					Sources: sourcesOf(f.Evidence.Sources, paths, all),
				})
			}
		}
	}
	sandbox := Boundary{Kind: boundarySandbox, State: boundaryInPlace, Sources: sourcesOf(mode.Evidence.Sources, paths, all)}
	switch attr(mode, "mode") {
	case "read-only":
		sandbox.Label = "Sandbox, read-only, as configured"
		sandbox.Covers = "writing files and using the network, for the commands Codex runs in it"
	case "workspace-write":
		sandbox.Label = "Sandbox, workspace-write, as configured"
		sandbox.Covers = "writing outside the project, temporary folders and listed writable folders"
		switch attr(network, "result") {
		case "denied":
			sandbox.Covers += ", and using the network"
		case "allowed":
			sandbox.Note = "The network is open in it."
		}
	case "unknown", "custom-profile":
		sandbox.State, sandbox.Label = boundaryUnknown, "What the sandbox blocks could not be decided"
		if r := attr(mode, "reason"); r != "" {
			sandbox.Note = reason(facts.Reason(r)) + "."
		}
	default:
		return out
	}
	if sandbox.State == boundaryInPlace {
		sandbox.Note = strings.TrimSpace(sandbox.Note + " It does not stop reading files.")
		switch {
		case allowed:
			sandbox.Note += " A command an allow rule covers runs outside it."
		case mayAllow:
			sandbox.Note += " An allow rule may let a command run outside it."
		}
	}
	out = append(out, sandbox)
	if sandbox.State == boundaryInPlace && attr(approval, "approval") == "never" {
		out = append(out, Boundary{
			Kind: boundaryPromptsRefused, State: boundaryInPlace, Label: "Prompts are refused (approval policy never)",
			Covers: "a command that would have to leave the sandbox is not run", Sources: sourcesOf(approval.Evidence.Sources, paths, all),
		})
	}
	return out
}

// antigravityBoundaries are the strict tool permission, the rules that deny an action and the sandbox.
// What a rule kept with a project or shared between products denies is not read, so it is listed as
// unknown, and so is a strict setting that such a rule or a hook may loosen.
func antigravityBoundaries(own []facts.Fact, paths map[string]facts.Source) []Boundary {
	all := func(string) bool { return true }
	asks := slices.ContainsFunc(own, func(f facts.Fact) bool {
		return f.Kind == facts.KindCapabilityNetwork && attr(f, "result") == "asks"
	})
	approves := slices.ContainsFunc(own, func(f facts.Fact) bool {
		event := attr(f, "event")
		return f.Kind == facts.KindHook && attr(f, "applies") != "no" && (event == "PreToolUse" || event == "unknown")
	})
	var out []Boundary
	for _, f := range own {
		sources := sourcesOf(f.Evidence.Sources, paths, all)
		switch {
		case f.Kind == facts.KindPermissionMode && attr(f, "approval") == "strict":
			b := Boundary{
				Kind: boundaryAsksFirst, State: boundaryInPlace, Label: "Strict tool permission: Antigravity asks before every action",
				Covers: "commands, files, the network and MCP tools, even where an allow rule matches", Note: "What you approve still runs.",
				Sources: sourcesOf(f.Evidence.Sources, paths, func(k string) bool { return k == "toolPermission" }),
			}
			switch {
			case !asks:
				b.State, b.Note = boundaryUnknown, "A permission rule that Abri could not read may allow more."
			case approves:
				b.State, b.Note = boundaryUnknown, "A PreToolUse hook can approve an action without asking you."
			}
			out = append(out, b)
		case f.Kind == facts.KindCommandRule && attr(f, "decision") == "deny":
			out = append(out, Boundary{
				Kind: boundaryDenyRule, State: boundaryInPlace, Label: "Permission rule denies " + attr(f, "action") + " for " + attr(f, "prefix"),
				Covers: "that action only; a command that runs without asking can still reach the same files or sites", Sources: sources,
			})
		case f.Kind == facts.KindCommandRule && attr(f, "decision") == "unknown":
			out = append(out, Boundary{
				Kind: boundaryDenyRule, State: boundaryUnknown, Label: "Permission rules in another file could not be read",
				Note: "A rule in it could deny an action: " + reason(facts.Reason(attr(f, "reason"))) + ".", Sources: sources,
			})
		case f.Kind == facts.KindSandbox && attr(f, "mode") == "on":
			out = append(out, Boundary{
				Kind: boundarySandbox, State: boundaryInPlace, Label: "Sandbox, as configured",
				Covers:  "files outside the project and temporary folders, and the network, for the commands Antigravity runs in it",
				Note:    "It has no effect where this computer cannot start it. A command that an allow rule covers can run outside it, and so can one you approve.",
				Sources: sources,
			})
		case f.Kind == facts.KindSandbox && attr(f, "mode") == "unknown":
			out = append(out, Boundary{
				Kind: boundarySandbox, State: boundaryUnknown, Label: "Whether the sandbox is on could not be decided",
				Note: reason(facts.Reason(attr(f, "reason"))) + ".", Sources: sources,
			})
		}
	}
	return out
}

// boundaryLines are one boundary as lines of text, shared by the terminal and the HTML: the label
// with its state, what it covers, the note and where it comes from. Every string that came from an
// inspected file is escaped.
func boundaryLines(b Boundary) []string {
	label := Escape(b.Label)
	if b.State == boundaryUnknown {
		label += " (not decided)"
	}
	lines := []string{label}
	if b.Covers != "" {
		lines = append(lines, "Covers: "+Escape(b.Covers))
	}
	if b.Note != "" {
		lines = append(lines, Escape(b.Note))
	}
	for _, src := range b.Sources {
		lines = append(lines, "From: "+Escape(src.Path)+", "+sourceKeyText(src))
	}
	return lines
}

// noBoundaries says nothing in the settings blocks or refuses anything, for a group that lists only
// the managed policy.
const noBoundaries = "No deny rule over a credential location, sandbox or refusal of prompts found."

// nothingFound is the line of a group that lists only the managed policy.
func nothingFound(agent string) string {
	if agent == facts.AgentCodex {
		return noCodexBoundaries
	}
	if agent == facts.AgentAntigravity {
		return noAntigravityBoundaries
	}
	return noBoundaries
}

const (
	noCodexBoundaries       = "No sandbox, forbidding command rule or refusal of prompts found."
	noAntigravityBoundaries = "No strict tool permission, sandbox or denying permission rule found."
)

// onlyManaged reports whether a group lists no boundary but the managed policy.
func onlyManaged(items []Boundary) bool {
	return !slices.ContainsFunc(items, func(b Boundary) bool { return b.Kind != boundaryManagedPolicy })
}

// boundaries writes the "Boundaries found" block of the terminal report (spec FR-6B07): per group of
// contexts, what the settings put in the way, with its sources, and a closing note. It states what
// the files show, gives no advice, and never lists an undecided boundary as in place.
func (t Terminal) boundaries(p func(string, ...any), s facts.Scan) {
	groups := boundaryGroups(s)
	if len(groups) == 0 {
		return
	}
	p("")
	p("Boundaries found")
	for _, g := range groups {
		p("  %s", Escape(g.where))
		if onlyManaged(g.items) {
			p("    %s", nothingFound(g.agent))
		}
		for _, b := range g.items {
			lines := boundaryLines(b)
			p("    %s", lines[0])
			for _, l := range lines[1:] {
				p("      %s", l)
			}
		}
	}
	p("  %s", BoundariesNote)
}

// boundaryGroupView is a group of contexts and their boundaries, as the HTML shows them: each
// boundary is a list of already escaped lines.
type boundaryGroupView struct {
	Where      string
	Nothing    string
	Boundaries []boundaryView
}

type boundaryView struct {
	Label string
	Lines []string
}

// boundaryViews is the view model of the HTML block, empty when no context has a boundary line.
func boundaryViews(s facts.Scan) []boundaryGroupView {
	var out []boundaryGroupView
	for _, g := range boundaryGroups(s) {
		v := boundaryGroupView{Where: Escape(g.where)}
		if onlyManaged(g.items) {
			v.Nothing = nothingFound(g.agent)
		}
		for _, b := range g.items {
			lines := boundaryLines(b)
			v.Boundaries = append(v.Boundaries, boundaryView{Label: lines[0], Lines: lines[1:]})
		}
		out = append(out, v)
	}
	return out
}

// scanView is the scan as the JSON report writes it: the scan, with each context carrying its
// boundaries. The boundaries are derived from the facts and are not part of the scan itself, so the
// snapshot, which stores the scan, never holds them (spec FR-6B07).
type scanView struct {
	facts.Scan
	Contexts []contextView `json:"contexts"`
}

// contextView is a context with the boundaries found in it, omitted when there are none.
type contextView struct {
	facts.Context
	Boundaries     []Boundary `json:"boundaries,omitempty"`
	BoundariesNote string     `json:"boundariesNote,omitempty"`
}

func newScanView(s facts.Scan) scanView {
	v := scanView{Scan: s, Contexts: make([]contextView, len(s.Contexts))}
	ix := newBoundaryIndex(s)
	for i, c := range s.Contexts {
		v.Contexts[i] = contextView{Context: c, Boundaries: ix.of(c)}
		if len(v.Contexts[i].Boundaries) > 0 {
			v.Contexts[i].BoundariesNote = BoundariesNote
		}
	}
	return v
}

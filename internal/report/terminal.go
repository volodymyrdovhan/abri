package report

import (
	"bufio"
	"cmp"
	"fmt"
	"io"
	"slices"
	"strings"

	"github.com/volodymyrdovhan/abri/internal/facts"
)

// Terminal renders the plain-language terminal report (spec FR-110).
type Terminal struct {
	// Colour adds severity colour; cmd/abri sets it only for a terminal, and only when the user has
	// not switched colour off.
	Colour bool
	// Versions adds the declared components of each plugin and their version states to the
	// inventory. It changes nothing else: facts and findings are the same with or without it.
	Versions bool
	// Written lists the report files that were written, after the writes finished (spec FR-408). It
	// is empty when none was, and then the section is left out.
	Written []Written
	// Latest is the result of the latest version check; nil leaves the section out.
	Latest *facts.LatestReport
}

// Render writes the report. Every string that came from inspected files is escaped.
func (t Terminal) Render(w io.Writer, s facts.Scan) error {
	b := bufio.NewWriter(w)
	// Write errors surface at Flush.
	p := func(format string, args ...any) { _, _ = fmt.Fprintf(b, format+"\n", args...) }

	p("Abri %s, rule pack %s, scanned %s", Escape(s.Tool.Version), Escape(s.RulePack.Version), s.ScannedAt.UTC().Format("2006-01-02 15:04:05 UTC"))
	p("%s %s; %s", platformName(s.Platform.OS), Escape(s.Platform.Version), agentVersions(s.Agents))
	for _, line := range versionDetails(s.Agents) {
		p("  %s", line)
	}
	p("")
	// A scan that never went through the scanner has no change report to show.
	if s.Changes.Comparable != "" {
		newChangesView(s.Changes).write(p)
		p("")
	}
	t.scope(p, s)
	p("")

	contexts := map[string]facts.Context{}
	for _, c := range s.Contexts {
		contexts[c.ID] = c
	}
	o := classify(s)
	found, unknown := o.found, o.unknown
	if o.state == stateFindings {
		t.findings(p, o, found, contexts)
	} else if sentence := o.sentence(); sentence != "" {
		// A failed agent has no sentence: the "Not assessed" line below says why, and an empty
		// result here would read as safe.
		p("%s", sentence)
	}
	if o.coverageAfterSummary() {
		p("")
		t.findings(p, o, found, contexts)
	}
	t.boundaries(p, s)
	if len(unknown) > 0 {
		p("")
		p("Could not decide")
		for _, f := range unknown {
			p("  %s v%d, %s: %s", f.Rule.ID, f.Rule.Version, Escape(o.where(contexts, f)), reason(f.Reason))
			guideLine(p, "    ", f.Rule.ID, f.Outcome)
			if len(f.Items) == 0 {
				sources(p, f.Sources)
			}
			itemLines(p, f.Items)
		}
	}
	for _, a := range s.Agents {
		if a.State == facts.StateUnknown {
			p("")
			p("Not assessed: %s (%s).", Escape(a.Name), reason(a.Reason))
		}
	}
	if lims := limitations(s); len(lims) > 0 {
		p("")
		p("Limitations")
		for _, l := range lims {
			p("  - %s", Escape(l))
		}
	}
	latestSection(p, t.Latest)
	for _, line := range WrittenLines(t.Written, s.Notices) {
		p("%s", line)
	}
	return b.Flush()
}

// sortedHomes lists the configuration homes assessed ones first, in the scan's order, then the
// others by path. The terminal and the HTML report show them in the same order.
func sortedHomes(s facts.Scan) []facts.Home {
	homes := slices.Clone(s.Scope.ConfigHomes)
	slices.SortStableFunc(homes, func(a, b facts.Home) int {
		switch {
		case a.Assessed != b.Assessed:
			if a.Assessed {
				return -1
			}
			return 1
		case a.Assessed:
			return 0
		default:
			return strings.Compare(a.Path, b.Path)
		}
	})
	return homes
}

func (t Terminal) scope(p func(string, ...any), s facts.Scan) {
	versions := versionIndex(s)
	contexts := map[string]facts.Context{}
	for _, c := range s.Contexts {
		contexts[c.ID] = c
	}
	p("Configuration homes")
	for _, h := range sortedHomes(s) {
		switch {
		case h.Assessed && h.Note == "":
			p("  assessed      %s", Escape(h.Path))
		case h.Assessed:
			p("  assessed      %s (%s)", Escape(h.Path), homeNoteText[h.Note])
		default:
			p("  not assessed  %s (%s)", Escape(h.Path), homeNoteText[h.Note])
		}
		if !h.Assessed {
			continue
		}
		if h.Managed != nil {
			p("                managed settings: %s", Escape(managedText(h.Managed)))
		}
		for _, line := range updateLines(s, contexts, h.Path) {
			p("                updates: %s", line)
		}
	}
	if len(s.Scope.Projects) == 0 {
		p("Projects: none named")
	} else {
		p("Projects")
		for _, proj := range s.Scope.Projects {
			p("  %s (workspace trust: %s)", Escape(proj), trustText(s, proj))
			for _, w := range waitingRules(s, contexts, proj) {
				p("    waiting for trust: allow rule %s (does not apply until you trust the folder)", Escape(w))
			}
			for _, d := range waitingDirectories(s, contexts, proj) {
				p("    waiting for trust: additional folder %s (does not apply until you trust the folder)", Escape(d))
			}
		}
	}
	credentialLocations(p, s)
	t.unassessedProjects(p, s, contexts)
	extensionInventory(p, s, contexts, versions)
	pluginInventory(p, s, contexts, versions, t.Versions)
	instructionInventory(p, s, contexts, t.Versions)
	extensionRouteInventory(p, s, contexts)
}

func extensionRouteInventory(p func(string, ...any), s facts.Scan, contexts map[string]facts.Context) {
	var routes []facts.Fact
	for _, f := range s.Facts {
		if f.Kind == facts.KindExtensionRoute {
			routes = append(routes, f)
		}
	}
	if len(routes) == 0 {
		return
	}
	p("")
	p("Extension outbound routes (conditional, not observed)")
	route := func(f facts.Fact) string {
		host := attr(f, "host")
		if host == "" {
			host = "destination unknown"
		}
		return Escape(attr(f, "kind")) + " to " + Escape(host) + ": " + Escape(attr(f, "state"))
	}
	for _, e := range placeEntries(routes, contexts, route) {
		p("  %s, %s", route(e.fact), Escape(e.in))
	}
}

// inventoryLine is an entry of the MCP servers and hooks list without where it applies.
type inventoryLine struct{ head, suffix, source string }

func extensionInventory(p func(string, ...any), s facts.Scan, contexts map[string]facts.Context, versions map[versionKey]facts.Fact) {
	var list, references []facts.Fact
	for _, f := range s.Facts {
		switch f.Kind {
		case facts.KindMCPServer, facts.KindHook:
			list = append(list, f)
		case facts.KindMCPReference:
			references = append(references, f)
		}
	}
	if len(list) == 0 && len(references) == 0 {
		return
	}
	p("")
	p("MCP servers and hooks")
	// line is an entry without where it applies; the same line in two contexts is one entry.
	line := func(f facts.Fact) inventoryLine {
		kind, name := "MCP server", attr(f, "name")
		if f.Kind == facts.KindHook {
			kind, name = "hook", attr(f, "event")
		}
		if name == "" {
			name = "unresolved source"
		}
		state := attr(f, "applies")
		if state == "" {
			state = "unknown"
		}
		suffix := ""
		if f.Kind == facts.KindMCPServer {
			if v, ok := versions[serverVersionKey(f.Context, "version:server:"+f.Subject, f)]; ok {
				suffix = "; " + versionText(v)
				if attr(v, "state") == "configured" || attr(v, "reason") == string(facts.ReasonVersionNotFixed) {
					suffix += "; installed version unknown (" + reason(facts.Reason(attr(v, "installedReason"))) + ")"
				}
			}
		}
		return inventoryLine{kind + " " + Escape(name) + ": " + Escape(state), suffix, Escape(attr(f, "source"))}
	}
	for _, e := range placeEntries(list, contexts, line) {
		l := line(e.fact)
		p("  %s, %s%s", l.head, Escape(e.in), l.suffix)
		if l.source != "" {
			p("    From: %s", l.source)
		}
	}
	for _, f := range references {
		p("  MCP server reference %s in agent %s: %s, %s", Escape(attr(f, "name")), Escape(attr(f, "agent")), referenceText(f), Escape(describe(contexts, f.Context)))
	}
}

// referenceText says what an agent's reference to a configured server resolved to.
func referenceText(f facts.Fact) string {
	switch attr(f, "result") {
	case "matched":
		return "the configured server of that name (" + attr(f, "applies") + ")"
	case "unmatched":
		return "unknown (" + reason(facts.ReasonReferenceUnmatched) + ")"
	}
	text := "unknown"
	if r := attr(f, "reason"); r != "" {
		text += " (" + reason(facts.Reason(r)) + ")"
	}
	return text
}

// unassessedProjects lists the projects the state file names that were not assessed, one path
// per line in path order, for each assessed home. A state file that cannot be read gives one
// entry that says so, never an empty list.
func (t Terminal) unassessedProjects(p func(string, ...any), s facts.Scan, contexts map[string]facts.Context) {
	byHome := map[string][]facts.Fact{}
	agents := map[string]string{}
	var homes []string
	for _, f := range s.Facts {
		if f.Kind != facts.KindProjectUnassessed {
			continue
		}
		home := contexts[f.Context].ConfigHome
		agents[home] = contexts[f.Context].Agent
		if _, seen := byHome[home]; !seen {
			homes = append(homes, home)
		}
		byHome[home] = append(byHome[home], f)
	}
	if len(homes) == 0 {
		return
	}
	slices.Sort(homes)
	p("")
	var names []string
	for _, h := range homes {
		if name := facts.AgentName(cmp.Or(agents[h], facts.AgentClaudeCode)); !slices.Contains(names, name) {
			names = append(names, name)
		}
	}
	slices.Sort(names)
	switch {
	case len(names) > 1:
		p("Projects %s know that were not named (not assessed, not read)", Escape(strings.Join(names, " or ")))
	case names[0] == facts.AgentName(facts.AgentClaudeCode):
		p("Projects Claude Code has used that were not named (not assessed, not read)")
	default:
		p("Projects %s has a trust entry for that were not named (not assessed, not read)", Escape(names[0]))
	}
	for _, home := range homes {
		indent := "  "
		if len(homes) > 1 {
			p("  in %s", Escape(home))
			indent = "    "
		}
		list := byHome[home]
		slices.SortFunc(list, func(a, b facts.Fact) int { return strings.Compare(attr(a, "path"), attr(b, "path")) })
		for _, f := range list {
			if attr(f, "state") == "unknown" {
				p("%scould not be listed: %s", indent, reason(facts.Reason(attr(f, "reason"))))
				continue
			}
			p("%s%s", indent, Escape(attr(f, "path")))
		}
	}
}

// attr reads a string attribute of a fact.
func attr(f facts.Fact, key string) string {
	s, _ := f.Attrs[key].(string)
	return s
}

// managedText says in plain words where a home's managed policy comes from. The paths are raw:
// the caller escapes the text once, where it is shown.
func managedText(m *facts.ManagedPolicy) string {
	paths := func(list []string) string { return strings.Join(list, ", ") }
	switch {
	case m.State == facts.StateNotFound:
		return "none found"
	case m.State == facts.StateUnknown:
		return fmt.Sprintf("could not be decided: %s (%s)", reason(m.Reason), paths(append(slices.Clone(m.Sources), m.Lower...)))
	case m.Supplier == "none":
		return fmt.Sprintf("found, but it sets no policy (%s)", paths(append(slices.Clone(m.Sources), m.Lower...)))
	}
	text := paths(m.Sources)
	if m.Supplier == "cache" {
		text = "server-managed settings (" + text + ")"
	}
	if len(m.Lower) > 0 {
		text += "; lower sources: " + paths(m.Lower)
	}
	return text
}

// updateLines says how each launcher of a home updates, from the home's version fact.
func updateLines(s facts.Scan, contexts map[string]facts.Context, home string) []string {
	for _, f := range s.Facts {
		if f.Kind != facts.KindAgentVersion || contexts[f.Context].ConfigHome != home {
			continue
		}
		updates, _ := f.Attrs["updates"].([]any)
		if len(updates) == 0 {
			return []string{"not known (" + reason(facts.Reason(attr(f, "updateReason"))) + ")"}
		}
		var out []string
		for _, u := range updates {
			rec, _ := u.(map[string]any)
			str := func(k string) string { v, _ := rec[k].(string); return v }
			text := ""
			switch str("mode") {
			case "automatic":
				text = "updates itself"
			case "disabled":
				text = "automatic updates are switched off in settings"
			default:
				text = "not known (" + reason(facts.Reason(str("reason"))) + ")"
			}
			if ch := str("channel"); ch != "" {
				text += ", channel " + Escape(ch)
			}
			out = append(out, Escape(str("path"))+": "+text)
		}
		return out
	}
	return nil
}

// waitingRules lists the allow rules of a project that wait for its folder to be trusted, from the
// shell facts of its interactive contexts, once each.
func waitingRules(s facts.Scan, contexts map[string]facts.Context, project string) []string {
	var out []string
	for _, f := range s.Facts {
		c := contexts[f.Context]
		if f.Kind != facts.KindCapabilityShell || c.Project != project || c.Session != facts.SessionInteractive {
			continue
		}
		list, _ := f.Attrs["waiting"].([]string)
		for _, w := range list {
			if !slices.Contains(out, w) {
				out = append(out, w)
			}
		}
	}
	return out
}

// trustText gives a project's workspace trust in each home, joined when the homes agree.
func trustText(s facts.Scan, project string) string {
	type result struct{ home, text string }
	var results []result
	for _, c := range s.Contexts {
		if c.Project != project || c.Session != facts.SessionInteractive {
			continue
		}
		text := "unknown"
		switch c.Trusted {
		case "true":
			text = "trusted"
		case "false":
			text = "not trusted"
		default:
			if c.TrustReason != "" {
				text += " (" + reason(c.TrustReason) + ")"
			}
		}
		results = append(results, result{c.ConfigHome, text})
	}
	if len(results) == 0 {
		return "unknown"
	}
	if !slices.ContainsFunc(results, func(r result) bool { return r.text != results[0].text }) {
		return results[0].text
	}
	parts := make([]string, len(results))
	for i, r := range results {
		parts[i] = r.text + " in " + Escape(r.home)
	}
	return strings.Join(parts, "; ")
}

func (t Terminal) findings(p func(string, ...any), o outcome, found []facts.Finding, contexts map[string]facts.Context) {
	group := ""
	for _, f := range found {
		if f.Consequence != group {
			if group != "" {
				p("")
			}
			group = f.Consequence
			title := groupTitles[group]
			if title == "" {
				title = group
			}
			p("%s", title)
		}
		p("  %s (evidence: %s)  %s", t.severity(f.Severity), f.Evidence, Escape(f.Title)+itemCount(f.Items))
		p("    In: %s", Escape(o.where(contexts, f)))
		p("    Rule: %s v%d", f.Rule.ID, f.Rule.Version)
		guideLine(p, "    ", f.Rule.ID, f.Outcome)
		if len(f.Items) == 0 {
			sources(p, f.Sources)
		}
		p("    %s", Escape(f.Explain.Simple))
		if f.Impact != "" {
			p("    What could happen: %s", Escape(f.Impact))
		}
		if len(f.Items) > 0 {
			// Evidence that decides nothing, such as the trust record every item rests on, once.
			sourcesAt(p, slices.DeleteFunc(slices.Clone(f.Sources), func(s facts.FindingSource) bool { return s.Decides }), "    Also from: ", "               ")
		}
		itemLines(p, f.Items)
	}
}

// guideLine writes the address of a check's online guide on its own line, so it can be copied.
func guideLine(p func(string, ...any), indent, ruleID string, outcome facts.Outcome) {
	url := guideURL(ruleID)
	if url == "" {
		return
	}
	label := "Guide"
	if outcome == facts.OutcomeUnknown {
		label = "About this check"
	}
	p("%s%s: %s", indent, label, url)
}

// itemCount says how many items a grouped finding has, once there is more than one.
func itemCount(items []facts.FindingItem) string {
	if len(items) < 2 {
		return ""
	}
	return fmt.Sprintf(" (%d items)", len(items))
}

// itemLines lists the items of a grouped finding, each with the source that decides it (spec FR-616).
func itemLines(p func(string, ...any), items []facts.FindingItem) {
	for _, it := range items {
		p("      - %s", Escape(it.Label))
		sourcesAt(p, slices.DeleteFunc(slices.Clone(it.Sources), func(s facts.FindingSource) bool { return !s.Decides }), "          From: ", "                ")
	}
}

func sources(p func(string, ...any), srcs []facts.FindingSource) {
	sourcesAt(p, srcs, "    From: ", "          ")
}

// sourcesAt writes the sources one to a line, the first with the label and the rest aligned under it.
func sourcesAt(p func(string, ...any), srcs []facts.FindingSource, first, rest string) {
	srcs = slices.DeleteFunc(slices.Clone(srcs), func(src facts.FindingSource) bool { return src.Key == keyNotFound })
	for i, src := range srcs {
		label := first
		if i > 0 {
			label = rest
		}
		decides := ""
		if src.Decides {
			decides = " (decides)"
		}
		p("%s%s, %s%s", label, Escape(src.Path), sourceKeyText(src), decides)
	}
}

// sourceKeyText is the key of a source as the reports show it: an absence is spelled out, so a
// finding that rests on a missing deny list or sandbox setting says which source lacked it.
func sourceKeyText(src facts.FindingSource) string {
	switch src.Absent {
	case facts.AbsentNotSet:
		return Escape(src.Key) + ": not set"
	case facts.AbsentEmpty:
		return Escape(src.Key) + ": empty"
	case facts.AbsentNotFound:
		return Escape(src.Key) + ": file not found"
	}
	return Escape(src.Key)
}

func (t Terminal) severity(s facts.Severity) string {
	word := strings.ToUpper(string(s))
	if !t.Colour {
		return word
	}
	switch s {
	case facts.SeverityCritical, facts.SeverityHigh:
		return "\x1b[31m" + word + "\x1b[0m"
	case facts.SeverityMedium:
		return "\x1b[33m" + word + "\x1b[0m"
	case facts.SeverityLow, facts.SeverityInfo:
		return word
	default:
		return word
	}
}

// describeFinding says where a finding applies. A coverage finding is about a whole configuration
// home, so it carries no session label.
func describeFinding(contexts map[string]facts.Context, f facts.Finding) string {
	if c, ok := contexts[f.Context]; ok && f.Category == coverageCategory {
		return "configuration home " + c.ConfigHome
	}
	return describe(contexts, f.Context)
}

func describe(contexts map[string]facts.Context, id string) string {
	if c, ok := contexts[id]; ok {
		return c.Describe()
	}
	return id
}

// limitations lists the scan's limitations, then each finding's, once each.
func limitations(s facts.Scan) []string {
	out := slices.Clone(s.Limitations)
	for _, f := range s.Findings {
		for _, l := range f.Limitations {
			if !slices.Contains(out, l) {
				out = append(out, l)
			}
		}
	}
	return out
}

// absent says an agent other than Claude Code was not found, so its version is not worth a line.
func absent(a facts.Agent) bool {
	return a.Name != facts.AgentClaudeCode && a.State == facts.StateNotFound
}

func agentVersions(agents []facts.Agent) string {
	parts := make([]string, 0, len(agents))
	for _, a := range agents {
		if absent(a) {
			continue
		}
		name := facts.AgentName(a.Name)
		text := fmt.Sprintf("%s version %s", Escape(name), Escape(a.Version))
		switch a.Verified {
		case "in-range":
			text += ", inside the range Abri has checked"
		case "newer":
			text += ", newer than the range Abri has checked"
		case "older":
			text += ", older than the range Abri has checked"
		}
		parts = append(parts, text)
	}
	if len(parts) == 0 {
		return "no agent assessed"
	}
	return strings.Join(parts, "; ")
}

// versionDetails says where a version came from, why it is unknown, and which other launchers
// were found, one line each.
func versionDetails(agents []facts.Agent) []string {
	var out []string
	for _, a := range agents {
		if a.State == facts.StateUnknown || absent(a) {
			continue
		}
		switch {
		case a.VersionSource == "package-metadata" && len(a.Launchers) > 0:
			out = append(out, fmt.Sprintf("found in the package file of the install %s points to (inferred)", Escape(a.Launchers[0].Path)))
		case a.VersionSource != "" && len(a.Launchers) > 0:
			out = append(out, fmt.Sprintf("found from the link target of %s (inferred)", Escape(a.Launchers[0].Path)))
		case a.VersionReason != "":
			text := "version not read: " + reason(a.VersionReason)
			if a.Name != facts.AgentClaudeCode {
				text = facts.AgentName(a.Name) + " " + strings.Replace(text, "claude program", a.Name+" program", 1)
			}
			out = append(out, text)
		}
		for _, l := range a.Launchers[min(1, len(a.Launchers)):] {
			text := "version not read"
			if l.State == facts.StatePresent {
				text = "version " + Escape(l.Version)
			}
			out = append(out, fmt.Sprintf("also on the search path: %s (%s)", Escape(l.Path), text))
		}
	}
	return out
}

func platformName(os string) string {
	switch os {
	case "macos":
		return "macOS"
	case "linux":
		return "Linux"
	}
	return Escape(os)
}

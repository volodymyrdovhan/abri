package report

import (
	"fmt"
	"slices"
	"strings"

	"github.com/volodymyrdovhan/abri/internal/facts"
)

// The view model of the HTML report. Every field is a plain string, number or a slice of them; each
// string that came from an inspected file has passed Escape already. Nothing here is a template
// type that html/template would trust.

type page struct {
	Tool, Pack, ScannedAt, Platform, Agents string
	AgentNotes                              []string
	Assessment, Sensitive                   string
	Contents                                []contentsItem
	FixFirst                                []findingView
	Servers                                 []serverRow
	ShowLatest                              bool
	Sentence                                string
	Changes                                 changesView
	HasChanges                              bool
	Counts                                  []string
	NotAssessed                             []string
	ShowAssessment                          bool
	Groups                                  []findingGroup
	Unknowns                                []findingView
	Boundaries                              []boundaryGroupView
	BoundariesNote                          string
	Failed                                  []string
	Homes                                   []homeView
	Projects                                []projectView
	Blocks                                  []block
	Versions                                []versionRow
	IdentityLimit                           string
	Unnamed                                 *block
	Latest                                  *latestView
	Limitations                             []string
	Schema                                  string
}

type contentsItem struct {
	ID, Title string
	Count     int
}

type findingGroup struct {
	ID, Title string
	Findings  []findingView
}

type findingView struct {
	ID                string
	Title             string
	Severity          string
	SeverityClass     string
	Status            string
	Context           string
	Rule              string
	Guide             guideLink
	Simple, Technical string
	Expert            string
	// Impact says what could happen; Count is "N items" for a group of more than one; ItemsSimple
	// lists each item's label, ItemsDetailed its label and detail (spec FR-616, FR-618).
	Impact                     string
	Count                      string
	ItemsSimple, ItemsDetailed []string
	From                       []string
	Limitations                []string
	Sources                    []sourceLink
}

type sourceLink struct{ URL, Section, Reviewed string }

// guideLink is the link to a check's online guide; its URL is empty when there is none.
type guideLink struct{ URL, Label string }

// newGuideLink labels an undecided result neutrally: it is about the check, not about a problem.
func newGuideLink(ruleID string, outcome facts.Outcome) guideLink {
	url := guideURL(ruleID)
	switch {
	case url == "":
		return guideLink{}
	case outcome == facts.OutcomeUnknown:
		return guideLink{URL: url, Label: "About the " + ruleID + " check"}
	}
	return guideLink{URL: url, Label: "Guide for " + ruleID}
}

type homeView struct {
	Status, Path, Note, Managed string
	Updates                     []string
}

type projectView struct {
	Path, Trust string
	Waiting     []string
}

// block is a titled run of preformatted lines, taken from the same writers as the terminal so that
// the two outputs describe the inventory in the same words.
type block struct {
	Title string
	Lines []string
}

type versionRow struct {
	Component, Name, Plugin, Version, Source, State, Identity, Why, Where string
}

// identityLimit is the standing limitation about what a change of content can reveal (spec
// FR-411, FR-509): files and plugins carry a content identity in the saved snapshot, the others
// do not.
const identityLimit = "Abri keeps a content identity for instruction files and plugins, so a change to one of them is seen even when its version stays the same. A change to Claude Code, a marketplace or an MCP server that keeps the same version cannot be seen."

func newPage(s facts.Scan) page {
	contexts := map[string]facts.Context{}
	for _, c := range s.Contexts {
		contexts[c.ID] = c
	}
	o := classify(s)
	rules := map[string]facts.RuleInfo{}
	for _, r := range s.Rules {
		rules[r.ID] = r
	}

	pg := page{
		Tool: Escape(s.Tool.Version), Pack: Escape(s.RulePack.Version),
		ScannedAt:     s.ScannedAt.UTC().Format("2006-01-02 15:04:05 UTC"),
		Platform:      platformName(s.Platform.OS) + " " + Escape(s.Platform.Version),
		Agents:        agentVersions(s.Agents),
		Schema:        Escape(s.Schema),
		Sentence:      o.sentence(),
		Assessment:    noticeOr(s.Notices.Assessment, facts.NoticeAssessment),
		Sensitive:     noticeOr(s.Notices.Sensitive, facts.NoticeSensitive),
		IdentityLimit: identityLimit,
	}
	pg.AgentNotes = versionDetails(s.Agents)
	pg.ShowAssessment = o.state != stateFindings
	if o.state == stateFindings {
		pg.Counts = severityCounts(o.found)
	}
	for _, a := range s.Agents {
		if a.State == facts.StateUnknown {
			text := fmt.Sprintf("%s (%s).", Escape(a.Name), reason(a.Reason))
			pg.Failed = append(pg.Failed, "Not assessed: "+text)
			if o.state == stateFailed {
				pg.NotAssessed = append(pg.NotAssessed, text)
			}
		}
	}

	last := ""
	for _, f := range o.found {
		if len(pg.Groups) == 0 || f.Consequence != last {
			title := groupTitles[f.Consequence]
			if title == "" {
				title = f.Consequence
			}
			pg.Groups = append(pg.Groups, findingGroup{ID: "consequence-" + Escape(f.Consequence), Title: Escape(title)})
			last = f.Consequence
		}
		group := &pg.Groups[len(pg.Groups)-1]
		group.Findings = append(group.Findings, newFinding(f, o.where(contexts, f), rules))
	}
	pg.FixFirst = fixFirst(pg.Groups)
	pg.Servers = serverRows(s, contexts)
	for _, f := range o.unknown {
		pg.Unknowns = append(pg.Unknowns, newFinding(f, o.where(contexts, f), rules))
	}

	pg.Boundaries = boundaryViews(s)
	if len(pg.Boundaries) > 0 {
		pg.BoundariesNote = BoundariesNote
	}
	pg.HasChanges = s.Changes.Comparable != ""
	pg.Changes = newChangesView(s.Changes)
	pg.Homes, pg.Projects = scopeViews(s, contexts)
	pg.Blocks = inventoryBlocks(s, contexts)
	pg.Versions = versionRows(s, contexts)
	pg.Limitations = limitations(s)
	for i := range pg.Limitations {
		pg.Limitations[i] = Escape(pg.Limitations[i])
	}
	pg.Unnamed = unnamedProjects(s, contexts)
	pg.Contents = contents(pg)
	return pg
}

func noticeOr(text, fallback string) string {
	if text == "" {
		return fallback
	}
	return text
}

// severityCounts says how many findings there are of each severity, as words and numbers.
func severityCounts(found []facts.Finding) []string {
	var out []string
	for _, sev := range []facts.Severity{facts.SeverityCritical, facts.SeverityHigh, facts.SeverityMedium, facts.SeverityLow, facts.SeverityInfo} {
		n := 0
		for _, f := range found {
			if f.Severity == sev {
				n++
			}
		}
		if n > 0 {
			out = append(out, fmt.Sprintf("%d %s", n, strings.ToUpper(string(sev))))
		}
	}
	return out
}

func newFinding(f facts.Finding, where string, rules map[string]facts.RuleInfo) findingView {
	v := findingView{
		ID:        "f-" + Escape(f.ID),
		Title:     Escape(f.Title),
		Context:   Escape(where),
		Rule:      fmt.Sprintf("%s v%d", Escape(f.Rule.ID), f.Rule.Version),
		Guide:     newGuideLink(f.Rule.ID, f.Outcome),
		Simple:    Escape(f.Explain.Simple),
		Technical: Escape(f.Explain.Technical),
		Expert:    Escape(f.Explain.Expert),
		Impact:    Escape(f.Impact),
	}
	if len(f.Items) > 1 {
		v.Count = fmt.Sprintf("%d items", len(f.Items))
	}
	for _, it := range f.Items {
		v.ItemsSimple = append(v.ItemsSimple, Escape(it.Label))
		v.ItemsDetailed = append(v.ItemsDetailed, Escape(it.Label)+": "+Escape(it.Detail))
	}
	if f.Outcome == facts.OutcomeUnknown {
		v.Status = "Could not decide: " + reason(f.Reason) + " (evidence: " + string(f.Evidence) + ")"
	} else {
		v.Severity = strings.ToUpper(string(f.Severity))
		v.SeverityClass = Escape(string(f.Severity))
		v.Status = "Severity " + v.Severity + ", evidence: " + string(f.Evidence)
	}
	for _, src := range slices.DeleteFunc(slices.Clone(f.Sources), func(src facts.FindingSource) bool { return src.Key == keyNotFound }) {
		line := Escape(src.Path) + ", " + sourceKeyText(src)
		if src.Decides {
			line += " (decides)"
		}
		v.From = append(v.From, line)
	}
	for _, l := range f.Limitations {
		v.Limitations = append(v.Limitations, Escape(l))
	}
	for _, src := range rules[f.Rule.ID].Sources {
		v.Sources = append(v.Sources, sourceLink{URL: src.URL, Section: Escape(src.Section), Reviewed: Escape(src.Reviewed)})
	}
	return v
}

func scopeViews(s facts.Scan, contexts map[string]facts.Context) ([]homeView, []projectView) {
	var hv []homeView
	for _, h := range sortedHomes(s) {
		v := homeView{Status: "Not assessed:", Path: Escape(h.Path), Note: homeNoteText[h.Note]}
		if h.Assessed {
			v.Status = "Assessed:"
			if h.Managed != nil {
				v.Managed = Escape(managedText(h.Managed))
			}
			v.Updates = updateLines(s, contexts, h.Path)
		}
		hv = append(hv, v)
	}
	var pv []projectView
	for _, proj := range s.Scope.Projects {
		v := projectView{Path: Escape(proj), Trust: trustText(s, proj)}
		for _, w := range waitingRules(s, contexts, proj) {
			v.Waiting = append(v.Waiting, "allow rule "+Escape(w))
		}
		for _, d := range waitingDirectories(s, contexts, proj) {
			v.Waiting = append(v.Waiting, "additional folder "+Escape(d))
		}
		pv = append(pv, v)
	}
	return hv, pv
}

// capture runs one of the terminal's section writers and keeps its lines. The first line a writer
// prints is its heading; blank lines only separate sections on a terminal.
func capture(write func(p func(string, ...any))) *block {
	var lines []string
	write(func(format string, args ...any) {
		line := fmt.Sprintf(format, args...)
		if strings.TrimSpace(line) != "" {
			lines = append(lines, line)
		}
	})
	if len(lines) == 0 {
		return nil
	}
	return &block{Title: strings.TrimSpace(lines[0]), Lines: lines[1:]}
}

// inventoryBlocks are the inventory sections of the terminal report, in its order, with every
// plugin component and every instruction file listed.
func inventoryBlocks(s facts.Scan, contexts map[string]facts.Context) []block {
	versions := versionIndex(s)
	var out []block
	for _, write := range []func(p func(string, ...any)){
		func(p func(string, ...any)) { credentialLocations(p, s) },
		func(p func(string, ...any)) { extensionInventory(p, s, contexts, versions) },
		func(p func(string, ...any)) { pluginInventory(p, s, contexts, versions, true) },
		func(p func(string, ...any)) { instructionInventory(p, s, contexts, true) },
		func(p func(string, ...any)) { extensionRouteInventory(p, s, contexts) },
	} {
		if b := capture(write); b != nil {
			out = append(out, *b)
		}
	}
	return out
}

func unnamedProjects(s facts.Scan, contexts map[string]facts.Context) *block {
	return capture(func(p func(string, ...any)) { Terminal{}.unassessedProjects(p, s, contexts) })
}

// versionRows lists every version record of the scan.
func versionRows(s facts.Scan, contexts map[string]facts.Context) []versionRow {
	var out []versionRow
	for _, f := range s.Facts {
		if f.Kind != facts.KindComponentVersion {
			continue
		}
		version := attr(f, "version")
		if attr(f, "reason") == string(facts.ReasonVersionNotFixed) {
			version = "not fixed"
		} else if version == "" {
			version = "not known"
		}
		row := versionRow{
			Component: Escape(attr(f, "component")), Name: Escape(attr(f, "name")), Plugin: Escape(attr(f, "plugin")),
			Version: Escape(version), Source: Escape(attr(f, "source")), State: Escape(attr(f, "state")),
			Identity: Escape(attr(f, "contentIdentity")), Where: Escape(describe(contexts, f.Context)),
		}
		if r := attr(f, "reason"); r != "" {
			row.Why = reason(facts.Reason(r))
		}
		out = append(out, row)
	}
	return out
}

// contents is the list of sections the page has, with how many entries each holds.
func contents(pg page) []contentsItem {
	items := []contentsItem{{ID: "summary", Title: "Summary"}}
	if len(pg.FixFirst) > 0 {
		items = append(items, contentsItem{ID: "fix-first", Title: "Fix first", Count: len(pg.FixFirst)})
	}
	if len(pg.Servers) > 0 {
		items = append(items, contentsItem{ID: "servers", Title: "MCP servers", Count: len(pg.Servers)})
	}
	if pg.HasChanges {
		items = append(items, contentsItem{ID: "changes", Title: "Changes since the last scan"})
	}
	for _, g := range pg.Groups {
		items = append(items, contentsItem{ID: g.ID, Title: g.Title, Count: len(g.Findings)})
	}
	if len(pg.Boundaries) > 0 {
		items = append(items, contentsItem{ID: "boundaries", Title: "Boundaries found", Count: len(pg.Boundaries)})
	}
	if len(pg.Unknowns) > 0 {
		items = append(items, contentsItem{ID: "undecided", Title: "Could not decide", Count: len(pg.Unknowns)})
	}
	if len(pg.Failed) > 0 {
		items = append(items, contentsItem{ID: "not-assessed", Title: "Not assessed", Count: len(pg.Failed)})
	}
	items = append(items, contentsItem{ID: "scope", Title: "Scope"}, contentsItem{ID: "inventory", Title: "Inventory"})
	if pg.Unnamed != nil {
		items = append(items, contentsItem{ID: "projects", Title: "Projects not named"})
	}
	if pg.Latest != nil {
		items = append(items, contentsItem{ID: "latest", Title: latestTitle, Count: len(pg.Latest.Rows)})
	}
	if len(pg.Limitations) > 0 {
		items = append(items, contentsItem{ID: "limitations", Title: "Limitations", Count: len(pg.Limitations)})
	}
	return items
}

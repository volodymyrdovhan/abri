package report

import (
	"cmp"
	"fmt"
	"slices"
	"strings"

	"github.com/volodymyrdovhan/abri/internal/facts"
)

// The change report as the three formats show it. Every field is a plain string that has passed
// Escape already; the terminal prints the lines and the HTML template lays the same strings in
// tables, so the formats say the same thing in the same words (spec FR-513).

// changesView is the "Changes since the last scan" section.
type changesView struct {
	// Sentence says whether and how the scans were compared.
	Sentence string
	// Notes are the version differences between the two scans.
	Notes       []string
	Groups      []changeGroup
	NotCompared []string
	Findings    []changeFindings
	// Unchanged says how many items of the findings did not change; empty when nothing was compared.
	Unchanged   string
	Limitations []string
	Integrity   string
}

// changeGroup is the changes of one direction.
type changeGroup struct {
	ID, Title string
	Rows      []changeRow
}

type changeRow struct {
	Change, Direction, Kind, Name, Where string
	// Reason says why the direction is what it is.
	Reason     string
	Attributes []changeAttribute
	Version    string
	Content    string
	From       []string
}

type changeAttribute struct{ Name, Before, After string }

// changeFindings is a titled list of findings that appeared, went away or changed.
type changeFindings struct {
	ID, Title string
	Lines     []changeFinding
}

type changeFinding struct {
	Text  string
	Guide guideLink
	// rule and outcome are what the terminal's guide line needs.
	rule    string
	outcome facts.Outcome
}

const timeLayout = "2006-01-02 15:04:05 UTC"

func newChangesView(c facts.ChangeReport) changesView {
	v := changesView{Sentence: changesSentence(c), Limitations: escapeAll(c.Limitations), Integrity: Escape(c.Integrity)}
	if c.Comparable != facts.ComparableYes {
		return v
	}
	if n := c.VersionNote; n != nil {
		if n.Tool != nil {
			v.Notes = append(v.Notes, fmt.Sprintf("Abri changed from %s to %s between the two scans, so some differences may come from the tool.", Escape(n.Tool.From), Escape(n.Tool.To)))
		}
		if n.RulePack != nil {
			v.Notes = append(v.Notes, fmt.Sprintf("The rule pack changed from %s to %s between the two scans, so some differences may come from the rules.", Escape(n.RulePack.From), Escape(n.RulePack.To)))
		}
		if i := n.Installed; i != nil {
			if i.RulePack != nil {
				v.Notes = append(v.Notes, fmt.Sprintf("This comparison used the rule pack installed now (%s), not the one that made the later scan (%s), so its directions may differ from the ones that scan reported.", Escape(i.RulePack.To), Escape(i.RulePack.From)))
			}
			if i.Tool != nil {
				v.Notes = append(v.Notes, fmt.Sprintf("This comparison was made by Abri %s, installed now; the later scan was made by Abri %s.", Escape(i.Tool.To), Escape(i.Tool.From)))
			}
		}
	}
	for _, d := range []facts.Direction{facts.DirectionWidened, facts.DirectionUnknown, facts.DirectionNarrowed, facts.DirectionNeutral} {
		g := changeGroup{ID: "changes-" + string(d), Title: directionTitle[d]}
		for _, ch := range c.Changes {
			if ch.Direction == d {
				g.Rows = append(g.Rows, newChangeRow(ch))
			}
		}
		if len(g.Rows) > 0 {
			v.Groups = append(v.Groups, g)
		}
	}
	for _, n := range c.NotCompared {
		if n.Reason == facts.NotComparedAgent {
			v.Notes = append(v.Notes, fmt.Sprintf("%s was not assessed the same way in both scans, so nothing of it is compared.", Escape(n.Subject)))
			continue
		}
		v.NotCompared = append(v.NotCompared, fmt.Sprintf("%s: %s (%s)", kindText(n.Kind), Escape(n.Subject), notComparedText[n.Reason]))
	}
	v.Findings = findingChanges(c.Findings)
	v.Unchanged = unchangedText(c.Findings.Unchanged)
	return v
}

func newChangeRow(ch facts.Change) changeRow {
	r := changeRow{
		Change: string(ch.Change), Direction: directionWord[ch.Direction], Kind: kindText(ch.Kind),
		Name: changeName(ch), Where: Escape(ch.ContextLabel), Reason: Escape(ch.DirectionReason),
	}
	for _, a := range ch.Attributes {
		r.Attributes = append(r.Attributes, changeAttribute{Name: Escape(a.Name), Before: Escape(a.Before), After: Escape(a.After)})
	}
	if v := ch.Version; v != nil {
		r.Version = fmt.Sprintf("version %s, from %s to %s", versionClassText[v.Class], changedVersion(v.From), changedVersion(v.To))
		if why := versionReasonText[v.Reason]; why != "" {
			r.Version += " (" + why + ")"
		}
	}
	if ch.ContentChanged {
		r.Content = "the file or configuration content changed"
	}
	for _, src := range ch.Sources {
		line := Escape(src.Path) + ", " + Escape(src.Key)
		if src.Decides {
			line += " (decides)"
		}
		r.From = append(r.From, line)
	}
	return r
}

// changeName is the name a change list shows: the entry's name, or the kind label for an entry
// written before names existed.
func changeName(ch facts.Change) string { return Escape(cmp.Or(ch.Name, kindName(ch.Kind))) }

// NameChanges gives every change entry without a name the kind label the reports print, so the
// reports, the diff documents and the saved snapshot all carry one (spec FR-610). The label is
// stored unescaped; every renderer escapes it with the rest of the entry.
func NameChanges(c *facts.ChangeReport) {
	for i := range c.Changes {
		if c.Changes[i].Name == "" {
			c.Changes[i].Name = kindName(c.Changes[i].Kind)
		}
	}
}

func changedVersion(v string) string {
	if v == "" {
		return "not known"
	}
	return Escape(v)
}

func kindText(kind string) string { return Escape(kindName(kind)) }

// kindName is the plain label of a fact kind, unescaped; a kind without a label is shown as is.
func kindName(kind string) string {
	if l, ok := kindLabel[kind]; ok {
		return l
	}
	return kind
}

func escapeAll(list []string) []string {
	out := make([]string, len(list))
	for i, s := range list {
		out[i] = Escape(s)
	}
	return out
}

func changesSentence(c facts.ChangeReport) string {
	switch c.Comparable {
	case facts.ComparableYes:
		n := len(c.Changes)
		since := "."
		if !c.From.IsZero() {
			since = " since the scan of " + c.From.UTC().Format(timeLayout) + "."
		}
		switch n {
		case 0:
			if slices.ContainsFunc(c.NotCompared, func(n facts.NotCompared) bool { return n.Reason == facts.NotComparedAgent }) {
				return "Nothing changed in what was compared" + since
			}
			return "Nothing changed" + since
		case 1:
			return "1 change" + since
		}
		return fmt.Sprintf("%d changes%s", n, since)
	case facts.ComparableFirstScan:
		return "This is the first saved scan of these homes and projects, so there is nothing to compare it with yet."
	case facts.ComparableNoSnapshots:
		return "No scan of these homes and projects has been saved yet, so there is nothing to compare."
	case facts.ComparableNo:
		which := "The earlier"
		if c.Side == facts.SideTo {
			which = "The later"
		}
		return fmt.Sprintf("Nothing was compared. %s saved scan cannot be used: %s.", which, comparisonText[c.Reason])
	case facts.ComparableNotCompared:
		return fmt.Sprintf("This scan was not compared with an earlier one: %s.", comparisonText[c.Reason])
	}
	return "This scan was not compared with an earlier one."
}

func unchangedText(n int) string {
	switch n {
	case 0:
		return ""
	case 1:
		return "1 finding item is unchanged."
	}
	return fmt.Sprintf("%d finding items are unchanged.", n)
}

func findingChanges(f facts.FindingChanges) []changeFindings {
	var out []changeFindings
	line := func(r facts.FindingRef) changeFinding {
		return changeFinding{
			Text:  fmt.Sprintf("%s: %s (%s)", findingState(r.Outcome, r.Severity), Escape(r.Title), strings.Join(escapeAll(r.Subjects), ", ")),
			Guide: newGuideLink(r.Rule.ID, r.Outcome), rule: r.Rule.ID, outcome: r.Outcome,
		}
	}
	if len(f.New) > 0 {
		g := changeFindings{ID: "changes-findings-new", Title: "New findings"}
		for _, r := range f.New {
			g.Lines = append(g.Lines, line(r))
		}
		out = append(out, g)
	}
	if len(f.Resolved) > 0 {
		g := changeFindings{ID: "changes-findings-resolved", Title: "Findings that went away"}
		for _, r := range f.Resolved {
			g.Lines = append(g.Lines, line(r))
		}
		out = append(out, g)
	}
	if len(f.Changed) > 0 {
		g := changeFindings{ID: "changes-findings-changed", Title: "Findings whose result changed"}
		for _, r := range f.Changed {
			l := line(r.FindingRef)
			l.Text += "; before: " + findingState(r.WasOutcome, r.WasSeverity)
			g.Lines = append(g.Lines, l)
		}
		out = append(out, g)
	}
	return out
}

func findingState(o facts.Outcome, s facts.Severity) string {
	if o == facts.OutcomeUnknown {
		return "could not decide"
	}
	return strings.ToUpper(Escape(string(s)))
}

// changes writes the section on the terminal.
func (v changesView) write(p func(string, ...any)) {
	p("Changes since the last scan")
	p("  %s", v.Sentence)
	for _, n := range v.Notes {
		p("  %s", n)
	}
	for _, g := range v.Groups {
		p("")
		p("  %s", g.Title)
		for _, r := range g.Rows {
			p("    %s %s: %s (%s)", r.Change, r.Kind, r.Name, r.Where)
			p("        Why %s: %s", r.Direction, r.Reason)
			for _, a := range r.Attributes {
				p("        %s: %s -> %s", a.Name, a.Before, a.After)
			}
			if r.Version != "" {
				p("        %s", r.Version)
			}
			if r.Content != "" {
				p("        %s", r.Content)
			}
			for _, from := range r.From {
				p("        From: %s", from)
			}
		}
	}
	if len(v.NotCompared) > 0 {
		p("")
		p("  Content not compared (this is not a change)")
		for _, n := range v.NotCompared {
			p("    %s", n)
		}
	}
	for _, g := range v.Findings {
		p("")
		p("  %s", g.Title)
		for _, l := range g.Lines {
			p("    %s", l.Text)
			guideLine(p, "        ", l.rule, l.outcome)
		}
	}
	if v.Unchanged != "" {
		p("")
		p("  %s", v.Unchanged)
	}
	if len(v.Limitations) > 0 {
		p("")
		p("  Limitations of this comparison")
		for _, l := range v.Limitations {
			p("    - %s", l)
		}
	}
	if v.Integrity != "" {
		p("")
		p("  Note: %s", v.Integrity)
	}
}

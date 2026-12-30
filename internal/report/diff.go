package report

import (
	"bufio"
	"bytes"
	"encoding/json"
	"fmt"
	"io"

	"github.com/volodymyrdovhan/abri/internal/facts"
)

// ChangesSchema identifies the document `abri diff` writes as JSON (spec FR-514).
const ChangesSchema = "urn:abri:schema:changes:2"

// Diff is the document of `abri diff`: what changed between the two newest saved scans of a scope,
// with the installed tool and rule pack that made the comparison and the scope it covers. It holds
// no scan and no inventory, because `diff` opens no Claude Code file.
type Diff struct {
	Schema   string             `json:"schema"`
	Tool     facts.Tool         `json:"tool"`
	RulePack facts.RulePack     `json:"rulePack"`
	Notices  facts.Notices      `json:"notices"`
	Scope    DiffScope          `json:"scope"`
	Changes  facts.ChangeReport `json:"changes"`
}

// DiffScope is the homes and projects the saved scans covered, as display paths.
type DiffScope struct {
	ConfigHomes []string `json:"configHomes"`
	Projects    []string `json:"projects"`
}

// NewDiff builds the document of a comparison.
func NewDiff(tool facts.Tool, pack facts.RulePack, scope DiffScope, changes facts.ChangeReport) Diff {
	if scope.ConfigHomes == nil {
		scope.ConfigHomes = []string{}
	}
	if scope.Projects == nil {
		scope.Projects = []string{}
	}
	return Diff{
		Schema: ChangesSchema, Tool: tool, RulePack: pack, Scope: scope, Changes: changes,
		Notices: facts.Notices{Assessment: facts.NoticeAssessment, Sensitive: facts.NoticeSensitive},
	}
}

// DiffJSON renders the document as JSON, indented with two spaces, ending in one newline, with
// every hidden character written as a numeric escape as the scan report does (ADR 0016).
func DiffJSON(d Diff) ([]byte, error) {
	data, err := json.MarshalIndent(d, "", "  ")
	if err != nil {
		return nil, fmt.Errorf("encoding the comparison: %w", err)
	}
	return escapeHidden(append(data, '\n')), nil
}

// DiffTerminal renders the comparison for the terminal: a header, the scope, and the "Changes
// since the last scan" section of the scan report.
type DiffTerminal struct {
	// Written lists the report files that were written, as for a scan (spec FR-408).
	Written []Written
}

// Render writes the report. Every string that came from saved scans is escaped.
func (t DiffTerminal) Render(w io.Writer, d Diff) error {
	b := bufio.NewWriter(w)
	p := func(format string, args ...any) { _, _ = fmt.Fprintf(b, format+"\n", args...) }
	p("Abri %s, rule pack %s, comparison of saved scans", Escape(d.Tool.Version), Escape(d.RulePack.Version))
	p("")
	p("Configuration homes")
	for _, h := range d.Scope.ConfigHomes {
		p("  %s", Escape(h))
	}
	if len(d.Scope.Projects) == 0 {
		p("Projects: none named")
	} else {
		p("Projects")
		for _, proj := range d.Scope.Projects {
			p("  %s", Escape(proj))
		}
	}
	p("")
	newChangesView(d.Changes).write(p)
	for _, line := range WrittenLines(t.Written, d.Notices) {
		p("%s", line)
	}
	return b.Flush()
}

// DiffHTML renders the comparison as one HTML document with the same header, notices and changes
// section as the scan report, under the same Content Security Policy.
func DiffHTML(d Diff) ([]byte, error) {
	var out bytes.Buffer
	if err := reportTemplate.ExecuteTemplate(&out, "diff", newDiffPage(d)); err != nil {
		return nil, fmt.Errorf("rendering the comparison: %w", err)
	}
	return out.Bytes(), nil
}

// diffPage is the view model of the comparison page; every string has passed Escape already.
type diffPage struct {
	Tool, Pack, Schema    string
	Assessment, Sensitive string
	Homes, Projects       []string
	Changes               changesView
}

func newDiffPage(d Diff) diffPage {
	return diffPage{
		Tool: Escape(d.Tool.Version), Pack: Escape(d.RulePack.Version), Schema: Escape(d.Schema),
		Assessment: noticeOr(d.Notices.Assessment, facts.NoticeAssessment), Sensitive: noticeOr(d.Notices.Sensitive, facts.NoticeSensitive),
		Homes: escapeAll(d.Scope.ConfigHomes), Projects: escapeAll(d.Scope.Projects),
		Changes: newChangesView(d.Changes),
	}
}

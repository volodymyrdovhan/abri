package report

import (
	"cmp"
	"slices"
	"strings"

	"github.com/volodymyrdovhan/abri/internal/facts"
)

// The two summaries at the top of the HTML report. Both are built from what the page already
// shows, so neither adds a claim.

// fixOrder are the severities worth acting on first, worst first.
var fixOrder = []string{"CRITICAL", "HIGH", "MEDIUM"}

func fixFirst(groups []findingGroup) []findingView {
	var out []findingView
	for _, severity := range fixOrder {
		for _, g := range groups {
			for _, f := range g.Findings {
				if f.Severity == severity {
					out = append(out, f)
				}
			}
		}
	}
	return out
}

type serverRow struct {
	Name, Agent, Active, Package, Version, Latest string
}

// serverRows lists each MCP server once per agent, with the version its configuration names.
func serverRows(s facts.Scan, contexts map[string]facts.Context) []serverRow {
	packages := map[[2]string]string{}
	for _, f := range s.Facts {
		if f.Kind == facts.KindPackageRunner {
			// Codex and Antigravity name the runner "mcp:" and the server's subject.
			packages[[2]string{f.Context, strings.TrimPrefix(f.Subject, "mcp:")}] = attr(f, "package")
		}
	}
	versions := versionIndex(s)
	var out []serverRow
	for _, f := range s.Facts {
		if f.Kind != facts.KindMCPServer || attr(f, "name") == "" {
			continue
		}
		row := serverRow{
			Name:    Escape(attr(f, "name")),
			Agent:   Escape(facts.AgentName(cmp.Or(contexts[f.Context].Agent, facts.AgentClaudeCode))),
			Active:  Escape(cmp.Or(attr(f, "applies"), "unknown")),
			Package: Escape(cmp.Or(attr(f, "package"), packages[[2]string{f.Context, f.Subject}])),
			Version: "not known",
		}
		if row.Package == "unknown" {
			row.Package = ""
		}
		if v, ok := versions[serverVersionKey(f.Context, "version:server:"+f.Subject, f)]; ok {
			switch {
			case attr(v, "reason") == string(facts.ReasonVersionNotFixed):
				row.Version = "not fixed"
			case attr(v, "version") != "":
				row.Version = Escape(attr(v, "version"))
			}
		}
		out = append(out, row)
	}
	slices.SortFunc(out, func(a, b serverRow) int {
		return cmp.Or(strings.Compare(a.Agent, b.Agent), strings.Compare(a.Name, b.Name),
			strings.Compare(a.Package, b.Package), strings.Compare(a.Version, b.Version), strings.Compare(a.Active, b.Active))
	})
	// The same server read in two kinds of session is one row; "yes" sorts after "no".
	var merged []serverRow
	for _, row := range out {
		if n := len(merged); n > 0 && merged[n-1].Agent == row.Agent && merged[n-1].Name == row.Name &&
			merged[n-1].Package == row.Package && merged[n-1].Version == row.Version {
			merged[n-1].Active = row.Active
			continue
		}
		merged = append(merged, row)
	}
	return merged
}

// hasLatest says any server row has a latest version to show.
func hasLatest(rows []serverRow) bool {
	return slices.ContainsFunc(rows, func(r serverRow) bool { return r.Latest != "" })
}

// withLatestVersions fills in what a registry named for a server's package.
func withLatestVersions(rows []serverRow, r facts.LatestReport) {
	for i := range rows {
		for _, p := range r.Packages {
			name := Escape(p.Name)
			rest, found := strings.CutPrefix(rows[i].Package, name)
			if found && p.Latest != "" && (rest == "" || strings.ContainsRune("@=<>~![", rune(rest[0]))) {
				rows[i].Latest = Escape(p.Latest)
			}
		}
	}
}

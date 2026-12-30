package report

import (
	"strings"

	"github.com/volodymyrdovhan/abri/internal/facts"
)

// The section that `scan --check-latest` adds. Its words never say that a package is current or
// safe: they compare what a command references with what a registry names as latest.

const latestTitle = "Latest published versions"

const latestLimit = "Only what the launch commands reference is compared; the installed version stays unknown. Commands with no plain package name, such as a path or a URL, are not listed."

var latestResults = map[facts.LatestResult]string{
	facts.ResultMatches:    "matches latest",
	facts.ResultOlder:      "older than latest",
	facts.ResultHigher:     "not latest: its number is higher",
	facts.ResultNotFixed:   "version not fixed",
	facts.ResultUnknown:    "unknown",
	facts.ResultNotChecked: "not checked",
}

var latestReasons = map[facts.LatestReason]string{
	facts.HeldCustomSource:     "your package manager settings name a private or custom source",
	facts.HeldCredentials:      "your settings hold a sign-in for the public registry, so the name may be private",
	facts.HeldUnreadableConfig: "a package manager configuration file could not be read in full",
	facts.HeldEnvironment:      "a variable sets a registry, an index or a configuration file",
	facts.HeldLocation:         "the entry changes the folder or home its settings are read from",
	facts.HeldUnreadSettings:   "some settings that apply to the entry were not read",
	facts.HeldOptions:          "the command has a form that may change where the package comes from",
	facts.HeldLauncher:         "this launcher is not covered",
	facts.HeldLimit:            "over the limit of names for one run",
	facts.HeldNotConfirmed:     "you did not confirm sending the names",
	facts.FailNotFound:         "the registry does not know the name",
	facts.FailStatus:           "the registry answered with an error",
	facts.FailRedirect:         "the registry answered with a redirect, which is not followed",
	facts.FailTimeout:          "the request took too long",
	facts.FailDeadline:         "the time for the check ran out",
	facts.FailNetwork:          "the registry could not be reached",
	facts.FailTLS:              "the secure connection failed",
	facts.FailTooLarge:         "the answer was too large",
	facts.FailMalformed:        "the answer could not be read",
	facts.FailWrongName:        "the answer was about another name",
	facts.FailYanked:           "the latest release was withdrawn",
	facts.FailNotFinal:         "the latest version is not a final release",
}

type latestView struct {
	Title string
	Notes []string
	Rows  []latestRow
}

type latestRow struct{ Registry, Name, Pinned, Latest, Result string }

func newLatestView(r facts.LatestReport) *latestView {
	v := &latestView{Title: latestTitle}
	switch {
	case r.Status == facts.LatestChecked && r.CheckedAt != nil:
		v.Notes = append(v.Notes, "Checked "+r.CheckedAt.UTC().Format("2006-01-02 15:04:05 UTC")+" at "+Escape(strings.Join(r.Hosts, ", "))+".")
	case r.Status == facts.LatestDeclined:
		v.Notes = append(v.Notes, "Not checked: the names were not confirmed, so nothing was sent.")
	default:
		v.Notes = append(v.Notes, "There was no package name to send, so no registry was asked.")
	}
	v.Notes = append(v.Notes, latestLimit)
	for _, p := range r.Packages {
		result := latestResults[p.Result]
		if p.Reason != "" {
			result += ": " + latestReasons[p.Reason]
		}
		v.Rows = append(v.Rows, latestRow{Registry: Escape(p.Registry), Name: Escape(p.Name), Pinned: Escape(p.Pinned), Latest: Escape(p.Latest), Result: result})
	}
	return v
}

func (pg page) withLatest(r *facts.LatestReport) page {
	if r != nil {
		pg.Latest = newLatestView(*r)
		withLatestVersions(pg.Servers, *r)
		pg.ShowLatest = hasLatest(pg.Servers)
		pg.Contents = contents(pg)
	}
	return pg
}

func latestSection(p func(string, ...any), r *facts.LatestReport) {
	if r == nil {
		return
	}
	v := newLatestView(*r)
	p("")
	p("%s", v.Title)
	for _, note := range v.Notes {
		p("  %s", note)
	}
	for _, row := range v.Rows {
		line := "  " + row.Registry + "  " + row.Name
		if row.Pinned != "" {
			line += "  referenced " + row.Pinned
		}
		if row.Latest != "" {
			line += "  latest " + row.Latest
		}
		p("%s  %s", line, row.Result)
	}
}

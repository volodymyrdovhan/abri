package app

import (
	"context"
	"slices"
	"time"

	"github.com/volodymyrdovhan/abri/internal/facts"
	"github.com/volodymyrdovhan/abri/internal/latest"
)

// Fetcher asks the public registries for the latest version of each package. Only
// `scan --check-latest` is given one.
type Fetcher interface {
	Fetch(ctx context.Context, packages []latest.Package) map[latest.Package]latest.Answer
}

// CheckLatest asks about the names of a selection, and only about them, after confirm has said
// yes. The fetcher is made only then; with nothing to send, nothing is asked at all (spec
// v0.1-12 FR-002, FR-003).
func CheckLatest(ctx context.Context, sel latest.Selection, confirm func() bool, fetcher func() Fetcher, now func() time.Time) facts.LatestReport {
	if len(sel.Send) == 0 || !confirm() {
		return sel.Report(nil, time.Time{})
	}
	answers := fetcher().Fetch(ctx, slices.Clone(sel.Send))
	if answers == nil {
		answers = map[latest.Package]latest.Answer{}
	}
	return sel.Report(answers, now())
}

package report

import (
	"testing"

	"github.com/volodymyrdovhan/abri/internal/facts"
)

func TestServerRowsNameTheRunnerPackage(t *testing.T) {
	s := facts.Scan{Facts: []facts.Fact{
		{Kind: facts.KindMCPServer, Context: "c", Subject: "s:a", Attrs: map[string]any{"name": "a", "applies": "yes"}},
		{Kind: facts.KindPackageRunner, Context: "c", Subject: "mcp:s:a", Attrs: map[string]any{"package": "pkg@latest"}},
	}}
	rows := serverRows(s, nil)
	if len(rows) != 1 || rows[0].Package != "pkg@latest" {
		t.Fatalf("rows = %+v, want the package of the runner", rows)
	}
	if hasLatest(rows) {
		t.Error("no latest column before anything was checked")
	}
	withLatestVersions(rows, facts.LatestReport{Packages: []facts.LatestPackage{{Name: "pkg", Latest: "2.0.0"}}})
	if rows[0].Latest != "2.0.0" || !hasLatest(rows) {
		t.Errorf("latest = %q, want 2.0.0", rows[0].Latest)
	}
}

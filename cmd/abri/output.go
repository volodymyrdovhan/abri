package main

import (
	"fmt"
	"io"
	"path/filepath"
	"slices"

	"github.com/volodymyrdovhan/abri/internal/facts"
	"github.com/volodymyrdovhan/abri/internal/report"
	"github.com/volodymyrdovhan/abri/internal/reportfile"
)

// outputs are the reports the user asked for (spec FR-401).
type outputs struct {
	// jsonStdout is true for --json -: standard output carries the JSON document and nothing else.
	jsonStdout bool
	// jsonPath and htmlPath are absolute paths, or empty when the report was not asked for.
	jsonPath, htmlPath string
}

// parseOutputs checks the --json and --html flags, each of which the caller has already refused to
// repeat: --html never to standard output, no empty path, and not one path for both reports. It
// reports false for a usage error.
func parseOutputs(jsonTargets, htmlTargets []string, wd string) (outputs, bool) {
	var o outputs
	for _, v := range slices.Concat(jsonTargets, htmlTargets) {
		if v == "" {
			return o, false
		}
	}
	if len(jsonTargets) == 1 {
		if jsonTargets[0] == "-" {
			o.jsonStdout = true
		} else {
			o.jsonPath = absolute(wd, jsonTargets[0])
		}
	}
	if len(htmlTargets) == 1 {
		if htmlTargets[0] == "-" {
			return o, false
		}
		o.htmlPath = absolute(wd, htmlTargets[0])
	}
	if o.jsonPath != "" && o.jsonPath == o.htmlPath {
		return o, false
	}
	return o, true
}

// files are the report files, pinned, in the order they are written: JSON, then HTML.
type files struct {
	json, html *reportfile.Target
}

// pin opens and checks each report file, together, so two names for one file are refused. A path
// for which refuse says true is refused without being opened.
func (o outputs) pin(hooks reportfile.Hooks, refuse func(path string) bool) (files, []*reportfile.Target) {
	paths := []string{o.jsonPath, o.htmlPath}
	targets := make([]*reportfile.Target, len(paths))
	var toPin []string
	for i, p := range paths {
		if p != "" && refuse != nil && refuse(p) {
			targets[i] = reportfile.NewRefused(p, reportfile.ReasonIsSource)
		} else if p != "" {
			toPin = append(toPin, p)
		}
	}
	pinned := reportfile.Pin(toPin, hooks)
	var all []*reportfile.Target
	next := 0
	for i, p := range paths {
		switch {
		case p == "":
		case targets[i] == nil:
			targets[i], next = pinned[next], next+1
			all = append(all, targets[i])
		default:
			all = append(all, targets[i])
		}
	}
	return files{json: targets[0], html: targets[1]}, all
}

// writeReports writes the JSON report, then the HTML report. A refused or failed report does not
// stop the other; one line on standard error names it and the reason class. It returns the reports
// written and whether any failed (spec FR-413, FR-414).
func writeReports(stderr io.Writer, f files, jsonData, htmlData []byte, display func(string) string) ([]report.Written, bool) {
	var written []report.Written
	failed := false
	for _, r := range []struct {
		kind   string
		target *reportfile.Target
		data   []byte
	}{{"JSON", f.json, jsonData}, {"HTML", f.html, htmlData}} {
		if r.target == nil {
			continue
		}
		shown := display(r.target.Display)
		if err := r.target.Write(r.data); err != nil {
			failed = true
			reason := reportfile.ReasonWriteFailed
			if e, ok := err.(*reportfile.Error); ok { //nolint:errorlint // Write returns an *Error only
				reason = e.Reason
			}
			_, _ = fmt.Fprintf(stderr, "abri: %s report %s was not written: %s (%s)\n", r.kind, report.Escape(shown), reason, reason.Text())
			continue
		}
		written = append(written, report.Written{Kind: r.kind, Path: shown})
	}
	return written, failed
}

// writtenToStderr prints the "Reports written" section on standard error, for --json - where
// standard output carries the JSON document only.
func writtenToStderr(stderr io.Writer, written []report.Written, notices facts.Notices) {
	for _, line := range report.WrittenLines(written, notices) {
		if line != "" {
			_, _ = fmt.Fprintln(stderr, line)
		}
	}
}

// displayer shows a path the way the platform does, relative to ~ under the home directory; an
// absoluter turns a display path back into the path it stands for.
type displayer interface{ DisplayPath(abs string) string }

type absoluter interface {
	AbsolutePath(display string) (string, bool)
}

func displayFunc(p any) func(string) string {
	if d, ok := p.(displayer); ok {
		return d.DisplayPath
	}
	return filepath.Clean
}

// reportedPaths are the absolute paths of every location the scan reports on, for the post-scan
// pass of the guard.
func reportedPaths(p any, s facts.Scan) []string {
	inv, ok := p.(absoluter)
	if !ok {
		return nil
	}
	var displays []string
	for _, src := range s.Sources {
		displays = append(displays, src.Path)
	}
	for _, h := range s.Scope.ConfigHomes {
		displays = append(displays, h.Path)
	}
	displays = append(displays, s.Scope.Projects...)
	var out []string
	for _, d := range displays {
		if abs, ok := inv.AbsolutePath(d); ok {
			out = append(out, abs)
		}
	}
	return out
}

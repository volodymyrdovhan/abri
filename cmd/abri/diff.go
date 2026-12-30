package main

import (
	"errors"
	"flag"
	"fmt"
	"io"
	"strings"

	"github.com/volodymyrdovhan/abri/internal/app"
	"github.com/volodymyrdovhan/abri/internal/facts"
	"github.com/volodymyrdovhan/abri/internal/report"
	"github.com/volodymyrdovhan/abri/internal/reportfile"
)

// diff runs `abri diff`: it compares the two newest saved scans of the scope the flags name, reads
// only the state directory and the metadata of the named paths, opens no Claude Code file and saves
// no snapshot (spec FR-514). --no-snapshot and --versions are not its flags.
func diff(args []string, lookupEnv func(string) (string, bool), stdout, stderr io.Writer, d deps) int {
	var projects, configDirs, codexHomes, antigravityHomes, jsonTargets, htmlTargets []string
	debug := false
	flags := flag.NewFlagSet("diff", flag.ContinueOnError)
	flags.SetOutput(io.Discard)
	flags.Func("project", "a project whose scans to compare (repeatable)", func(v string) error { projects = append(projects, v); return nil })
	flags.Func("config-dir", "a Claude Code configuration home whose scans to compare (repeatable)", func(v string) error { configDirs = append(configDirs, v); return nil })
	flags.Func("codex-home", "a Codex home whose scans to compare (repeatable)", func(v string) error { codexHomes = append(codexHomes, v); return nil })
	flags.Func("antigravity-home", "a .gemini folder whose scans to compare for Antigravity (repeatable)", func(v string) error { antigravityHomes = append(antigravityHomes, v); return nil })
	flags.Func("json", "write the JSON document to a file, or to standard output (-)", func(v string) error { jsonTargets = append(jsonTargets, v); return nil })
	flags.Func("html", "write the HTML report to a file", func(v string) error { htmlTargets = append(htmlTargets, v); return nil })
	flags.BoolVar(&debug, "debug", false, "more diagnostics on standard error")
	if err := flags.Parse(args); err != nil || flags.NArg() > 0 || len(jsonTargets) > 1 || len(htmlTargets) > 1 {
		_, _ = io.WriteString(stderr, usage)
		return exitUsage
	}
	stateOverride, ok := stateDirOverride(lookupEnv)
	if !ok {
		_, _ = fmt.Fprintf(stderr, "abri: %s must be an absolute path\n", stateDirVariable)
		return exitUsage
	}

	log := newLogger(stderr, debug)
	wd, home, ok := d.directories(stderr)
	if !ok {
		return exitFailed
	}
	out, ok := parseOutputs(jsonTargets, htmlTargets, wd)
	if !ok {
		_, _ = io.WriteString(stderr, usage)
		return exitUsage
	}
	pinned, targets := out.pin(d.reportHooks, nil)
	defer func() {
		for _, t := range targets {
			t.Close()
		}
	}()
	guard := reportfile.NewGuard(targets)
	observe := guard.Observe
	if d.wrapObserve != nil {
		observe = d.wrapObserve(observe)
	}
	d.codexHomes = absoluteAll(wd, codexHomes)
	d.antigravityHomes = absoluteAll(wd, antigravityHomes)
	platform, agents, ok := d.wire(home, access{observe: observe, opened: guard.Opened})
	if !ok {
		_, _ = fmt.Fprintf(stderr, "abri: unsupported platform: %s\n", report.Escape(d.goos))
		return exitFailed
	}
	stateDir, hasState := d.stateDir(stateOverride, home)
	if !hasState {
		_, _ = fmt.Fprintf(stderr, "abri: no state directory on this platform: %s\n", report.Escape(d.goos))
		return exitFailed
	}

	source, compile := d.ruleSource()
	scanner := app.Scanner{Rules: source, Compile: compile, Platform: platform, Agents: agents, Version: version, Now: d.now, Log: log}
	selection, err := scanner.Scope(requestFrom(lookupEnv, wd, configDirs, projects))
	if errors.Is(err, app.ErrRulePack) {
		_, _ = fmt.Fprintf(stderr, "abri: %s\n", report.Escape(err.Error()))
		return exitFailed
	}
	if err != nil {
		_, _ = fmt.Fprintln(stderr, "abri: the scope could not be resolved")
		return exitFailed
	}

	show := displayFunc(platform)
	reportfile.RefuseInside(targets, stateDir)
	result := app.Differ{Open: d.openScope(stateDir, selection.Homes, selection.Projects, observe), Version: version, Selection: selection}.Diff()
	if result.Failure != nil {
		writeDiagnostics(stderr, []app.Diagnostic{*result.Failure}, show)
		return exitFailed
	}

	report.NameChanges(&result.Report)
	doc := report.NewDiff(facts.Tool{Name: "abri", Version: version}, selection.RulePack, report.DiffScope{
		ConfigHomes: displayAll(show, selection.Homes), Projects: displayAll(show, selection.Projects),
	}, result.Report)
	var jsonData, htmlData []byte
	if out.jsonStdout || out.jsonPath != "" {
		if jsonData, err = report.DiffJSON(doc); err != nil {
			_, _ = fmt.Fprintln(stderr, "abri: the JSON document could not be rendered")
			return exitFailed
		}
	}
	if out.htmlPath != "" {
		if htmlData, err = report.DiffHTML(doc); err != nil {
			_, _ = fmt.Fprintln(stderr, "abri: the HTML report could not be rendered")
			return exitFailed
		}
	}
	written, failed := writeReports(stderr, pinned, jsonData, htmlData, show)
	if out.jsonStdout {
		if _, err := stdout.Write(jsonData); err != nil {
			_, _ = fmt.Fprintln(stderr, "abri: the document could not be written")
			return exitFailed
		}
		writtenToStderr(stderr, written, doc.Notices)
	} else if err := (report.DiffTerminal{Written: written}).Render(stdout, doc); err != nil {
		_, _ = fmt.Fprintln(stderr, "abri: the report could not be written")
		return exitFailed
	}
	if failed {
		return exitFailed
	}
	return exitOK
}

func displayAll(show func(string) string, paths []string) []string {
	out := make([]string, 0, len(paths))
	for _, p := range paths {
		out = append(out, show(strings.TrimPrefix(strings.TrimPrefix(p, facts.CodexHomeScope), facts.AntigravityHomeScope)))
	}
	return out
}

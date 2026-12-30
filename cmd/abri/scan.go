package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"log/slog"
	"path/filepath"

	"github.com/volodymyrdovhan/abri/internal/agents/claudecode"
	"github.com/volodymyrdovhan/abri/internal/app"
	"github.com/volodymyrdovhan/abri/internal/facts"
	"github.com/volodymyrdovhan/abri/internal/report"
	"github.com/volodymyrdovhan/abri/internal/reportfile"
	"github.com/volodymyrdovhan/abri/internal/safefs"
	"github.com/volodymyrdovhan/abri/internal/snapshot"
)

// scan runs `abri scan`: standard output carries only the report, diagnostics go to standard
// error (FR-042).
func scan(args []string, lookupEnv func(string) (string, bool), stdout, stderr io.Writer, d deps) int {
	var projects, configDirs, codexHomes, antigravityHomes, jsonTargets, htmlTargets []string
	debug, versions, noSnapshot, checkLatest := false, false, false, false
	flags := flag.NewFlagSet("scan", flag.ContinueOnError)
	flags.SetOutput(io.Discard)
	flags.Func("project", "a project to assess (repeatable)", func(v string) error { projects = append(projects, v); return nil })
	flags.Func("config-dir", "a Claude Code configuration home to assess (repeatable)", func(v string) error { configDirs = append(configDirs, v); return nil })
	flags.Func("codex-home", "a Codex home to assess (repeatable)", func(v string) error { codexHomes = append(codexHomes, v); return nil })
	flags.Func("antigravity-home", "a .gemini folder to assess for Antigravity (repeatable)", func(v string) error { antigravityHomes = append(antigravityHomes, v); return nil })
	flags.Func("json", "write the JSON report to a file, or to standard output (-)", func(v string) error { jsonTargets = append(jsonTargets, v); return nil })
	flags.Func("html", "write the HTML report to a file", func(v string) error { htmlTargets = append(htmlTargets, v); return nil })
	flags.BoolVar(&versions, "versions", false, "list the declared components of each plugin with their version states")
	flags.BoolVar(&noSnapshot, "no-snapshot", false, "neither read nor save a snapshot: this scan is not compared and leaves no trace")
	flags.BoolVar(&checkLatest, "check-latest", false, "ask the public npm and PyPI registries for the latest versions, after showing the names and asking")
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
	// Report files are pinned before the scan, and every file access of the scan is compared with
	// them as it happens, so a report is never written over a file the scan read (spec FR-412).
	stateDir, hasState := d.stateDir(stateOverride, home)
	var refuse func(string) bool
	if noSnapshot && hasState {
		// With --no-snapshot the state directory is not touched, not even to open a report's folder
		// in it, so such a target is refused by its path alone (spec FR-516).
		refuse = func(path string) bool { return reportfile.InsideAsWritten(path, stateDir) }
	}
	pinned, targets := out.pin(d.reportHooks, refuse)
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

	req := requestFrom(lookupEnv, wd, configDirs, projects)
	source, compile := d.ruleSource()
	scanner := app.Scanner{Rules: source, Compile: compile, Platform: platform, Agents: agents, Version: version, Now: d.now, Log: log}
	outcome, err := scanner.Run(context.Background(), req)
	if errors.Is(err, app.ErrRulePack) {
		_, _ = fmt.Fprintf(stderr, "abri: %s\n", report.Escape(err.Error()))
		return exitFailed
	}
	if err != nil {
		_, _ = fmt.Fprintln(stderr, "abri: the scan could not run")
		return exitFailed
	}
	scanned := outcome.Scan
	log.Debug("scan finished", "contexts", len(scanned.Contexts), "facts", len(scanned.Facts), "findings", len(scanned.Findings))

	guard.Reported(reportedPaths(platform, scanned))

	// Change tracking: the baseline is read and compared before any output is rendered, and the
	// snapshot is saved only after every output was written (spec FR-515).
	show := displayFunc(platform)
	tracker := app.Tracker{Now: d.now, Name: report.NameChanges}
	switch {
	case noSnapshot, !hasState:
	default:
		tracker.Open = d.openScope(stateDir, outcome.Homes, outcome.Projects, observe)
	}
	if hasState && !noSnapshot {
		reportfile.RefuseInside(targets, stateDir)
	}
	tracking := tracker.Track(outcome)
	defer tracking.Close()
	writeDiagnostics(stderr, tracking.Notes, show)
	result := tracking.Scan

	// The one step that may connect anywhere, and only when the flag asks for it. Its result stands
	// beside the scan and is not part of the snapshot.
	var versionsPublished *facts.LatestReport
	if checkLatest {
		r := d.checkLatest(outcome, home, lookupEnv, access{observe: observe, opened: guard.Opened}, stderr)
		versionsPublished = &r
	}

	// Both bodies are rendered before any file is written; then the JSON file, the HTML file, and
	// only then standard output, whose "Reports written" section reflects what really happened
	// (spec FR-413).
	var jsonData, htmlData []byte
	if out.jsonStdout || out.jsonPath != "" {
		if jsonData, err = report.JSONWithLatest(result, versionsPublished); err != nil {
			_, _ = fmt.Fprintln(stderr, "abri: the JSON report could not be rendered")
			return exitFailed
		}
	}
	if out.htmlPath != "" {
		if htmlData, err = report.HTMLWithLatest(result, versionsPublished); err != nil {
			_, _ = fmt.Fprintln(stderr, "abri: the HTML report could not be rendered")
			return exitFailed
		}
	}
	written, failed := writeReports(stderr, pinned, jsonData, htmlData, show)
	if out.jsonStdout {
		// Standard output carries the JSON document and nothing else (spec FR-402).
		if _, err := stdout.Write(jsonData); err != nil {
			_, _ = fmt.Fprintln(stderr, "abri: the report could not be written")
			return exitFailed
		}
		writtenToStderr(stderr, written, result.Notices)
	} else {
		noColour, _ := lookupEnv(noColourVariable)
		term := report.Terminal{Colour: d.isTerminal && noColour == "", Versions: versions, Written: written, Latest: versionsPublished}
		if err := term.Render(stdout, result); err != nil {
			_, _ = fmt.Fprintln(stderr, "abri: the report could not be written")
			return exitFailed
		}
	}
	if !failed {
		writeDiagnostics(stderr, tracking.Commit(), show)
		if n := tracking.Unread(); n > 0 {
			log.Debug("snapshot prune left entries unread", "count", n)
		}
	}
	switch {
	case failed:
		return exitFailed
	case result.Partial, tracking.Degraded():
		return exitPartial
	}
	return exitOK
}

// requestFrom builds the request the flags and the environment describe: the homes and projects as
// absolute paths, the configuration home and search path variables, and whether a plugin location
// override is set (its value is never read).
func requestFrom(lookupEnv func(string) (string, bool), wd string, configDirs, projects []string) app.Request {
	env := map[string]string{}
	if dir, _ := lookupEnv(claudecode.ConfigDirVariable); dir != "" {
		env[claudecode.ConfigDirVariable] = absolute(wd, dir)
	}
	// The Codex home names files that are never opened and never identified.
	if dir, _ := lookupEnv("CODEX_HOME"); dir != "" {
		env["CODEX_HOME"] = absolute(wd, dir)
	}
	if path, _ := lookupEnv("PATH"); path != "" {
		env["PATH"] = path
	}
	_, pluginCacheOverride := lookupEnv(claudecode.PluginCacheDirVariable)
	return app.Request{ConfigDirs: absoluteAll(wd, configDirs), Projects: absoluteAll(wd, projects), Env: env, PluginCacheOverride: pluginCacheOverride}
}

// openScope gives the function that opens the store of the scope of these homes and projects. A
// scope with a Codex home of its own also compares with the scope without it until it has its own
// baseline (spec v0.1-8 FR-014).
func (d deps) openScope(stateDir string, homes, projects []string, observe func(safefs.Op, string)) func() app.SnapshotStore {
	open := d.openStore(stateDir, snapshot.ScopeKey(homes, projects), observe)
	if rest, labelled := snapshot.Unlabelled(homes); labelled {
		open = app.WithFallback(open, d.openStore(stateDir, snapshot.ScopeKey(rest, projects), observe))
	}
	return open
}

// openStore gives the function that opens the snapshot store of one scope. Every read of the state
// directory is reported to the report guard, so a report target that is a snapshot is refused.
func (d deps) openStore(stateDir, key string, observe func(safefs.Op, string)) func() app.SnapshotStore {
	hooks := d.stateHooks
	seen := hooks.Observe
	hooks.Observe = func(p string) {
		observe(safefs.OpLstat, p)
		if seen != nil {
			seen(p)
		}
	}
	return func() app.SnapshotStore { return stateStore{snapshot.Open(stateDir, key, hooks)} }
}

// stateDirVariable overrides the state directory, where snapshots are kept (spec FR-501).
const stateDirVariable = "ABRI_STATE_DIR"

// stateDirOverride reads ABRI_STATE_DIR. It reports false for a value that is empty or not an
// absolute path, which is a usage error.
func stateDirOverride(lookupEnv func(string) (string, bool)) (string, bool) {
	v, set := lookupEnv(stateDirVariable)
	if !set {
		return "", true
	}
	if v == "" || !filepath.IsAbs(v) {
		return "", false
	}
	return filepath.Clean(v), true
}

// newLogger writes diagnostics to standard error: warnings, and debug lines with --debug.
func newLogger(stderr io.Writer, debug bool) *slog.Logger {
	level := slog.LevelWarn
	if debug {
		level = slog.LevelDebug
	}
	return slog.New(slog.NewTextHandler(stderr, &slog.HandlerOptions{Level: level, ReplaceAttr: dropTime}))
}

// directories reads the working directory and the home directory, saying on standard error which
// one could not be found.
func (d deps) directories(stderr io.Writer) (wd, home string, ok bool) {
	wd, err := d.getwd()
	if err != nil {
		_, _ = fmt.Fprintln(stderr, "abri: the working directory cannot be read")
		return "", "", false
	}
	home, err = d.home()
	if err != nil {
		_, _ = fmt.Fprintln(stderr, "abri: the home directory cannot be found")
		return "", "", false
	}
	return wd, home, true
}

// noColourVariable is the standard variable that switches colour off (no-color.org).
const noColourVariable = "NO_COLOR" //nolint:misspell // the variable's standard name is spelt this way

// dropTime removes the timestamp from diagnostics, so standard error is stable.
func dropTime(groups []string, a slog.Attr) slog.Attr {
	if len(groups) == 0 && a.Key == slog.TimeKey {
		return slog.Attr{}
	}
	return a
}

func absolute(wd, p string) string {
	if filepath.IsAbs(p) {
		return filepath.Clean(p)
	}
	return filepath.Join(wd, p)
}

func absoluteAll(wd string, ps []string) []string {
	out := make([]string, 0, len(ps))
	for _, p := range ps {
		out = append(out, absolute(wd, p))
	}
	return out
}

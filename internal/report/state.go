package report

import (
	"slices"

	"github.com/volodymyrdovhan/abri/internal/facts"
)

// coverageCategory is the category of the rules that report what a scan did not cover.
const coverageCategory = "coverage"

// summaryState is the state the summary rules of the output specification pick, first match wins.
type summaryState int

const (
	// stateFindings: a finding outside the coverage category exists; the findings are the summary.
	stateFindings summaryState = iota
	// stateFailed: an agent could not be assessed; its "Not assessed" line says why, and no
	// sentence stands in for the configuration.
	stateFailed
	// stateNotConfigured: no Claude Code configuration was found.
	stateNotConfigured
	// stateUnknowns: at least one rule could not decide.
	stateUnknowns
	// stateClear: nothing to report.
	stateClear
)

// outcome is a scan sorted into what the summary and the independent sections need. The terminal
// and the HTML both read it, so the two cannot disagree about the state.
type outcome struct {
	state summaryState
	// found are the findings that decided something and unknown those that could not; both keep
	// the scan's order.
	found, unknown []facts.Finding
	// substantive is true when a finding outside the coverage category exists.
	substantive bool
	// merged says where a finding applies when it stands for the same finding in more than one
	// context, by finding id (see mergeContexts).
	merged map[string]string
}

func classify(s facts.Scan) outcome {
	var o outcome
	contexts := make(map[string]facts.Context, len(s.Contexts))
	for _, c := range s.Contexts {
		contexts[c.ID] = c
	}
	all, merged := mergeContexts(s.Findings, contexts)
	o.merged = merged
	for _, f := range all {
		if f.Outcome == facts.OutcomeUnknown {
			o.unknown = append(o.unknown, f)
		} else {
			o.found = append(o.found, f)
		}
	}
	failed := slices.ContainsFunc(s.Agents, func(a facts.Agent) bool { return a.State == facts.StateUnknown })
	// Coverage findings say what the scan did not cover; they never stand for the configuration
	// itself, so they do not replace the summary line.
	o.substantive = slices.ContainsFunc(o.found, func(f facts.Finding) bool { return f.Category != coverageCategory })
	switch {
	case o.substantive:
		o.state = stateFindings
	case failed:
		o.state = stateFailed
	case !s.Configured:
		o.state = stateNotConfigured
	case len(o.unknown) > 0:
		o.state = stateUnknowns
	default:
		o.state = stateClear
	}
	return o
}

// where says where a finding applies.
func (o outcome) where(contexts map[string]facts.Context, f facts.Finding) string {
	if in, ok := o.merged[f.ID]; ok {
		return in
	}
	return describeFinding(contexts, f)
}

// sentence is the summary sentence of a state; the first two states have none.
func (o outcome) sentence() string {
	switch o.state {
	case stateNotConfigured:
		return "No Claude Code configuration found."
	case stateUnknowns:
		return "No confirmed findings; some results could not be decided (below)."
	case stateClear:
		return "No findings."
	case stateFindings, stateFailed:
		return ""
	}
	return ""
}

// coverageAfterSummary reports whether coverage findings print after the summary sentence: when
// the findings did not already show them and some exist.
func (o outcome) coverageAfterSummary() bool {
	return !o.substantive && len(o.found) > 0
}

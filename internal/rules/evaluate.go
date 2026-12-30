package rules

import (
	"fmt"
	"regexp"
	"slices"
	"strconv"
	"strings"

	"github.com/google/cel-go/cel"

	"github.com/volodymyrdovhan/abri/internal/facts"
)

// Input is one context's facts and what evaluation needs to know about the scan.
type Input struct {
	Context facts.Context
	Facts   []facts.Fact
	Sources map[string]facts.Source
	// Platform is the scanned operating system, as in applies.platforms.
	Platform string
	// Version is the agent's version, or "" when unknown.
	Version string
}

// EvalError is a rule that failed at evaluation; its outcome is unknown in that context.
type EvalError struct {
	Rule    string
	Context string
	Err     error
}

// Limitations added by evaluation (FR-109, research R16).
const (
	LimitVersionUnknown = "Claude Code version not checked: the result assumes a version in the verified range."
	LimitVersionNewer   = "Claude Code is newer than the versions this rule was checked against."
	LimitVersionOlder   = "Claude Code is older than the versions this rule was checked against."
)

// versionLimit words a version limitation for the rule's agent; the constants name Claude Code.
func versionLimit(text, client string) string {
	return strings.Replace(text, facts.AgentName(facts.AgentClaudeCode), facts.AgentName(client), 1)
}

// Evaluate runs every applicable rule of the context's agent.
func (e *Engine) Evaluate(in Input) ([]facts.Finding, []EvalError) {
	var out []facts.Finding
	var errs []EvalError
	for _, r := range e.rules {
		// A rule speaks about one agent: the same fact kind means another thing for another one.
		if r.def.Applies.Client != in.Context.Agent {
			continue
		}
		if r.def.SubjectKind != "" {
			var perFact []facts.Finding
			shared := r.sharedFacts(in)
			for _, fact := range in.Facts {
				if fact.Kind != r.def.SubjectKind || fact.Context != in.Context.ID {
					continue
				}
				partition := in
				partition.Facts = append([]facts.Fact{fact}, shared...)
				f, err := r.evaluate(partition)
				if err != nil {
					errs = append(errs, EvalError{Rule: r.def.ID, Context: in.Context.ID, Err: err})
				}
				if f != nil {
					perFact = append(perFact, *f)
				}
			}
			out = append(out, r.merge(in.Context, perFact)...)
			continue
		}
		f, err := r.evaluate(in)
		if err != nil {
			errs = append(errs, EvalError{Rule: r.def.ID, Context: in.Context.ID, Err: err})
		}
		if f != nil {
			out = append(out, *f)
		}
	}
	return out, errs
}

// sharedFacts are the facts of the rule's context kinds in the context: what every evaluation of a
// rule with a subject kind sees besides its subject fact. They are gathered once per rule.
func (r compiled) sharedFacts(in Input) []facts.Fact {
	if len(r.def.ContextKinds) == 0 {
		return nil
	}
	var out []facts.Fact
	for _, f := range in.Facts {
		if f.Context == in.Context.ID && slices.Contains(r.def.ContextKinds, f.Kind) {
			out = append(out, f)
		}
	}
	return out
}

func (r compiled) evaluate(in Input) (*facts.Finding, error) {
	if !slices.Contains(r.def.Applies.Platforms, in.Platform) {
		return nil, nil
	}
	var cited []facts.Fact
	for _, f := range in.Facts {
		if slices.Contains(r.def.Requires, f.Kind) || slices.Contains(r.def.ContextKinds, f.Kind) {
			cited = append(cited, f)
		}
	}
	if len(cited) == 0 {
		return nil, nil
	}
	vars := map[string]any{"facts": activation(in.Facts)}

	outcome, err := r.outcome(vars)
	if err != nil {
		f := r.finding(in, cited, facts.OutcomeUnknown, facts.ReasonRuleEvaluation)
		return &f, err
	}
	if outcome == "" {
		return nil, nil
	}
	reason := facts.Reason("")
	if outcome == facts.OutcomeUnknown {
		reason = citedReason(cited)
	}
	if in.Version != "" {
		if v, ok := ParseVersion(in.Version); ok && r.versions.Locate(v) == Older {
			outcome, reason = facts.OutcomeUnknown, facts.ReasonVersionOutsideRange
		}
	}
	f := r.finding(in, cited, outcome, reason)
	return &f, nil
}

// outcome returns finding, unknown or "" (nothing), in the order the data model gives.
func (r compiled) outcome(vars map[string]any) (facts.Outcome, error) {
	for i, p := range r.preconditions {
		ok, err := run(p, vars)
		if err != nil {
			return "", fmt.Errorf("preconditions[%d]: %w", i, err)
		}
		if !ok {
			return "", nil
		}
	}
	for i, p := range r.exclusions {
		ok, err := run(p, vars)
		if err != nil {
			return "", fmt.Errorf("exclusions[%d]: %w", i, err)
		}
		if ok {
			return "", nil
		}
	}
	ok, err := run(r.when, vars)
	if err != nil {
		return "", fmt.Errorf("when: %w", err)
	}
	if ok {
		return facts.OutcomeFinding, nil
	}
	ok, err = run(r.unknownWhen, vars)
	if err != nil {
		return "", fmt.Errorf("unknown_when: %w", err)
	}
	if ok {
		return facts.OutcomeUnknown, nil
	}
	return "", nil
}

func run(p cel.Program, vars map[string]any) (bool, error) {
	val, _, err := p.Eval(vars)
	if err != nil {
		return false, err
	}
	b, ok := val.Value().(bool)
	if !ok {
		return false, fmt.Errorf("condition returned %T, not a boolean", val.Value())
	}
	return b, nil
}

func activation(fs []facts.Fact) []any {
	list := make([]any, 0, len(fs))
	for _, f := range fs {
		attrs := f.Attrs
		if attrs == nil {
			attrs = map[string]any{}
		}
		list = append(list, map[string]any{"kind": f.Kind, "subject": f.Subject, "attrs": attrs})
	}
	return list
}

func citedReason(cited []facts.Fact) facts.Reason {
	for _, f := range cited {
		if s, ok := f.Attrs["reason"].(string); ok && s != "" {
			return facts.Reason(s)
		}
	}
	return ""
}

func (r compiled) finding(in Input, cited []facts.Fact, outcome facts.Outcome, reason facts.Reason) facts.Finding {
	d := r.def
	evidence := facts.EvidenceConfigured
	var limitations []string
	var subjects []string
	var sources []facts.FindingSource
	seen := map[string]bool{}
	for _, f := range cited {
		evidence = facts.Weaker(evidence, f.Evidence.State)
		limitations = appendNew(limitations, f.Evidence.Limitations...)
		subjects = appendNew(subjects, f.Subject)
		for _, ref := range f.Evidence.Sources {
			src := in.Sources[ref.Source]
			key := src.Path + "\x00" + ref.Key + "\x00" + string(ref.Absent)
			if seen[key] {
				continue
			}
			seen[key] = true
			sources = append(sources, facts.FindingSource{Path: src.Path, Key: ref.Key, Scope: src.Scope, Decides: ref.Decides, Absent: ref.Absent})
		}
	}
	if v, ok := ParseVersion(in.Version); !ok {
		evidence = facts.Weaker(evidence, facts.EvidenceInferred)
		limitations = appendNew(limitations, versionLimit(LimitVersionUnknown, d.Applies.Client))
	} else {
		switch r.versions.Locate(v) {
		case Newer:
			evidence = facts.Weaker(evidence, facts.EvidenceInferred)
			limitations = appendNew(limitations, versionLimit(LimitVersionNewer, d.Applies.Client))
		case Older:
			limitations = appendNew(limitations, versionLimit(LimitVersionOlder, d.Applies.Client))
		case InRange:
		}
	}
	if d.EvidenceAtMost != "" {
		evidence = facts.Weaker(evidence, facts.EvidenceState(d.EvidenceAtMost))
	}
	if outcome == facts.OutcomeUnknown {
		evidence = facts.EvidenceUnknown
	}
	limitations = appendNew(d.Limitations, limitations...)
	slices.Sort(subjects)
	f := facts.Finding{
		Rule:        facts.RuleRef{ID: d.ID, Version: d.Version},
		Title:       d.Title,
		Category:    d.Category,
		Context:     in.Context.ID,
		Outcome:     outcome,
		Reason:      reason,
		Severity:    facts.Severity(d.Severity),
		Evidence:    evidence,
		Consequence: d.Consequence,
		Subjects:    subjects,
		Limitations: limitations,
		Sources:     sources,
		Impact:      d.Impact,
		Items:       []facts.FindingItem{},
	}
	if d.SubjectKind == "" {
		f.ID = facts.ShortID(append([]string{d.ID, in.Context.ID}, subjects...)...)
		values := placeholderValues(in.Context, cited)
		f.Explain = facts.Explain{
			Simple:    fill(d.Explain.Simple, values),
			Technical: fill(d.Explain.Technical, values),
			Expert:    fill(d.Explain.Expert, values),
		}
		return f
	}
	// A rule that reports per fact makes a group of one here; merge joins the groups of one context.
	for _, c := range cited {
		if c.Kind == d.SubjectKind {
			f.Items = append(f.Items, r.item(in, c))
		}
	}
	f.ID = groupID(d.ID, in.Context.ID, outcome, reason)
	f.Explain = r.groupExplain(in.Context, len(f.Items))
	return f
}

// groupID names a group of findings of one rule: the context and what the rule concluded, not
// which facts it concluded it about, so it stays when an item joins or leaves.
func groupID(rule, context string, outcome facts.Outcome, reason facts.Reason) string {
	return facts.ShortID(rule, context, string(outcome), string(reason))
}

// item is the part of a grouped finding that belongs to one fact (spec FR-616).
func (r compiled) item(in Input, c facts.Fact) facts.FindingItem {
	values := placeholderValues(in.Context, []facts.Fact{c})
	item := facts.FindingItem{
		ID:      facts.ShortID(r.def.ID, in.Context.ID, c.Subject),
		Subject: c.Subject,
		Label:   fill(r.def.Item.Label, values),
		Detail:  fill(r.def.Item.Detail, values),
		Sources: []facts.FindingSource{},
	}
	for _, ref := range c.Evidence.Sources {
		src := in.Sources[ref.Source]
		item.Sources = append(item.Sources, facts.FindingSource{Path: src.Path, Key: ref.Key, Scope: src.Scope, Decides: ref.Decides, Absent: ref.Absent})
	}
	return item
}

// groupExplain fills the group-level texts, which have only {context} and {count}.
func (r compiled) groupExplain(c facts.Context, count int) facts.Explain {
	values := map[string]string{"context": c.Describe(), "count": strconv.Itoa(count)}
	return facts.Explain{
		Simple:    fill(r.def.Explain.Simple, values),
		Technical: fill(r.def.Explain.Technical, values),
		Expert:    fill(r.def.Explain.Expert, values),
	}
}

// merge joins the findings of a rule's facts that share an outcome and a reason into one finding
// with an item per fact, in subject order. Sources and limitations are the unions, the evidence the
// weakest, and the group text is filled once with the final count (spec FR-616).
func (r compiled) merge(c facts.Context, perFact []facts.Finding) []facts.Finding {
	// Subject order first, so nothing below depends on the order the facts arrived in.
	perFact = slices.Clone(perFact)
	slices.SortFunc(perFact, func(a, b facts.Finding) int { return strings.Compare(a.Items[0].Subject, b.Items[0].Subject) })
	var groups []*facts.Finding
	index := map[string]*facts.Finding{}
	for _, f := range perFact {
		key := string(f.Outcome) + "\x00" + string(f.Reason)
		g, ok := index[key]
		if !ok {
			cp := f
			cp.Items = slices.Clone(f.Items)
			index[key] = &cp
			groups = append(groups, &cp)
			continue
		}
		g.Items = append(g.Items, f.Items...)
		g.Subjects = appendNew(g.Subjects, f.Subjects...)
		g.Limitations = appendNew(g.Limitations, f.Limitations...)
		g.Evidence = facts.Weaker(g.Evidence, f.Evidence)
		for _, s := range f.Sources {
			if !slices.ContainsFunc(g.Sources, func(o facts.FindingSource) bool { return o.Path == s.Path && o.Key == s.Key }) {
				g.Sources = append(g.Sources, s)
			}
		}
	}
	out := make([]facts.Finding, 0, len(groups))
	for _, g := range groups {
		slices.Sort(g.Subjects)
		g.Explain = r.groupExplain(c, len(g.Items))
		out = append(out, *g)
	}
	// A finding before an unknown, then by reason.
	slices.SortStableFunc(out, func(a, b facts.Finding) int {
		if a.Outcome != b.Outcome {
			if a.Outcome == facts.OutcomeFinding {
				return -1
			}
			return 1
		}
		return strings.Compare(string(a.Reason), string(b.Reason))
	})
	return out
}

var placeholder = regexp.MustCompile(`\{([A-Za-z]+)\}`)

// placeholderValues collects the string attributes of the cited facts; the first fact that has
// an attribute wins, in the order the facts were cited.
func placeholderValues(c facts.Context, cited []facts.Fact) map[string]string {
	values := map[string]string{"context": c.Describe()}
	for _, f := range cited {
		for k, v := range f.Attrs {
			if s, ok := v.(string); ok && s != "" {
				if _, taken := values[k]; !taken {
					values[k] = s
				}
			}
		}
	}
	return values
}

func fill(text string, values map[string]string) string {
	return placeholder.ReplaceAllStringFunc(text, func(m string) string {
		if v, ok := values[m[1:len(m)-1]]; ok {
			return v
		}
		return "unknown"
	})
}

func appendNew(list []string, items ...string) []string {
	out := slices.Clone(list)
	for _, it := range items {
		if !slices.Contains(out, it) {
			out = append(out, it)
		}
	}
	return out
}

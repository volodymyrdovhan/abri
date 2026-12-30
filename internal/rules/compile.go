package rules

import (
	"cmp"
	"errors"
	"fmt"
	"slices"

	"github.com/google/cel-go/cel"

	"github.com/volodymyrdovhan/abri/internal/facts"
)

// costLimit bounds the work one condition may do on one context (research R17).
const costLimit = 100000

// Engine holds a checked, compiled rule pack.
type Engine struct {
	Version string
	rules   []compiled
}

type compiled struct {
	def           Definition
	versions      Constraint
	when          cel.Program
	unknownWhen   cel.Program
	preconditions []cel.Program
	exclusions    []cel.Program
}

// Compile checks every rule against FR-028 and compiles its conditions. Any failure stops the
// whole pack, naming the rule (fail closed).
func Compile(pack PackDefinition) (*Engine, error) {
	env, err := cel.NewEnv(cel.Variable("facts", cel.ListType(cel.MapType(cel.StringType, cel.DynType))))
	if err != nil {
		return nil, fmt.Errorf("rule environment: %w", err)
	}
	if len(pack.Rules) == 0 {
		return nil, errors.New("the rule pack holds no rules")
	}
	e := &Engine{Version: pack.Version}
	seen := map[string]bool{}
	for _, d := range pack.Rules {
		if err := Check(d); err != nil {
			return nil, err
		}
		if seen[d.ID] {
			return nil, fmt.Errorf("rule %s: defined twice", d.ID)
		}
		seen[d.ID] = true
		c := compiled{def: d}
		c.versions, _ = ParseConstraint(d.Applies.Versions)
		if c.when, err = program(env, d.ID, "when", d.When); err != nil {
			return nil, err
		}
		if c.unknownWhen, err = program(env, d.ID, "unknown_when", d.UnknownWhen); err != nil {
			return nil, err
		}
		for i, expr := range d.Preconditions {
			p, err := program(env, d.ID, fmt.Sprintf("preconditions[%d]", i), expr)
			if err != nil {
				return nil, err
			}
			c.preconditions = append(c.preconditions, p)
		}
		for i, expr := range d.Exclusions {
			p, err := program(env, d.ID, fmt.Sprintf("exclusions[%d]", i), expr)
			if err != nil {
				return nil, err
			}
			c.exclusions = append(c.exclusions, p)
		}
		e.rules = append(e.rules, c)
	}
	return e, nil
}

// Locate places a version of one agent against the verified ranges of that agent's rules: older
// or newer when any of them says so, otherwise in range. ok is false when the pack holds no rule
// for the agent, so nothing has been checked.
func (e *Engine) Locate(client string, v []int) (pos Position, ok bool) {
	pos = InRange
	for _, r := range e.rules {
		if r.def.Applies.Client != client {
			continue
		}
		ok = true
		switch r.versions.Locate(v) {
		case Older:
			return Older, true
		case Newer:
			pos = Newer
		case InRange:
		}
	}
	return pos, ok
}

// RuleCount is the number of rules in the pack.
func (e *Engine) RuleCount() int { return len(e.rules) }

// Catalogue lists every rule of the pack with the documentation it cites, sorted by ID, for the
// reports that link a finding to its sources.
func (e *Engine) Catalogue() []facts.RuleInfo {
	out := make([]facts.RuleInfo, 0, len(e.rules))
	for _, r := range e.rules {
		info := facts.RuleInfo{ID: r.def.ID, Version: r.def.Version, Title: r.def.Title, Sources: make([]facts.RuleLink, 0, len(r.def.Sources))}
		for _, s := range r.def.Sources {
			info.Sources = append(info.Sources, facts.RuleLink{URL: s.URL, Section: s.Section, Reviewed: s.Reviewed})
		}
		out = append(out, info)
	}
	slices.SortFunc(out, func(a, b facts.RuleInfo) int { return cmp.Compare(a.ID, b.ID) })
	return out
}

func program(env *cel.Env, id, field, expr string) (cel.Program, error) {
	ast, issues := env.Compile(expr)
	if issues != nil && issues.Err() != nil {
		return nil, fmt.Errorf("rule %s: %s: %w", id, field, issues.Err())
	}
	if ast.OutputType() != cel.BoolType {
		return nil, fmt.Errorf("rule %s: %s must be a boolean condition", id, field)
	}
	p, err := env.Program(ast, cel.CostLimit(costLimit))
	if err != nil {
		return nil, fmt.Errorf("rule %s: %s: %w", id, field, err)
	}
	return p, nil
}

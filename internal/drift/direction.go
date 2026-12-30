package drift

import (
	"bytes"
	"encoding/json"
	"fmt"
	"slices"

	"github.com/volodymyrdovhan/abri/internal/facts"
)

// verdict is the direction of a change and the reason for it.
type verdict struct {
	direction facts.Direction
	reason    string
}

// presence reads a fact of a kind appearing or going away from the rule pack's table. A kind the
// table does not list, or lists without a direction, is unknown.
func presence(table facts.ChangeDirections, kind string, change facts.ChangeKind) verdict {
	k := table.Kinds[kind]
	d, word := k.Added, "adding"
	if change == facts.ChangeKindRemoved {
		d, word = k.Removed, "removing"
	}
	if d == "" || d == facts.DirectionUnknown {
		return verdict{facts.DirectionUnknown, facts.ExplainNotClassified}
	}
	return verdict{d, fmt.Sprintf("the rule pack reads %s this kind of item as %s", word, d)}
}

// attribute is one attribute that differs between two facts, as the reports show its value.
type attribute struct {
	name          string
	before, after string
	// orderOnly is true when both values are lists with the same elements in another order.
	orderOnly bool
}

// attributeVerdict reads one changed attribute against the table.
func attributeVerdict(a attribute, rule facts.AttributeDirection, listed bool) verdict {
	switch {
	case a.orderOnly && rule.Ordered:
		return verdict{facts.DirectionUnknown, facts.ExplainOrderChanged}
	case a.orderOnly:
		return verdict{facts.DirectionNeutral, facts.ExplainOrderOnly}
	case !listed:
		return verdict{facts.DirectionUnknown, facts.ExplainNotClassified}
	case rule.Neutral:
		return verdict{facts.DirectionNeutral, facts.ExplainNeutral}
	case len(rule.Order) == 0:
		return verdict{facts.DirectionUnknown, facts.ExplainNotClassified}
	}
	from, to := slices.Index(rule.Order, a.before), slices.Index(rule.Order, a.after)
	switch {
	case from < 0 || to < 0:
		return verdict{facts.DirectionUnknown, facts.ExplainOutsideOrder}
	case to > from:
		return verdict{facts.DirectionWidened, fmt.Sprintf("%s went from %s to %s, which is wider", a.name, a.before, a.after)}
	default:
		return verdict{facts.DirectionNarrowed, fmt.Sprintf("%s went from %s to %s, which is narrower", a.name, a.before, a.after)}
	}
}

// aggregate gives the direction of a fact with several changes: unknown when any is unknown,
// because unknown is never shown as safe and never hidden behind a widening; unknown with the
// reason "mixed" when some widened and some narrowed; otherwise the one direction they share,
// with neutral changes not counting against it. The reason is the first deciding verdict's.
func aggregate(vs []verdict) verdict {
	var widened, narrowed, neutral *verdict
	for i := range vs {
		v := &vs[i]
		switch v.direction {
		case facts.DirectionUnknown:
			return *v
		case facts.DirectionWidened:
			widened = cmpFirst(widened, v)
		case facts.DirectionNarrowed:
			narrowed = cmpFirst(narrowed, v)
		case facts.DirectionNeutral:
			neutral = cmpFirst(neutral, v)
		}
	}
	switch {
	case widened != nil && narrowed != nil:
		return verdict{facts.DirectionUnknown, facts.ExplainMixed}
	case widened != nil:
		return *widened
	case narrowed != nil:
		return *narrowed
	case neutral != nil:
		return *neutral
	}
	return verdict{facts.DirectionUnknown, facts.ExplainNotClassified}
}

func cmpFirst(first, next *verdict) *verdict {
	if first != nil {
		return first
	}
	return next
}

// normalise gives a value the shape JSON would give it, so that a value read from a snapshot and
// the same value held in memory compare equal: numbers become float64, lists []any.
func normalise(v any) any {
	b, err := json.Marshal(v)
	if err != nil {
		return fmt.Sprint(v)
	}
	var out any
	if err := json.Unmarshal(b, &out); err != nil {
		return fmt.Sprint(v)
	}
	return out
}

// text shows a normalised value the way the reports show it: a string as it is, anything else as
// compact JSON.
func text(v any) string {
	switch x := v.(type) {
	case nil:
		return ""
	case string:
		return x
	}
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(v); err != nil {
		return fmt.Sprint(v)
	}
	return string(bytes.TrimSuffix(buf.Bytes(), []byte("\n")))
}

// sameElements reports whether two normalised values are lists holding the same elements in a
// different order.
func sameElements(a, b any) bool {
	x, xok := a.([]any)
	y, yok := b.([]any)
	if !xok || !yok || len(x) != len(y) {
		return false
	}
	return slices.Equal(sortedTexts(x), sortedTexts(y))
}

func sortedTexts(list []any) []string {
	out := make([]string, len(list))
	for i, e := range list {
		out[i] = text(e)
	}
	slices.Sort(out)
	return out
}

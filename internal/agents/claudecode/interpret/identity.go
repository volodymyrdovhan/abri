package interpret

import (
	"github.com/volodymyrdovhan/abri/internal/agents/claudecode"
	"github.com/volodymyrdovhan/abri/internal/facts"
)

// limitContentUnseen is the statement a fact carries when its content has no observed identity.
const limitContentUnseen = "A change to this content cannot be seen."

// setIdentity writes the report-visible identity attributes of a fact: the state and, for an
// unknown identity, the reason. An entry that stands for no file has none (spec FR-511). The
// identity itself never enters the attributes.
func setIdentity(attrs map[string]any, id facts.Identity, ok bool) {
	state := facts.ContentIdentityNone
	if ok {
		state = id.State()
	}
	attrs["contentIdentity"] = string(state)
	if ok && id.Reason() != "" {
		attrs["contentIdentityReason"] = string(id.Reason())
	}
}

// identityFor looks up the identity a handle stands for.
func (in interpreter) identityFor(ref claudecode.IdentityRef) (facts.Identity, bool) {
	return in.table.IdentityOf(ref)
}

// keepIdentity keeps the identity of a fact beside the scan, keyed by the fact's identifier.
func (in interpreter) keepIdentity(f facts.Fact, id facts.Identity, ok bool) {
	if ok {
		in.found[f.ID] = id
	}
}

// unseen says whether a fact's content has no observed identity.
func unseen(id facts.Identity, ok bool) bool {
	return !ok || id.State() != facts.ContentIdentityObserved
}

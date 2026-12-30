package drift

import "github.com/volodymyrdovhan/abri/internal/facts"

// identityResult is what comparing the protected identities of one fact found.
type identityResult struct {
	// changed is true when the content hash or the install commit differs.
	changed bool
	// notCompared lists why some part of the identity was not compared.
	notCompared []facts.NotComparedReason
}

// compareIdentity compares the content hash and the install commit of one fact, each on its own,
// and only when both sides hold it under the same identity scheme and credential-name list. A
// part present on one side only, or unknown on either, is not compared and is said so; it is never
// a change (spec FR-510, FR-512). A fact that neither snapshot holds an identity for, observed or
// unknown, has nothing to compare and nothing to say.
func compareIdentity(id string, from, to Side, was, now facts.Fact) identityResult {
	a, b := from.Identities[id], to.Identities[id]
	if a.State() != facts.ContentIdentityObserved && b.State() != facts.ContentIdentityObserved {
		// Nothing was observed on either side. A component whose identity could not be computed,
		// or that its own report entry says has one, is said to be not compared, never silent
		// (spec FR-512); a kind that has no identity says nothing.
		if a.State() == facts.ContentIdentityUnknown || b.State() == facts.ContentIdentityUnknown ||
			claimsIdentity(was) || claimsIdentity(now) {
			return identityResult{notCompared: []facts.NotComparedReason{facts.NotComparedIdentityUnavailable}}
		}
		return identityResult{}
	}
	switch {
	case from.Scheme != to.Scheme:
		return identityResult{notCompared: []facts.NotComparedReason{facts.NotComparedSchemeChanged}}
	case from.NameList != to.NameList:
		return identityResult{notCompared: []facts.NotComparedReason{facts.NotComparedNamesChanged}}
	}
	var r identityResult
	unavailable := false
	for _, part := range [][2]string{
		{observedPart(a, a.ContentHash()), observedPart(b, b.ContentHash())},
		{observedPart(a, a.InstallCommit()), observedPart(b, b.InstallCommit())},
	} {
		switch {
		case part[0] == "" && part[1] == "":
		case part[0] != "" && part[1] != "":
			r.changed = r.changed || part[0] != part[1]
		default:
			unavailable = true
		}
	}
	if unavailable {
		r.notCompared = append(r.notCompared, facts.NotComparedIdentityUnavailable)
	}
	return r
}

// observedPart returns a part of an identity, or empty when the identity is not observed.
func observedPart(id facts.Identity, part string) string {
	if id.State() != facts.ContentIdentityObserved {
		return ""
	}
	return part
}

// claimsIdentity says whether a fact's own `contentIdentity` attribute is observed or unknown, so
// the snapshot should hold an identity for it.
func claimsIdentity(f facts.Fact) bool {
	state, _ := f.Attrs["contentIdentity"].(string)
	return state == string(facts.ContentIdentityObserved) || state == string(facts.ContentIdentityUnknown)
}

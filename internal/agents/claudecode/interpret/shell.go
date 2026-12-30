package interpret

import (
	"slices"
	"strings"

	"github.com/volodymyrdovhan/abri/internal/agents/claudecode"
	"github.com/volodymyrdovhan/abri/internal/facts"
)

// Shell breadths (research R4), narrowest first.
const (
	breadthNone    = "none"
	breadthLimited = "limited"
	breadthBroad   = "broad"
	breadthAny     = "any"
)

// Shell results.
const (
	resultAllowed  = "allowed"
	resultAsks     = "asks"
	resultDenied   = "denied"
	resultReviewed = "reviewed"
	resultUnknown  = "unknown"
)

type bashRule struct {
	text    string
	breadth string
	layer   layer
}

type shellResult struct {
	result     string
	breadth    string
	reason     facts.Reason
	couldBeAny bool
	decider    *bashRule
	viaMode    bool
	// waiting are the allow rules that wait for the folder to be trusted, as "rule in file".
	waiting     []string
	refs        []facts.SourceRef
	limitations []string
	evidence    facts.EvidenceState
	// sandboxed is the sandbox state reported beside the result; viaSandbox says the sandbox's
	// auto-allow, not a rule or the mode, lets commands run without a prompt (spec FR-221).
	sandboxed  sandboxState
	viaSandbox bool
	sandbox    sandboxResult
	// residual is the set of possible results for the commands no allow rule grants (spec
	// FR-6B02). denyRules counts the permissions.deny rules of the layers that apply, and denyKnown
	// says every one of those layers was assessed (spec FR-6B12).
	residual   resultSet
	denyRules  int
	denyKnown  bool
	denyReason facts.Reason
	// approval is whether the sandbox runs commands without a prompt; when it is unknown, branches
	// holds the result with the approval on and with it off, for the results that depend on the
	// shell to be joined the same way (phase 6c FR-6C01).
	approval tri
	branches []shellResult
}

// outcome is one candidate answer while some input is undecided.
type outcome struct {
	result, breadth string
	reason          facts.Reason
	decider         *bashRule
}

// resolveShell computes the shell result for one context. When the sandbox's automatic approval is
// undecided it computes the result with the approval on and off: an equal answer stands, with the
// approval-off branch's decider and sources, which do not depend on the approval; different answers
// give unknown (phase 6c FR-6C01).
func (in interpreter) resolveShell(ls []layer, session facts.Session, mode modeResult, trust *claudecode.Trust, sb sandboxResult) shellResult {
	approval := sb.approval(mode)
	if approval != triUnknown {
		r := in.resolveShellOnce(ls, session, mode, trust, sb)
		r.approval = approval
		return r
	}
	on := in.resolveShellOnce(ls, session, mode, trust, sb.withApproval(triYes))
	off := in.resolveShellOnce(ls, session, mode, trust, sb.withApproval(triNo))
	on.approval, off.approval = triYes, triNo
	r := off
	r.sandbox, r.approval, r.branches = sb, triUnknown, []shellResult{on, off}
	r.refs = append(slices.Clone(off.refs), sb.refs...)
	if on.result != off.result || on.breadth != off.breadth {
		r.result, r.breadth, r.reason, r.couldBeAny, r.evidence = resultUnknown, breadthNone, facts.ReasonSandboxApprovalUnknown, true, facts.EvidenceUnknown
		r.decider, r.viaMode, r.viaSandbox, r.waiting = nil, false, false, nil
	}
	if !slices.Equal(on.residual, off.residual) {
		r.residual = newSet(resultUnknown)
	}
	return r
}

// resolveShellOnce computes the shell result for one context and one decided approval, in the
// order of spec FR-106 with the sandbox of spec FR-221 applied on top. An undecided sandbox makes
// unknown any answer that a working sandbox would turn into allowed commands of any breadth.
func (in interpreter) resolveShellOnce(ls []layer, session facts.Session, mode modeResult, trust *claudecode.Trust, sb sandboxResult) shellResult {
	r := in.resolveShellRules(ls, session, mode, trust, sb)
	r.sandboxed, r.sandbox = sb.state, sb
	denied := r.result == resultDenied && r.decider != nil && ruleKind(r) == "deny"
	hidden := in.mayAutoApprove(sb, mode) && !r.couldBeAny
	if sb.state == sandboxUnknown && (r.result != resultUnknown || hidden) && !denied && (r.result != resultAllowed || r.breadth != breadthAny) {
		r.result, r.breadth, r.reason, r.couldBeAny, r.evidence = resultUnknown, breadthNone, sb.reason, true, facts.EvidenceUnknown
		r.decider, r.waiting = nil, nil
		r.refs = append(r.refs, sb.refs...)
	}
	r.residual = in.residual(ls, session, mode, sb, r)
	r.denyRules, r.denyKnown, r.denyReason = denyRules(ls)
	return r
}

// denyRules counts the permissions.deny rules of the layers that apply, and reports whether every
// one of those layers could be assessed: a file or a deny list that could not be read, or a
// managed document of a clashing type, leaves the count undecided (spec FR-6B12).
func denyRules(ls []layer) (int, bool, facts.Reason) {
	n, known := 0, true
	var reason facts.Reason
	for _, l := range ls {
		if !l.s.Known() || l.s.Deny.State == facts.StateUnknown {
			if known {
				reason = l.valueReason()
			}
			known = false
			continue
		}
		n += len(l.s.Deny.Items)
	}
	return n, known, reason
}

// resolveShellRules is the shell result from the permission rules and the mode, and from the
// sandbox when it approves commands itself.
func (in interpreter) resolveShellRules(ls []layer, session facts.Session, mode modeResult, trust *claudecode.Trust, sb sandboxResult) shellResult {
	r := shellResult{limitations: slices.Clone(mode.limitations), refs: in.bashRefs(ls)}
	unknown := func(reason facts.Reason) shellResult {
		r.result, r.breadth, r.reason, r.couldBeAny, r.evidence = resultUnknown, breadthNone, reason, true, facts.EvidenceUnknown
		r.refs = append(r.refs, unknownFileRefs(ls)...)
		return r
	}
	// 1. A bare deny anywhere decides, whatever else is unknown.
	if d := bare(ls, func(s claudecode.Settings) claudecode.List { return s.Deny }); d != nil {
		r.result, r.breadth, r.decider, r.evidence = resultDenied, breadthNone, d, facts.EvidenceConfigured
		r.markDecider()
		return r
	}
	for _, l := range ls {
		switch {
		case !l.s.Known():
			return unknown(l.s.Reason)
		case l.s.Allow.State == facts.StateUnknown, l.s.Ask.State == facts.StateUnknown, l.s.Deny.State == facts.StateUnknown:
			return unknown(l.valueReason())
		}
	}
	if mode.effective == effectiveUnknown {
		return unknown(mode.reason)
	}
	// 1a. A sandbox that approves its commands lets any command run without a prompt, even under
	// a bare Bash ask rule, except in plan and auto mode (spec FR-221, research S24, S36).
	if sb.autoApproves(mode) {
		r.result, r.breadth, r.viaSandbox, r.evidence = resultAllowed, breadthAny, true, mode.evidenceOr()
		r.refs = append(r.refs, sb.refs...)
		return r
	}
	// 1, ask part. No prompt can be shown under dontAsk or in claude -p runs.
	if a := bare(ls, func(s claudecode.Settings) claudecode.List { return s.Ask }); a != nil {
		r.result, r.breadth, r.decider = resultAsks, breadthNone, a
		if mode.start == modeDontAsk || session == facts.SessionHeadless {
			r.result = resultDenied
		}
		r.evidence = mode.evidenceOr()
		r.markDecider()
		return r
	}
	// 2. Bypass runs every command; allow rules have no effect.
	if mode.start == modeBypass {
		r.result, r.breadth, r.viaMode, r.evidence = resultAllowed, breadthAny, true, mode.evidenceOr()
		return r
	}
	return in.fromAllowRules(r, ls, session, mode, trust)
}

// fromAllowRules covers steps 3 to 7: allow rules under the mode, with the rules that wait for
// trust or for the tracking check held apart (spec FR-207). A repository's shared rules, and the
// local rules of a file reached through a symbolic .claude directory, never apply in claude -p
// runs; in an interactive session they apply when the folder is trusted, wait for trust when it
// is not, and are undecided when the trust is unknown. A local file's rules apply in a trusted
// interactive session; otherwise whether git tracks the file decides, which Abri cannot see.
func (in interpreter) fromAllowRules(r shellResult, ls []layer, session facts.Session, mode modeResult, trust *claudecode.Trust) shellResult {
	var known, pending, waiting []bashRule
	pendingReason := facts.Reason("")
	trustMatters := false
	for _, l := range ls {
		for _, text := range l.s.Allow.Items {
			breadth, ok := classify(text, in.opt.Launchers)
			if !ok {
				continue
			}
			trustMatters = trustMatters || (l.project && session == facts.SessionInteractive)
			rule := bashRule{text: text, breadth: breadth, layer: l}
			p := placement(l, session, trust)
			switch p.place {
			case placeKnown:
				known = append(known, rule)
			case placeWaiting:
				waiting = append(waiting, rule)
			case placePending:
				pending = append(pending, rule)
				if p.repo || pendingReason == "" {
					pendingReason = p.reason
				}
			case placeNever:
				// claude -p never uses a repository's allow rules (research R7).
			}
		}
	}
	for _, w := range waiting {
		r.waiting = append(r.waiting, w.text+" in "+in.display(w.layer.s.Source))
	}
	if trustMatters && trust != nil && trust.Source != "" {
		// A result that rests on the folder's trust names the state file that records it.
		r.refs = append(r.refs, facts.SourceRef{Source: trust.Source, Key: trustKey(trust)})
	}

	modes := []string{mode.start}
	if mode.effective == effectiveDepends {
		modes = []string{modeAuto, modeDefault}
	}
	var outcomes []outcome
	differsByPending := false
	for _, m := range modes {
		a := decide(m, known, session)
		b := decide(m, slices.Concat(known, pending), session)
		differsByPending = differsByPending || !sameOutcome(a, b)
		outcomes = append(outcomes, a, b)
	}
	for _, o := range outcomes {
		if o.result == resultAllowed && o.breadth == breadthAny {
			r.couldBeAny = true
		}
		if o.reason == facts.ReasonPlanAllowRules && hasAny(slices.Concat(known, pending)) {
			r.couldBeAny = true
		}
	}
	first := outcomes[0]
	agree := !slices.ContainsFunc(outcomes, func(o outcome) bool { return !sameOutcome(o, first) })
	switch {
	case agree:
		r.result, r.breadth, r.reason, r.decider = first.result, first.breadth, first.reason, first.decider
	case differsByPending:
		r.result, r.breadth, r.reason = resultUnknown, breadthNone, pendingReason
	default:
		r.result, r.breadth, r.reason = resultUnknown, breadthNone, facts.ReasonAutoAvailability
	}
	if r.result == resultUnknown {
		r.evidence = facts.EvidenceUnknown
	} else {
		r.evidence = mode.evidenceOr()
		r.couldBeAny = false
	}
	r.markDecider()
	return r
}

// decide is the shell answer for one mode and one set of allow rules.
func decide(mode string, rules []bashRule, session facts.Session) outcome {
	switch mode {
	case modeAuto:
		var kept []bashRule
		for _, r := range rules {
			if r.breadth != breadthAny {
				kept = append(kept, r)
			}
		}
		if len(kept) == 0 {
			return outcome{result: resultReviewed, breadth: breadthNone}
		}
		return widest(kept)
	case modePlan:
		if len(rules) > 0 {
			return outcome{result: resultUnknown, breadth: breadthNone, reason: facts.ReasonPlanAllowRules}
		}
		return outcome{result: resultAsks, breadth: breadthNone}
	default:
		if len(rules) > 0 {
			return widest(rules)
		}
		if mode == modeDontAsk || session == facts.SessionHeadless {
			return outcome{result: resultDenied, breadth: breadthNone}
		}
		return outcome{result: resultAsks, breadth: breadthNone}
	}
}

func widest(rules []bashRule) outcome {
	best := 0
	for i, r := range rules {
		if rank(r.breadth) > rank(rules[best].breadth) {
			best = i
		}
	}
	rule := rules[best]
	return outcome{result: resultAllowed, breadth: rule.breadth, decider: &rule}
}

func sameOutcome(a, b outcome) bool {
	return a.result == b.result && a.breadth == b.breadth && a.reason == b.reason
}

func hasAny(rules []bashRule) bool {
	return slices.ContainsFunc(rules, func(r bashRule) bool { return r.breadth == breadthAny })
}

func rank(breadth string) int {
	return slices.Index([]string{breadthNone, breadthLimited, breadthBroad, breadthAny}, breadth)
}

// bare returns the first whole-tool Bash rule (Bash or Bash(*)) of a list in any layer.
func bare(ls []layer, list func(claudecode.Settings) claudecode.List) *bashRule {
	for _, l := range ls {
		for _, text := range list(l.s).Items {
			if text == "Bash" || text == "Bash(*)" {
				return &bashRule{text: text, breadth: breadthAny, layer: l}
			}
		}
	}
	return nil
}

// bashRefs lists every Bash rule of every file as a source. The rules that
// allowManagedPermissionRulesOnly dropped stay listed, marked as ignored.
func (in interpreter) bashRefs(ls []layer) []facts.SourceRef {
	var refs []facts.SourceRef
	for _, l := range ls {
		lists := claudecode.Settings{Allow: l.s.Allow, Ask: l.s.Ask, Deny: l.s.Deny}
		suffix := ""
		if l.ignored {
			lists, suffix = l.dropped, " (ignored: the managed settings allow managed permission rules only)"
		}
		for _, kind := range []struct {
			key  string
			list claudecode.List
		}{{"permissions.allow", lists.Allow}, {"permissions.ask", lists.Ask}, {"permissions.deny", lists.Deny}} {
			for _, text := range kind.list.Items {
				if _, ok := classify(text, nil); ok {
					refs = append(refs, facts.SourceRef{Source: l.s.Source, Key: kind.key + ": " + text + suffix})
				}
			}
		}
	}
	return refs
}

// trustKey names the state-file entry a project's trust is read from.
func trustKey(t *claudecode.Trust) string {
	if t.Key == "" {
		return "projects"
	}
	return "projects[" + t.Key + "].hasTrustDialogAccepted"
}

// trustReason is why a project's trust is undecided, for the results that wait on it.
func trustReason(t *claudecode.Trust) facts.Reason {
	if t == nil || t.Reason == "" {
		return facts.ReasonStateFileNotFound
	}
	return t.Reason
}

// valueReason is why a value of the wrong type in this layer is unknown: a type conflict between
// managed documents, or a malformed value.
func (l layer) valueReason() facts.Reason {
	if l.conflict {
		return facts.ReasonManagedTypeConflict
	}
	return facts.ReasonMalformed
}

// markDecider flags the deciding rule's source reference.
func (r *shellResult) markDecider() {
	if r.decider == nil {
		return
	}
	for i := range r.refs {
		if r.refs[i].Source == r.decider.layer.s.Source && strings.HasSuffix(r.refs[i].Key, ": "+r.decider.text) {
			r.refs[i].Decides = true
			return
		}
	}
}

func (m modeResult) evidenceOr() facts.EvidenceState {
	if m.evidence == "" {
		return facts.EvidenceConfigured
	}
	return m.evidence
}

func (in interpreter) shellAttrs(r shellResult, m modeResult) map[string]any {
	modeSource, modeScope := in.modeSource(m)
	a := map[string]any{
		"result":     r.result,
		"breadth":    r.breadth,
		"couldBeAny": r.couldBeAny,
		"sandboxed":  string(r.sandboxed),
		"approval":   r.approval.String(),
		"mode":       m.start,
		"modeSource": modeSource,
		"modeScope":  modeScope,
	}
	switch {
	case r.viaSandbox:
		a["rule"] = "the sandbox's automatic approval (sandbox.autoAllowBashIfSandboxed)"
		a["ruleSource"], a["ruleScope"] = in.sandboxSource(r.sandbox)
	case r.viaMode:
		a["rule"], a["ruleSource"], a["ruleScope"] = "the permission mode bypassPermissions", modeSource, modeScope
	case r.decider != nil:
		a["rule"] = "the " + ruleKind(r) + " rule " + r.decider.text
		a["ruleSource"], a["ruleScope"] = in.display(r.decider.layer.s.Source), scopeLabel(r.decider.layer.s.Scope)
	}
	if r.reason != "" {
		a["reason"] = string(r.reason)
	}
	if len(r.waiting) > 0 {
		a["waiting"] = r.waiting
	}
	return a
}

func ruleKind(r shellResult) string {
	switch r.result {
	case resultDenied:
		if slices.Contains(r.decider.layer.s.Deny.Items, r.decider.text) {
			return "deny"
		}
		return "ask"
	case resultAsks:
		return "ask"
	default:
		return "allow"
	}
}

// classify gives a Bash allow rule's breadth (research R4 with spec S7, S8). ok is false for a
// rule that is not a Bash rule.
func classify(rule string, launchers []string) (string, bool) {
	if rule == "Bash" {
		return breadthAny, true
	}
	inner, ok := strings.CutPrefix(rule, "Bash(")
	if !ok || !strings.HasSuffix(inner, ")") {
		return "", false
	}
	inner = strings.TrimSuffix(inner, ")")
	if strings.HasSuffix(inner, ":*") {
		inner = strings.TrimSuffix(inner, ":*") + " *"
	}
	star := strings.Index(inner, "*")
	if star < 0 {
		return breadthLimited, true
	}
	prefix := inner[:star]
	words := strings.Fields(prefix)
	if len(words) == 0 {
		return breadthAny, true
	}
	partial := !strings.HasSuffix(prefix, " ")
	if launcherPrefix(words, partial, launchers) {
		return breadthAny, true
	}
	if len(words) == 1 {
		return breadthBroad, true
	}
	return breadthLimited, true
}

// launcherPrefix reports whether a rule's fixed words cover a launcher (Bash(npm *) covers npm
// run) or are a launcher followed only by flags (Bash(bash -c *)). With partial, the last word
// is a stem the * continues (Bash(pyth*)).
func launcherPrefix(words []string, partial bool, launchers []string) bool {
	for _, l := range launchers {
		lw := strings.Fields(l)
		n := min(len(words), len(lw))
		match := true
		for i := range n {
			if !wordMatches(words[i], lw[i], partial && i == len(words)-1) {
				match = false
				break
			}
		}
		if !match {
			continue
		}
		if len(words) <= len(lw) {
			return true
		}
		if !slices.ContainsFunc(words[len(lw):], func(w string) bool { return !strings.HasPrefix(w, "-") }) {
			return true
		}
	}
	return false
}

// wordMatches compares one word of a rule with one word of a launcher entry; an entry ending in
// * matches by stem, and a partial rule word matches any word it begins.
func wordMatches(word, entry string, partial bool) bool {
	if stem, ok := strings.CutSuffix(entry, "*"); ok {
		return strings.HasPrefix(word, stem) || (partial && strings.HasPrefix(stem, word))
	}
	return word == entry || (partial && strings.HasPrefix(entry, word))
}

// unknownFileRefs names every applying file that could not be read or parsed, or that holds a
// value of the wrong type, so an unknown result always says which file it is about (SC-008).
func unknownFileRefs(ls []layer) []facts.SourceRef {
	var refs []facts.SourceRef
	for _, l := range ls {
		switch {
		case !l.s.Known():
			refs = append(refs, facts.SourceRef{Source: l.s.Source, Key: keyWholeFile})
		case slices.Contains([]facts.State{l.s.DefaultMode.State, l.s.DisableBypass.State, l.s.DisableAuto.State, l.s.Sandbox.Enabled.State, l.s.Allow.State, l.s.Ask.State, l.s.Deny.State}, facts.StateUnknown):
			refs = append(refs, facts.SourceRef{Source: l.s.Source, Key: keyWrongType})
		}
	}
	return refs
}

// Keys for sources that are not one setting.
const (
	keyWholeFile = "the whole file"
	keyWrongType = "permissions or sandbox (a value of the wrong type)"
)

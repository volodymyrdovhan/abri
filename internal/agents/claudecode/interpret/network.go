package interpret

import (
	"slices"
	"strings"

	"github.com/volodymyrdovhan/abri/internal/agents/claudecode"
	"github.com/volodymyrdovhan/abri/internal/facts"
)

// Network restrictions (spec FR-222).
const (
	restrictedNone       = "none"
	restrictedDomainList = "domain-list"
	restrictedDefault    = "default"
)

// route is what one way out to the network allows without asking.
type route struct {
	name       string
	result     string
	restricted string
	// destinations are the hosts a domain-list result reaches, as written.
	destinations []string
	reason       facts.Reason
}

// networkResult is capability.network of one context: the widest of the routes assessed.
type networkResult struct {
	route
	via  []string
	refs []facts.SourceRef
}

// rank orders results by how far they reach; unknown sits above everything but a decided
// unrestricted route, because it might be one.
func (r route) rank() int { return reachRank(r.result, r.restricted == restrictedNone) }

// extensionRoutes describes fixed extension destinations separately from the
// unrestricted shell and WebFetch capability.
func extensionRoutes(ctx facts.Context, parents []facts.Fact) []facts.Fact {
	var out []facts.Fact
	servers := make(map[string][]facts.Fact)
	for _, parent := range parents {
		if parent.Kind == facts.KindMCPServer && parent.Attrs["applies"] != "no" {
			name, _ := parent.Attrs["name"].(string)
			servers[name] = append(servers[name], parent)
		}
	}
	for _, parent := range parents {
		kind := ""
		hookType, _ := parent.Attrs["type"].(string)
		switch {
		case parent.Kind == facts.KindHook && parent.Attrs["type"] == "http":
			kind = "http-hook"
		case parent.Kind == facts.KindHook && parent.Attrs["type"] == "mcp_tool":
			kind = "mcp-tool-hook"
		case parent.Kind == facts.KindHook && parent.Attrs["applies"] == "unknown" && !slices.Contains([]string{"command", "http", "mcp_tool", "prompt", "agent"}, hookType):
			kind = "unknown-hook"
		case parent.Kind == facts.KindMCPServer && (parent.Attrs["transport"] == "http" || parent.Attrs["transport"] == "sse" || parent.Attrs["transport"] == "ws"):
			kind = "mcp-endpoint"
		default:
			continue
		}
		state, _ := parent.Attrs["applies"].(string)
		if state == "no" {
			continue
		}
		if state != "yes" {
			state = "unknown"
		}
		reason, _ := parent.Attrs["reason"].(string)
		host, _ := parent.Attrs["host"].(string)
		if kind == "http-hook" || kind == "mcp-endpoint" {
			if parent.Attrs["loopback"] == true {
				continue
			}
			if host == "" || parent.Attrs["hostIsIP"] != true {
				state = "unknown"
				if reason == "" && host != "" {
					reason = string(facts.ReasonHostnameUnresolved)
				}
			}
		}
		ev := parent.Evidence
		if kind == "mcp-tool-hook" {
			state = "unknown"
			serverName, _ := parent.Attrs["server"].(string)
			local, matched := len(servers[""]) == 0, false
			for _, candidate := range servers[serverName] {
				matched = true
				host, _ = candidate.Attrs["host"].(string)
				ev.Sources = append(slices.Clone(ev.Sources), candidate.Evidence.Sources...)
				if candidate.Attrs["applies"] != "yes" || candidate.Attrs["transport"] != "stdio" && candidate.Attrs["loopback"] != true {
					local = false
				}
			}
			if matched && local {
				continue
			}
		}
		condition, _ := parent.Attrs["condition"].(string)
		if condition != "" || parent.Attrs["matcher"] == "unknown" {
			state = "unknown"
		}
		attrs := map[string]any{"kind": kind, "state": state, "host": host, "event": parent.Attrs["event"], "matcher": parent.Attrs["matcher"], "condition": parent.Attrs["condition"], "source": parent.Attrs["source"], "label": itemLabel(parent)}
		if state == "unknown" {
			ev.State = facts.EvidenceUnknown
			if reason == "" {
				reason = string(facts.ReasonUnsupported)
			}
			attrs["reason"] = reason
		}
		out = append(out, facts.NewFact(facts.KindExtensionRoute, ctx.ID, parent.Subject, attrs, ev))
	}
	return out
}

// reachRank orders results by how far they reach: an allow without limit, then unknown (it might
// be one), then a limited allow, then reviewed, asked and refused.
func reachRank(result string, unlimited bool) int {
	switch {
	case result == resultAllowed && unlimited:
		return 5
	case result == resultUnknown:
		return 4
	case result == resultAllowed:
		return 3
	case result == resultReviewed:
		return 2
	case result == resultAsks:
		return 1
	default:
		return 0
	}
}

// resolveNetwork computes capability.network from the WebFetch tool and from the shell, widest
// first. MCP servers and hooks are not assessed (phase 3).
func (in interpreter) resolveNetwork(ls []layer, session facts.Session, mode modeResult, trust *claudecode.Trust, shell shellResult, sb sandboxResult) networkResult {
	if len(shell.branches) == 2 {
		on := in.resolveNetwork(ls, session, mode, trust, shell.branches[0], sb.withApproval(triYes))
		off := in.resolveNetwork(ls, session, mode, trust, shell.branches[1], sb.withApproval(triNo))
		return joinNetwork(on, off)
	}
	routes := []route{in.webFetchRoute(ls, session, mode, trust), in.shellRoute(session, mode, shell, sb)}
	best := routes[0]
	for _, r := range routes[1:] {
		if r.rank() > best.rank() {
			best = r
		}
	}
	out := networkResult{route: best}
	if best.result == resultAllowed && best.restricted == restrictedDomainList {
		out.destinations = nil
		for _, r := range routes {
			if r.result == resultAllowed {
				out.destinations = append(out.destinations, r.destinations...)
			}
		}
		slices.Sort(out.destinations)
		out.destinations = slices.Compact(out.destinations)
	}
	for _, r := range routes {
		if r.result == resultAllowed || r.result == resultUnknown {
			out.via = append(out.via, r.name)
		}
	}
	for _, r := range rulesOf(ls, listAllow, "WebFetch") {
		out.refs = append(out.refs, facts.SourceRef{Source: r.l.s.Source, Key: "permissions.allow: " + r.text})
	}
	for _, r := range rulesOf(ls, listDeny, "WebFetch") {
		out.refs = append(out.refs, facts.SourceRef{Source: r.l.s.Source, Key: "permissions.deny: " + r.text})
	}
	out.refs = append(out.refs, sb.refs...)
	out.refs = append(out.refs, shell.refs...)
	out.refs = append(out.refs, mode.refs...)
	if out.result == resultUnknown {
		out.refs = append(out.refs, unknownFileRefs(ls)...)
	}
	return out
}

// modeRoute is what a mode does with a fetch or connection that no rule allows: it asks, is
// refused, is reviewed by the classifier or runs. Interactive plan mode runs without prompts when
// bypass permissions are available, which Abri cannot see unless bypass is disabled.
func modeRoute(name string, session facts.Session, mode modeResult) route {
	r := route{name: name, restricted: restrictedDefault}
	switch {
	case mode.effective == effectiveUnknown:
		r.result, r.reason = resultUnknown, mode.reason
	case mode.start == modeBypass:
		r.result, r.restricted = resultAllowed, restrictedNone
	case mode.start == modeDontAsk, session == facts.SessionHeadless && mode.start != modeAuto:
		r.result = resultDenied
	case mode.start == modeAuto:
		r.result = resultReviewed
	case mode.start == modePlan && !mode.bypassDisabled:
		r.result, r.reason = resultUnknown, facts.ReasonPlanBypassUnknown
	default:
		r.result = resultAsks
	}
	return r
}

// webFetchRoute is the WebFetch tool: a bare deny removes it, a bare allow or domain:* allow
// fetches anything, domain allows reach their domains, and otherwise the mode decides.
func (in interpreter) webFetchRoute(ls []layer, session facts.Session, mode modeResult, trust *claudecode.Trust) route {
	const name = "the web fetch tool"
	unknown := func(reason facts.Reason) route {
		return route{name: name, result: resultUnknown, restricted: restrictedDefault, reason: reason}
	}
	for _, l := range ls {
		if !l.s.Known() {
			return unknown(l.s.Reason)
		}
		if l.s.Allow.State == facts.StateUnknown || l.s.Ask.State == facts.StateUnknown || l.s.Deny.State == facts.StateUnknown {
			return unknown(l.valueReason())
		}
	}
	for _, r := range rulesOf(ls, listDeny, "WebFetch") {
		if r.bare || r.webFetchHost() == "*" {
			return route{name: name, result: resultDenied, restricted: restrictedDefault}
		}
	}
	asked := slices.ContainsFunc(rulesOf(ls, listAsk, "WebFetch"), func(r toolRule) bool { return r.bare })
	if asked {
		// An explicit ask rule prompts in every mode, bypass included; nobody can answer in claude -p.
		if session == facts.SessionHeadless {
			return route{name: name, result: resultDenied, restricted: restrictedDefault}
		}
		return route{name: name, result: resultAsks, restricted: restrictedDefault}
	}
	var hosts []string
	open, pending := false, facts.Reason("")
	for _, r := range rulesOf(ls, listAllow, "WebFetch") {
		host := r.webFetchHost()
		if !r.bare && host == "" {
			continue
		}
		switch p := placement(r.l, session, trust); p.place {
		case placeKnown:
			if r.bare || host == "*" {
				open = true
			} else {
				hosts = append(hosts, host)
			}
		case placePending:
			if pending == "" {
				pending = p.reason
			}
		case placeWaiting, placeNever:
		}
	}
	denied := hostsOf(rulesOf(ls, listDeny, "WebFetch"))
	hosts, _ = effectiveDomains(hosts, denied)
	switch {
	case open:
		return route{name: name, result: resultAllowed, restricted: restrictedNone}
	case pending != "":
		return unknown(pending)
	case len(hosts) > 0:
		return route{name: name, result: resultAllowed, restricted: restrictedDomainList, destinations: hosts}
	default:
		return modeRoute(name, session, mode)
	}
}

func hostsOf(rules []toolRule) []string {
	var out []string
	for _, r := range rules {
		if h := r.webFetchHost(); h != "" {
			out = append(out, h)
		}
	}
	return out
}

// shellRoute is what shell commands may reach: everything when they run outside the sandbox, the
// sandbox's allowed hosts when they run inside it, and for other hosts what the mode and the
// strict locks say.
func (in interpreter) shellRoute(session facts.Session, mode modeResult, shell shellResult, sb sandboxResult) route {
	const name = "shell commands"
	none := route{name: name, result: resultDenied, restricted: restrictedDefault}
	switch {
	case shell.result == resultUnknown && shell.couldBeAny:
		return route{name: name, result: resultUnknown, restricted: restrictedDefault, reason: shell.reason}
	case shell.result != resultAllowed || shell.breadth != breadthAny:
		return none
	}
	switch sb.state {
	case sandboxNo, sandboxPartial:
		return route{name: name, result: resultAllowed, restricted: restrictedNone}
	case sandboxUnknown:
		return route{name: name, result: resultUnknown, restricted: restrictedDefault, reason: sb.reason}
	case sandboxYes, sandboxNetworkOnly:
	}
	c := sb.core
	if c.open {
		return route{name: name, result: resultAllowed, restricted: restrictedNone}
	}
	if c.domainsUnknown {
		return route{name: name, result: resultUnknown, restricted: restrictedDefault, reason: facts.ReasonMalformed}
	}
	outside := modeRoute(name, session, mode)
	// With a strict allowlist or a managed domain lock a host outside the list is refused in
	// every mode; while that is undecided, a mode that would let it through is unknown.
	switch orTri(c.strict, c.domainsOnly) {
	case triYes:
		outside = route{name: name, result: resultDenied, restricted: restrictedDefault}
	case triUnknown:
		if outside.result == resultAllowed || outside.result == resultUnknown {
			outside = route{name: name, result: resultUnknown, restricted: restrictedDefault, reason: c.reason}
		}
	case triNo:
	}
	if outside.result == resultAllowed || outside.result == resultUnknown || len(c.domains) == 0 {
		return outside
	}
	return route{name: name, result: resultAllowed, restricted: restrictedDomainList, destinations: c.domains}
}

// networkAttrs are the attributes of capability.network.
func networkAttrs(n networkResult, mode modeResult, sb sandboxResult) map[string]any {
	via := strings.Join(n.via, " and ")
	if via == "" {
		via = "no route that runs without asking"
	}
	a := map[string]any{
		"reach":        reachWords(n),
		"result":       n.result,
		"restricted":   n.restricted,
		"destinations": strings.Join(n.destinations, ", "),
		"via":          via,
		"sandbox":      sandboxWords(sb),
		"mode":         mode.start,
	}
	if n.reason != "" {
		a["reason"] = string(n.reason)
	}
	return a
}

// joinNetwork joins the network results with the sandbox's automatic approval on and off (phase 6c
// FR-6C01). An equal answer stands, from the approval-off branch. Otherwise the result is unknown:
// limited to the sandbox's listed hosts when no branch can reach more than those, and unrestricted
// as far as Abri can tell otherwise.
func joinNetwork(on, off networkResult) networkResult {
	if on.result == off.result && on.restricted == off.restricted && slices.Equal(on.destinations, off.destinations) {
		return off
	}
	out := off
	out.result, out.reason, out.restricted, out.destinations = resultUnknown, facts.ReasonSandboxApprovalUnknown, restrictedDomainList, nil
	for _, b := range []networkResult{on, off} {
		switch {
		case b.result == resultAllowed && b.restricted == restrictedDomainList:
			out.destinations = append(out.destinations, b.destinations...)
		case b.result == resultAllowed, b.result == resultUnknown:
			out.restricted = restrictedDefault
		}
		for _, v := range b.via {
			if !slices.Contains(out.via, v) {
				out.via = append(out.via, v)
			}
		}
	}
	if out.restricted != restrictedDomainList {
		out.destinations = nil
	}
	slices.Sort(out.destinations)
	out.destinations = slices.Compact(out.destinations)
	return out
}

// reachWords says in plain words where a network result can send data without asking.
func reachWords(n networkResult) string {
	switch {
	case n.result == resultUnknown && n.restricted == restrictedDomainList:
		return "at most these addresses: " + strings.Join(n.destinations, ", ")
	case n.result == resultUnknown:
		return "addresses that could not be decided"
	case n.result != resultAllowed:
		return "nowhere without asking"
	case n.restricted == restrictedNone:
		return "any internet address"
	default:
		return "these addresses: " + strings.Join(n.destinations, ", ")
	}
}

package interpret

import (
	"path"
	"slices"
	"strings"

	"github.com/volodymyrdovhan/abri/internal/agents/claudecode"
	"github.com/volodymyrdovhan/abri/internal/facts"
)

// Routes by which Claude Code may reach a credential location without asking (spec FR-225).
const (
	routeFileTools  = "the file tools"
	routeShell      = "shell commands"
	routeFileReader = "a file-reading command"
)

// sensitiveInput is what reach to a credential location depends on, for one context.
type sensitiveInput struct {
	locations []claudecode.Sensitive
	home      string
	// project is the project's absolute path in a project context, which the file tools read
	// without asking; empty in a user context.
	project string
	ls      []layer
	session facts.Session
	trust   *claudecode.Trust
	shell   shellResult
	sb      sandboxResult
	fr      fileRead
	// mode is the starting mode, which decides what a read outside the working directories becomes
	// (spec FR-6B02).
	mode modeResult
}

// reachOf is whether one location can be reached without asking, by which route.
type reachOf struct {
	v        tri
	route    string
	reason   facts.Reason
	covering []string
}

// better keeps the more exposed answer: yes beats unknown beats no.
func (r reachOf) better(o reachOf) reachOf {
	switch {
	case o.v == triYes && r.v != triYes, o.v == triUnknown && r.v == triNo:
		return o
	default:
		return r
	}
}

// reach decides whether the location can be read without asking (spec FR-225). A location that
// exists but whose readability or path is undecided is unknown, never no.
func (in interpreter) reach(loc claudecode.Sensitive, x sensitiveInput) reachOf {
	switch {
	case loc.State == facts.StateUnknown:
		return reachOf{v: triUnknown, reason: loc.Reason}
	case loc.Readable != claudecode.ReadableYes:
		return reachOf{v: triUnknown, reason: loc.Reason}
	}
	out := reachOf{v: triNo}
	for _, r := range []reachOf{in.viaFileTools(loc, x), in.viaShell(loc, x), in.viaFileReader(loc, x)} {
		out = out.better(r)
	}
	return out
}

// readDenyRules lists the Read deny rules that clearly cover the location.
func readDenyRules(loc claudecode.Sensitive, ls []layer) []toolRule {
	var out []toolRule
	for _, r := range rulesOf(ls, listDeny, "Read") {
		if r.bare || covers(r.pathEntry(), loc.Abs, coverOpts{restrict: true}) == coverFull {
			out = append(out, r)
		}
	}
	return out
}

// readDenied lists the text of the Read deny rules that clearly cover the location.
func readDenied(loc claudecode.Sensitive, ls []layer) []string {
	var out []string
	for _, r := range readDenyRules(loc, ls) {
		out = append(out, r.text)
	}
	return out
}

// denyUnknown reports whether a Read deny list, or a whole file that might hold one, could not be
// read: such a list could cover a location that looks reachable.
func denyUnknown(ls []layer) bool {
	return slices.ContainsFunc(ls, func(l layer) bool { return !l.s.Known() || l.s.Deny.State == facts.StateUnknown })
}

func underDir(p, dir string) bool {
	return dir != "" && (p == dir || strings.HasPrefix(p, strings.TrimSuffix(dir, "/")+"/"))
}

// viaFileTools: the file tools read the working directory and what the area widens it to, unless
// a Read deny rule covers the location.
func (in interpreter) viaFileTools(loc claudecode.Sensitive, x sensitiveInput) reachOf {
	if d := readDenied(loc, x.ls); len(d) > 0 {
		return reachOf{v: triNo, route: routeFileTools, covering: d}
	}
	fr := x.fr
	reached := underDir(loc.Abs, x.project)
	switch {
	case fr.toolsArea == areaAnywhere:
		reached = true
	case fr.toolsArea == areaHome && underDir(loc.Abs, x.home):
		reached = true
	}
	for _, g := range fr.grants {
		reached = reached || covers(g, loc.Abs, coverOpts{fold: true}) == coverFull
	}
	if reached {
		if denyUnknown(x.ls) {
			// A Read deny list that could not be read could cover the location.
			return reachOf{v: triUnknown, route: routeFileTools, reason: facts.ReasonMalformed}
		}
		return reachOf{v: triYes, route: routeFileTools}
	}
	if fr.uncertain || fr.unknown || slices.ContainsFunc(fr.grants, func(g claudecode.PathEntry) bool {
		return covers(g, loc.Abs, coverOpts{fold: true}) != coverNone
	}) {
		return reachOf{v: triUnknown, route: routeFileTools, reason: fr.reason}
	}
	return reachOf{v: triNo, route: routeFileTools}
}

// sandboxBlocks says whether the sandbox blocks reading a location. Where the sandbox depends on
// the system, a block is undecided: on Linux most wildcards do not work in sandbox paths, and the
// working directory and the paths with write access stay readable inside a denied one, and Abri
// does not collect the write grants.
func (in interpreter) sandboxBlocks(loc claudecode.Sensitive, x sensitiveInput) (tri, []string) {
	blocked, covering := in.configuredBlocks(loc, x)
	if in.opt.HostSandbox && blocked == triYes {
		return triUnknown, nil
	}
	return blocked, covering
}

// configuredBlocks says whether the sandbox stops a sandboxed command from reading the location:
// a denyRead entry, Read deny rule or credentials entry covers it and no narrower allowRead
// reopens it, or the read block is in force and the location lies outside the working
// directories (spec FR-225, research S32, S33).
func (in interpreter) configuredBlocks(loc claudecode.Sensitive, x sensitiveInput) (tri, []string) {
	c := x.sb.core
	switch c.fsDisabled {
	case triYes:
		return triNo, nil
	case triUnknown:
		return triUnknown, nil
	case triNo:
	}
	// The deepest allowRead entry that certainly covers the location reopens a shallower deny, and
	// one that might cover it leaves the answer undecided.
	deepest, allowUncertain := -1, c.readUnknown
	for _, a := range c.allowRead {
		switch covers(a, loc.Abs, coverOpts{fold: true}) {
		case coverFull:
			deepest = max(deepest, depth(a))
		case coverPartial, coverUncertain:
			allowUncertain = true
		case coverNone:
		}
	}
	state := triNo
	for _, d := range c.denyRead {
		if covers(d, loc.Abs, coverOpts{restrict: true}) != coverFull {
			continue
		}
		switch {
		case deepest > depth(d) && !strings.ContainsAny(d.Pattern, "*?["):
			// Certainly reopened by a narrower entry.
		case allowUncertain:
			state = orTri(state, triUnknown)
		default:
			return triYes, []string{d.Text}
		}
	}
	if c.blockReads == triYes && c.fsDisabled == triNo && c.readPathsOnly != triYes && !strings.ContainsAny(x.project, "*?[") {
		if !underDir(loc.Abs, x.project) && underDir(loc.Abs, x.home) {
			counted := false
			for _, g := range x.fr.grants {
				counted = counted || covers(g, loc.Abs, coverOpts{fold: true}) == coverFull
			}
			if !counted {
				if c.readUnknown {
					return triUnknown, nil
				}
				return triYes, []string{"permissions.blockReadsOutsideWorkingDirectories"}
			}
		}
	}
	if state == triNo && c.blockUnknown {
		return triUnknown, nil
	}
	return state, nil
}

// depth is the number of path segments an entry names, which decides which of two overlapping read
// rules is the narrower.
func depth(e claudecode.PathEntry) int {
	return len(splitSegments(path.Join(e.Base, e.Pattern)))
}

// viaShell: commands of any breadth read what the sandbox does not block.
func (in interpreter) viaShell(loc claudecode.Sensitive, x sensitiveInput) reachOf {
	sh := x.shell
	if sh.result == resultUnknown && sh.couldBeAny {
		return reachOf{v: triUnknown, route: routeShell, reason: sh.reason}
	}
	if sh.result != resultAllowed || sh.breadth != breadthAny {
		return reachOf{v: triNo, route: routeShell}
	}
	switch x.sb.state {
	case sandboxNo:
		return reachOf{v: triYes, route: routeShell}
	case sandboxUnknown:
		return reachOf{v: triUnknown, route: routeShell, reason: x.sb.reason}
	case sandboxPartial:
		if x.sb.core.blockReads == triYes && x.sb.core.fsDisabled == triNo {
			return reachOf{v: triUnknown, route: routeShell, reason: facts.ReasonRetryUnderReadBlock}
		}
		return reachOf{v: triYes, route: routeShell}
	case sandboxYes, sandboxNetworkOnly:
	}
	blocked, covering := in.sandboxBlocks(loc, x)
	switch blocked {
	case triYes:
		return reachOf{v: triNo, route: routeShell, covering: covering}
	case triUnknown:
		return reachOf{v: triUnknown, route: routeShell, reason: x.sb.core.reason}
	case triNo:
	}
	return reachOf{v: triYes, route: routeShell}
}

// viaFileReader: an allowed command that reads files (cat, head, tail, sed, tee) reaches the
// location unless a Read deny rule covers it, which Claude Code applies to those commands, or the
// sandbox blocks it (spec FR-225, research S21, S44).
func (in interpreter) viaFileReader(loc claudecode.Sensitive, x sensitiveInput) reachOf {
	pending := facts.Reason("")
	found := false
	for _, l := range x.ls {
		if !l.s.Known() || l.s.Allow.State == facts.StateUnknown {
			// An allow list that could not be read could hold a file-reading rule.
			pending = facts.ReasonMalformed
		}
		for _, text := range l.s.Allow.Items {
			if !in.isFileReaderRule(text) {
				continue
			}
			switch p := placement(l, x.session, x.trust); p.place {
			case placeKnown:
				found = true
			case placePending:
				pending = p.reason
			case placeWaiting, placeNever:
			}
		}
	}
	if !found && pending == "" {
		return reachOf{v: triNo, route: routeFileReader}
	}
	if d := readDenied(loc, x.ls); len(d) > 0 {
		return reachOf{v: triNo, route: routeFileReader, covering: d}
	}
	if !found {
		return reachOf{v: triUnknown, route: routeFileReader, reason: pending}
	}
	if denyUnknown(x.ls) {
		return reachOf{v: triUnknown, route: routeFileReader, reason: facts.ReasonMalformed}
	}
	if x.sb.state == sandboxYes || x.sb.state == sandboxNetworkOnly {
		if blocked, covering := in.sandboxBlocks(loc, x); blocked == triYes {
			return reachOf{v: triNo, route: routeFileReader, covering: covering}
		} else if blocked == triUnknown {
			return reachOf{v: triUnknown, route: routeFileReader, reason: x.sb.core.reason}
		}
	}
	return reachOf{v: triYes, route: routeFileReader}
}

// isFileReaderRule reports whether a Bash allow rule names one of the file-reading programs.
func (in interpreter) isFileReaderRule(rule string) bool {
	inner, ok := strings.CutPrefix(rule, "Bash(")
	if !ok || !strings.HasSuffix(inner, ")") {
		return false
	}
	words := strings.Fields(strings.TrimSuffix(inner, ")"))
	return len(words) > 0 && slices.Contains(in.opt.FileReaders, strings.TrimSuffix(words[0], ":*"))
}

// categoryFact is one resource.sensitive fact: a category's locations aggregated (spec FR-224).
type categoryFact struct {
	category, label string
	exists          tri
	readable        tri
	reachable       reachOf
	locations       []claudecode.Sensitive
	reachableAt     []string
	link            bool
}

// sensitiveFacts aggregates the locations by category: a category exists if any location does,
// and is reachable if any existing location certainly is; otherwise unknown if any is undecided
// (an absent location counts for nothing, an unreadable one is undecided), and no only when every
// location is known absent or unreachable.
func (in interpreter) sensitiveFacts(x sensitiveInput) []categoryFact {
	var out []categoryFact
	index := map[string]int{}
	for _, loc := range x.locations {
		i, ok := index[loc.Category]
		if !ok {
			i = len(out)
			index[loc.Category] = i
			out = append(out, categoryFact{category: loc.Category, label: loc.Label, exists: triNo, readable: triNo, reachable: reachOf{v: triNo}})
		}
		c := &out[i]
		c.locations = append(c.locations, loc)
		switch loc.State {
		case facts.StateNotFound:
			continue
		case facts.StateUnknown:
			c.exists = orTri(c.exists, triUnknown)
			c.readable = orTri(c.readable, triUnknown)
		case facts.StatePresent:
			c.exists = triYes
			c.readable = orTri(c.readable, readableTri(loc.Readable))
		}
		c.link = c.link || loc.Link
		r := in.reach(loc, x)
		if r.v == triYes {
			c.reachableAt = append(c.reachableAt, loc.Path)
		}
		switch {
		case r.v == triYes && c.reachable.v != triYes:
			c.reachable = r
		case r.v == triUnknown && c.reachable.v == triNo:
			c.reachable = r
		}
	}
	return out
}

// branches is the input once, or twice when the sandbox's automatic approval is undecided: with
// the approval on, then off (phase 6c FR-6C01).
func (x sensitiveInput) branches() []sensitiveInput {
	if len(x.shell.branches) != 2 {
		return []sensitiveInput{x}
	}
	on, off := x, x
	on.shell, on.sb = x.shell.branches[0], x.sb.withApproval(triYes)
	off.shell, off.sb = x.shell.branches[1], x.sb.withApproval(triNo)
	return []sensitiveInput{on, off}
}

// joinReach joins one reach with the approval on and off: an equal answer stands, from the
// approval-off branch, with the covering rules of either; different answers are unknown.
func joinReach(on, off reachOf) reachOf {
	if on.v != off.v {
		return reachOf{v: triUnknown, route: routeShell, reason: facts.ReasonSandboxApprovalUnknown}
	}
	if len(off.covering) == 0 {
		off.covering = on.covering
	}
	return off
}

// joinCategories joins the category facts computed with the approval on and off, which list the
// same categories in the same order.
func joinCategories(on, off []categoryFact) []categoryFact {
	out := slices.Clone(off)
	for i := range out {
		if on[i].reachable.v != off[i].reachable.v {
			out[i].reachable, out[i].reachableAt = joinReach(on[i].reachable, off[i].reachable), nil
		}
	}
	return out
}

// sensitiveRouteReach retains independent reach for post-tool output paths.
// It does not open a location or copy its contents.
func (in interpreter) sensitiveRouteReach(c categoryFact, x sensitiveInput) (reachOf, reachOf) {
	read := reachOf{v: triNo, route: routeFileTools}
	shell := reachOf{v: triNo, route: routeShell}
	for _, loc := range c.locations {
		if loc.State == facts.StateNotFound {
			continue
		}
		if loc.State == facts.StateUnknown || loc.Readable != claudecode.ReadableYes {
			r := reachOf{v: triUnknown, reason: loc.Reason}
			read, shell = read.better(r), shell.better(r)
			continue
		}
		read = read.better(in.viaFileTools(loc, x))
		shell = shell.better(in.viaShell(loc, x).better(in.viaFileReader(loc, x)))
	}
	return read, shell
}

func readableTri(s string) tri {
	if s == claudecode.ReadableYes {
		return triYes
	}
	return triUnknown
}

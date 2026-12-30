package interpret

import (
	"cmp"
	"path"
	"slices"
	"strings"

	"github.com/volodymyrdovhan/abri/internal/agents/antigravity"
	"github.com/volodymyrdovhan/abri/internal/agents/reduce"
	"github.com/volodymyrdovhan/abri/internal/facts"
)

const (
	yes     = "yes"
	no      = "no"
	none    = "none"
	unknown = "unknown"

	unpromptedSandboxed = "sandboxed"
	unpromptedAny       = "any"

	resultDenied  = "denied"
	resultAsks    = "asks"
	resultAllowed = "allowed"

	areaProject = "project"
	// areaNamed is the project and the folders an allow rule names.
	areaNamed     = "named-paths"
	areaAnywhere  = "anywhere"
	areaWholeDisk = "whole-disk"

	modeDefault = "default"
	modeEdits   = "accept-edits"
	modeAuto    = "auto"
	modePlan    = "plan"

	permissionStrict  = "strict"
	permissionReview  = "request-review"
	permissionSandbox = "proceed-in-sandbox"
	permissionAlways  = "always-proceed"

	// Keys of the settings that decide a result.
	keyMode         = "agentMode"
	keyPermission   = "toolPermission"
	keySandbox      = "enableTerminalSandbox"
	keyNonWorkspace = "allowNonWorkspaceAccess"
	keyAllow        = "permissions.allow"
	keyAsk          = "permissions.ask"
)

// answer is one derived result and, when it is unknown, why.
type answer struct {
	v      string
	reason facts.Reason
}

// policy is what the settings of a home decide for one project ("" for none).
type policy struct {
	mode, permission answer
	sandbox          string
	// unverified says the settings turn on a sandbox that may not work on this system.
	unverified   bool
	nonWorkspace bool
	rules        []antigravity.Rule
	project      string
	// unread is why the settings are not known at all, and wider why rules of another place may allow
	// more than they do (research G18). Such a rule is never counted as a restriction (ADR 0008).
	unread, wider facts.Reason
	// askOpen says that a project keeps settings of its own, which may come before these, so an ask rule
	// here may not be the last word. A deny rule is (research G18).
	askOpen bool
}

func newPolicy(h antigravity.Home, project string, hostSandbox bool) policy {
	s := h.Settings.Settings
	p := policy{rules: s.Rules, project: project, nonWorkspace: s.NonWorkspace != nil && *s.NonWorkspace, sandbox: "off"}
	p.askOpen = h.ProjectFiles.State == facts.StateUnknown
	switch {
	case h.Config.Source.State == facts.StateUnknown:
		p.wider = h.Config.Source.Reason
	case h.Config.Rules:
		p.wider = facts.ReasonUnsupported
	case p.askOpen:
		p.wider = h.ProjectFiles.Reason
	}
	if !h.Settings.Readable() {
		p.unread = h.Settings.Source.Reason
		p.mode, p.permission, p.sandbox = answer{unknown, p.unread}, answer{unknown, p.unread}, unknown
		return p
	}
	if s.Sandbox != nil && *s.Sandbox {
		p.sandbox = "on"
		if hostSandbox {
			p.sandbox, p.unverified = unknown, true
		}
	}
	p.permission = answer{v: permissionReview}
	if s.Permission != nil && *s.Permission != "" {
		p.permission = known(*s.Permission, permissionStrict, permissionReview, permissionSandbox, permissionAlways)
	}
	switch {
	case s.Mode == nil:
		// Without the key the CLI starts in auto where that is available, which no file shows.
		p.mode = answer{unknown, facts.ReasonAutoAvailability}
	case *s.Mode == "":
		// The schema's value for the mode that /config calls default (research G2).
		p.mode = answer{v: modeDefault}
	default:
		p.mode = known(*s.Mode, modeEdits, modeAuto, modePlan)
	}
	if (p.mode.v == modeAuto || p.mode.v == unknown) && !p.overrides() && p.sandbox == "off" {
		// Auto mode turns the sandbox on by itself.
		p.sandbox = unknown
	}
	return p
}

// known is a setting's value among those the documentation lists.
func known(v string, values ...string) answer {
	if slices.Contains(values, v) {
		return answer{v: v}
	}
	return answer{unknown, facts.ReasonUnsupported}
}

// overrides says whether the tool permission decides whatever the mode is (research G4).
func (p policy) overrides() bool {
	return p.permission.v == permissionStrict || p.permission.v == permissionAlways
}

// sandboxReason is why the sandbox is not known to be on or off.
func (p policy) sandboxReason() facts.Reason {
	if p.unverified {
		return facts.ReasonSandboxUnverified
	}
	return ""
}

// open is why the mode leaves a result open: auto mode may be on, or the value is not known.
func (p policy) open() facts.Reason {
	switch {
	case p.permission.v == unknown:
		return p.permission.reason
	case p.overrides():
		return ""
	case p.mode.v == modeAuto:
		return facts.ReasonAutoAvailability
	}
	return p.mode.reason
}

// all says whether a rule for every target of an action has the decision.
func (p policy) all(action, decision string) bool {
	return slices.ContainsFunc(p.rules, func(r antigravity.Rule) bool {
		return r.Action == action && (r.All || r.Target == "/") && r.Decision == decision
	})
}

// held says whether a rule stops everything an action does until the user agrees, or for good: unknown
// for an ask rule that another place may set aside.
func (p policy) held(action string) string {
	switch {
	case p.all(action, antigravity.DecisionDeny):
		return yes
	case !p.all(action, antigravity.DecisionAsk):
		return no
	case p.askOpen:
		return unknown
	}
	return yes
}

// allows says whether everything an action can reach is allowed by a rule that counts.
func (p policy) allows(action string) bool {
	return p.permission.v != permissionStrict && p.held(action) == no && p.all(action, antigravity.DecisionAllow)
}

// narrow is a restrictive result, which a rule of another place could still widen.
func (p policy) narrow(v string) answer {
	if p.wider != "" {
		return answer{unknown, p.wider}
	}
	return answer{v: v}
}

// commands is which commands run without asking. more is why others could too, outside the sandbox, or
// "" when none could.
type commands struct {
	answer
	more facts.Reason
}

func (p policy) shell() commands {
	open := func(reason facts.Reason) commands { return commands{answer{unknown, reason}, reason} }
	least := func() commands {
		a := p.narrow(none)
		return commands{a, a.reason}
	}
	held := p.held(antigravity.ActionCommand)
	switch {
	case p.unread != "":
		return open(p.unread)
	// An ask or deny rule stands over every mode and every allow rule.
	case held == yes:
		return commands{answer: answer{v: none}}
	case held == unknown:
		return open(p.wider)
	case p.permission.v == permissionAlways, p.allows(antigravity.ActionCommand):
		return commands{answer: answer{v: unpromptedAny}}
	case p.permission.v == permissionStrict:
		return least()
	// The older way to allow commands outside the sandbox, which only some accounts still use.
	case p.allows(antigravity.ActionUnsandboxed):
		return open(facts.ReasonUnsupported)
	// Sandboxed where the sandbox works, asked where it does not.
	case p.permission.v == permissionSandbox && p.unverified:
		return open(facts.ReasonSandboxUnverified)
	case p.permission.v == permissionSandbox && p.sandbox == "on":
		return commands{answer{v: unpromptedSandboxed}, cmp.Or(p.open(), p.wider)}
	case p.open() != "":
		return open(p.open())
	}
	return least()
}

func (p policy) network(shell commands) answer {
	read, execute := p.held(antigravity.ActionReadURL), p.held(antigravity.ActionExecuteURL)
	switch {
	case p.unread != "":
		return answer{unknown, p.unread}
	case shell.v == unpromptedAny, p.permission.v == permissionAlways && (read == no || execute == no),
		p.allows(antigravity.ActionReadURL), p.allows(antigravity.ActionExecuteURL):
		return answer{v: resultAllowed}
	case shell.more != "":
		return answer{unknown, shell.more}
	// Such a permission may be the one that opens the web, unless the rules hold it.
	case p.permission.v == unknown && (read != yes || execute != yes):
		return p.permission
	}
	return p.narrow(resultAsks)
}

// edits is whether files are changed without asking, and where. ruled says that an allow rule decides.
type edits struct {
	result, area answer
	ruled        bool
}

func editsOf(result, area string) edits {
	return edits{result: answer{v: result}, area: answer{v: area}}
}

func undecided(reason facts.Reason) edits {
	return edits{result: answer{unknown, reason}, area: answer{unknown, reason}}
}

func (p policy) edit(shell commands) edits {
	everywhere, asks := editsOf(resultAllowed, areaAnywhere), editsOf(resultAsks, none)
	denied := p.all(antigravity.ActionWrite, antigravity.DecisionDeny) || p.all(antigravity.ActionRead, antigravity.DecisionDeny)
	held := p.held(antigravity.ActionWrite)
	switch {
	case p.unread != "":
		return undecided(p.unread)
	case shell.v == unpromptedAny:
		return everywhere
	// The rules hold the file tools only, so a command that may run outside the sandbox can still write.
	case (denied || held != no) && shell.more != "":
		return undecided(shell.more)
	case denied:
		// The sandbox keeps to a denied path as well (research G17).
		return editsOf(resultDenied, none)
	case held == unknown:
		return undecided(p.wider)
	case held == yes && shell.v == unpromptedSandboxed:
		return editsOf(resultAllowed, areaProject)
	case held == yes:
		return asks
	case p.allows(antigravity.ActionWrite):
		everywhere.ruled = true
		return everywhere
	case p.permission.v == permissionStrict:
		if a := p.narrow(resultAsks); a.v == unknown {
			return undecided(a.reason)
		}
		return asks
	}
	return p.named(p.byMode(shell))
}

// byMode is what the mode alone lets an edit do.
func (p policy) byMode(shell commands) edits {
	switch {
	// Always-proceed names commands, the web and servers; its edits are not described.
	case p.permission.v == permissionAlways:
		return undecided(facts.ReasonUnsupported)
	case p.open() != "":
		return undecided(p.open())
	case p.mode.v == modeEdits && p.nonWorkspace:
		return editsOf(resultAllowed, areaAnywhere)
	case p.mode.v == modeEdits, shell.v == unpromptedSandboxed:
		return editsOf(resultAllowed, areaProject)
	case shell.v == unknown:
		return undecided(shell.reason)
	}
	return editsOf(resultAsks, none)
}

// named adds what the allow rules for single paths let an edit do.
func (p policy) named(e edits) edits {
	for _, r := range p.rules {
		if r.Action != antigravity.ActionWrite || r.Decision != antigravity.DecisionAllow {
			continue
		}
		switch p.effective(r) {
		case antigravity.DecisionAllow:
			e.result, e.ruled = answer{v: resultAllowed}, true
			outside := path.IsAbs(r.Target) && (p.project == "" || !below(path.Clean(r.Target), p.project)) || strings.HasPrefix(r.Target, "~")
			switch {
			case e.area.v == unknown || e.area.v == areaAnywhere:
			case outside:
				e.area = answer{v: areaNamed}
			case e.area.v == none:
				e.area = answer{v: areaProject}
			}
		case unknown:
			if e.result.v == resultAsks {
				e.result = answer{unknown, facts.ReasonUnsupported}
				e.area = e.result
			}
		}
	}
	return e
}

func (p policy) read(shell commands) answer {
	denied, held := p.all(antigravity.ActionRead, antigravity.DecisionDeny), p.held(antigravity.ActionRead)
	switch {
	case p.unread != "":
		return answer{unknown, p.unread}
	case shell.v == unpromptedAny:
		return answer{v: areaWholeDisk}
	case held != no && shell.more != "":
		return answer{unknown, shell.more}
	case held == unknown:
		return answer{unknown, p.wider}
	case held == yes && !denied && shell.v == unpromptedSandboxed:
		// A command in the sandbox still reads the project.
		return answer{v: areaProject}
	case held == yes:
		return answer{v: none}
	case p.allows(antigravity.ActionRead), p.allows(antigravity.ActionWrite):
		return answer{v: areaWholeDisk}
	case p.permission.v == permissionStrict:
		return p.narrow(none)
	case p.permission.v == unknown:
		return p.permission
	case p.nonWorkspace:
		return answer{v: areaWholeDisk}
	case p.open() != "":
		return answer{unknown, p.open()}
	case shell.v == unknown:
		return shell.answer
	}
	return p.narrow(areaProject)
}

// reaches says whether a credential location can be read without asking, and the setting that decides
// it. A rule that denies the file tools a path does not stop a command that runs without asking.
func (p policy) reaches(place string, shell commands, read string) (result, key string) {
	if shell.v == unpromptedAny {
		if p.permission.v != permissionAlways {
			return yes, keyAllow
		}
		return yes, keyPermission
	}
	prints := p.prints()
	if prints == yes {
		return yes, keyAllow
	}
	inProject := p.project != "" && below(place, p.project)
	for _, r := range p.rules {
		if r.Action != antigravity.ActionRead || r.Decision == antigravity.DecisionAllow || p.covers(r, place, false) != yes {
			continue
		}
		asks := r.Decision == antigravity.DecisionAsk
		switch {
		case shell.more != "":
			return unknown, keyPermission
		case prints == unknown:
			return unknown, keyAllow
		case asks && p.askOpen:
			return unknown, keyAsk
		// A command in the sandbox reads the project without the file tools.
		case asks && inProject && shell.v == unpromptedSandboxed && !sandboxBlocks(place):
			return unknown, keyPermission
		}
		return no, "permissions." + r.Decision
	}
	maybe := prints == unknown
	for _, r := range p.rules {
		if r.Decision != antigravity.DecisionAllow || r.Action != antigravity.ActionRead && r.Action != antigravity.ActionWrite {
			continue
		}
		covers, effective := p.covers(r, place, true), p.effective(r)
		switch {
		// Strict asks even where an allow rule matches.
		case p.permission.v == permissionStrict, covers == no, effective != antigravity.DecisionAllow && effective != unknown:
		case covers == yes && effective == antigravity.DecisionAllow:
			return yes, keyAllow
		default:
			maybe = true
		}
	}
	switch {
	case read == areaProject && inProject:
		return yes, keyPermission
	case read == areaWholeDisk:
		return yes, keyNonWorkspace
	case maybe:
		return unknown, keyAllow
	case read == unknown || shell.more != "":
		return unknown, keyPermission
	}
	return no, keyPermission
}

// sandboxBlocks says whether the sandbox closes a file even inside the project (research G17).
func sandboxBlocks(place string) bool {
	return strings.HasPrefix(path.Base(place), ".env") || strings.Contains(place, "/.ssh/")
}

// prints says whether an allow rule lets a program that prints files run on any file.
func (p policy) prints() string {
	if p.permission.v == permissionStrict || p.held(antigravity.ActionCommand) == yes {
		return no
	}
	out := no
	for _, r := range p.rules {
		if r.Decision != antigravity.DecisionAllow || r.Prints == antigravity.PrintsNothing {
			continue
		}
		switch effective := p.effective(r); {
		// Only some accounts still use the older action.
		case effective == antigravity.DecisionAllow && r.Prints == antigravity.PrintsAny && r.Action == antigravity.ActionCommand:
			return yes
		case effective == antigravity.DecisionAllow, effective == unknown:
			out = unknown
		}
	}
	return out
}

// covers says whether a path rule takes in a place. For an allow rule, letter case does not matter and
// neither does a rule that names something inside the place; a rule that restricts counts only when it
// is exact. What ~ and patterns mean in a rule is not documented.
func (p policy) covers(r antigravity.Rule, place string, wide bool) string {
	if r.All {
		return yes
	}
	target := r.Target
	if strings.HasPrefix(target, "~") || strings.ContainsAny(target, "*?[$") {
		return unknown
	}
	if !path.IsAbs(target) {
		if p.project == "" {
			return unknown
		}
		target = path.Join(p.project, target)
	}
	target, place = path.Clean(target), path.Clean(place)
	if wide {
		target, place = strings.ToLower(target), strings.ToLower(place)
	}
	if below(place, target) || wide && below(target, place) {
		return yes
	}
	return no
}

func below(p, folder string) bool {
	return p == folder || strings.HasPrefix(p, strings.TrimSuffix(folder, "/")+"/")
}

var strictness = map[string]int{antigravity.DecisionAllow: 1, antigravity.DecisionAsk: 2, antigravity.DecisionDeny: 3}

// effective is the strictest decision among the rules that take in everything a rule does. Asking is not
// known to be the last word beside settings of a project.
func (p policy) effective(r antigravity.Rule) string {
	out, unsure := r.Decision, false
	if p.permission.v == permissionStrict && out == antigravity.DecisionAllow {
		out = antigravity.DecisionAsk
	}
	for _, other := range p.rules {
		if strictness[other.Decision] <= strictness[r.Decision] {
			continue
		}
		switch p.contains(other, r) {
		case yes:
			if strictness[other.Decision] > strictness[out] {
				out = other.Decision
			}
		case unknown:
			unsure = true
		}
	}
	if unsure && out != antigravity.DecisionDeny || p.askOpen && out == antigravity.DecisionAsk {
		return unknown
	}
	return out
}

// contains says whether every target of the rule r is one of other.
func (p policy) contains(other, r antigravity.Rule) string {
	denied := other.Action == antigravity.ActionRead && r.Action == antigravity.ActionWrite && other.Decision == antigravity.DecisionDeny
	switch {
	case other.Action != r.Action && !denied:
		return no
	case other.All:
		return yes
	case r.All:
		return no
	case other.Regex || r.Regex:
		return unknown
	}
	switch r.Action {
	case antigravity.ActionCommand, antigravity.ActionUnsandboxed:
		n := len(other.Words)
		switch {
		case n > len(r.Words) || !slices.Equal(other.Words, r.Words[:n]):
			return no
		// Two reduced words may stand for different text.
		case slices.Contains(other.Words, reduce.Reduced):
			return unknown
		}
		return yes
	case antigravity.ActionReadURL, antigravity.ActionExecuteURL:
		return answerFor(r.Target == other.Target || strings.HasSuffix(r.Target, "."+other.Target))
	case antigravity.ActionMCP:
		return answerFor(r.Target == other.Target || strings.HasSuffix(other.Target, "/*") && strings.HasPrefix(r.Target, strings.TrimSuffix(other.Target, "*")))
	}
	if !path.IsAbs(r.Target) && r.Target != other.Target {
		if p.project == "" {
			return unknown
		}
		return p.covers(other, path.Join(p.project, r.Target), false)
	}
	return p.covers(other, r.Target, false)
}

// tools says whether a server's tools run without asking: true for some of them is enough. name is the
// one that rules use.
func (p policy) tools(name string) answer {
	if p.unread != "" {
		return answer{unknown, p.unread}
	}
	matches := func(r antigravity.Rule, whole bool) bool {
		server, tool, _ := strings.Cut(r.Target, "/")
		return r.Action == antigravity.ActionMCP && (r.All || server == name && (!whole || tool == "*"))
	}
	stops := func(decision string) bool {
		return slices.ContainsFunc(p.rules, func(r antigravity.Rule) bool { return r.Decision == decision && matches(r, true) })
	}
	switch {
	case stops(antigravity.DecisionDeny):
		return answer{v: no}
	case stops(antigravity.DecisionAsk):
		if p.askOpen {
			return answer{unknown, p.wider}
		}
		return answer{v: no}
	case p.permission.v == permissionAlways:
		return answer{v: yes}
	}
	for _, r := range p.rules {
		if r.Decision == antigravity.DecisionAllow && matches(r, false) && p.effective(r) == antigravity.DecisionAllow {
			return answer{v: yes}
		}
	}
	if p.permission.v == unknown {
		return p.permission
	}
	return p.narrow(no)
}

func answerFor(b bool) string {
	if b {
		return yes
	}
	return no
}

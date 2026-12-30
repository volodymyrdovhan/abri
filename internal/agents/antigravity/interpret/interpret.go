// Package interpret turns the collected Antigravity CLI configuration into facts. It does no I/O. What
// auto mode or a rule in an undocumented format would decide is unknown, never safe (ADR 0008).
package interpret

import (
	"cmp"
	"slices"
	"strings"
	"time"

	"github.com/volodymyrdovhan/abri/internal/agents/antigravity"
	"github.com/volodymyrdovhan/abri/internal/facts"
)

const (
	limitTrust    = "Antigravity does not list this folder as trusted. It asks on first start, and Abri cannot tell what it leaves out until then."
	limitWider    = "Rules kept with a project or shared between Antigravity products may allow more. Their format is not published, so Abri does not read them."
	limitHook     = "A PreToolUse hook can approve an action without asking. Abri does not run hooks, so it cannot tell which actions one approves."
	limitCommands = "Allowed commands are listed as rules. A program such as git or curl can use the network or read files by itself."
)

// scan is what one context's facts are built from.
type scan struct {
	res     *facts.AgentResult
	now     time.Time
	c       antigravity.Collected
	home    antigravity.Home
	policy  policy
	context string
	limits  []string
}

// Interpret builds one context per home and project.
// hostSandbox is the location table's flag of the same name.
func Interpret(c antigravity.Collected, now time.Time, hostSandbox bool) facts.AgentResult {
	res := facts.AgentResult{Sources: c.Sources, Configured: c.Present == facts.StatePresent, Identities: facts.Identities{}, Packages: antigravity.Uses(c)}
	for _, h := range c.Homes {
		home := facts.Home{Agent: facts.AgentAntigravity, Path: h.Path, Assessed: !h.NotOwned}
		if h.NotOwned {
			home.Note = facts.HomeNotOwned
		}
		res.Homes = append(res.Homes, home)
		first := len(res.Contexts)
		if len(h.Projects) == 0 {
			interpretContext(&res, c, now, hostSandbox, h, nil)
		}
		for i := range h.Projects {
			interpretContext(&res, c, now, hostSandbox, h, &h.Projects[i])
			if p := h.Projects[i].Path; !slices.Contains(res.Projects, p) {
				res.Projects = append(res.Projects, p)
			}
		}
		s := scan{res: &res, now: now, context: res.Contexts[first].ID}
		ref := facts.SourceRef{Source: h.Settings.Source.ID, Key: "trustedWorkspaces"}
		if !h.Settings.Readable() {
			s.add(facts.KindProjectUnassessed, "trust-table", map[string]any{"path": "", "state": unknown, "reason": string(h.Settings.Source.Reason)}, facts.EvidenceUnknown, ref)
		}
		for _, p := range h.Unassessed {
			s.add(facts.KindProjectUnassessed, p, map[string]any{"path": p, "state": "unassessed"}, facts.EvidenceConfigured, ref)
		}
	}
	return res
}

func (s scan) add(kind, subject string, attrs map[string]any, state facts.EvidenceState, refs ...facts.SourceRef) string {
	refs = slices.DeleteFunc(refs, func(r facts.SourceRef) bool { return r.Source == "" })
	// A result that could not be decided always says why.
	if r, _ := attrs["reason"].(string); r == "" && state == facts.EvidenceUnknown {
		attrs["reason"] = string(facts.ReasonApplicabilityUnknown)
	}
	f := facts.NewFact(kind, s.context, subject, attrs, facts.Evidence{
		State: state, Sources: refs, Method: facts.MethodDerived, CollectedAt: s.now, Limitations: s.limits,
	})
	s.res.Facts = append(s.res.Facts, f)
	return f.ID
}

func interpretContext(res *facts.AgentResult, c antigravity.Collected, now time.Time, hostSandbox bool, h antigravity.Home, project *antigravity.Project) {
	ctx := facts.Context{Agent: facts.AgentAntigravity, ConfigHome: h.Path, Session: facts.SessionInteractive}
	canonical := ""
	if project != nil {
		canonical, ctx.Project = project.Canonical, project.Path
		ctx.Trusted, ctx.TrustReason = string(project.Trust), project.TrustReason
		if project.Trust == antigravity.TrustTrusted {
			ctx.Trusted = "true"
		}
	}
	ctx.ID = facts.ContextID(facts.AgentAntigravity, h.Path, ctx.Project, ctx.Session)
	res.Contexts = append(res.Contexts, ctx)

	s := scan{res: res, now: now, c: c, home: h, policy: newPolicy(h, canonical, hostSandbox), context: ctx.ID}
	if project != nil && project.Trust != antigravity.TrustTrusted {
		s.limits = append(s.limits, limitTrust)
	}
	if s.policy.wider != "" {
		s.limits = append(s.limits, limitWider)
	}
	if slices.ContainsFunc(s.policy.rules, func(r antigravity.Rule) bool {
		return r.Action == antigravity.ActionCommand && r.Decision == antigravity.DecisionAllow
	}) {
		s.limits = append(s.limits, limitCommands)
	}
	s.extensions(project)
	if s.hookMayApprove() {
		s.limits = append(s.limits, limitHook)
	}
	s.capabilities(ctx.Project)
	s.rules()
}

// hookMayApprove says whether a hook that applies, or may, runs before a tool call. Such a hook can
// approve the call, and what it answers is not known (research G29).
func (s scan) hookMayApprove() bool {
	return slices.ContainsFunc(s.res.Facts, func(f facts.Fact) bool {
		event := f.Attrs["event"]
		return f.Context == s.context && f.Kind == facts.KindHook && f.Attrs["applies"] != no && (event == antigravity.EventPreToolUse || event == unknown)
	})
}

// setting is the place of a key in the settings. A key that is not there is evidence too (ADR 0020).
func (s scan) setting(key string, set bool) facts.SourceRef {
	ref := facts.SourceRef{Source: s.home.Settings.Source.ID, Key: key}
	switch {
	case s.home.Settings.Source.State == facts.StateNotFound:
		ref.Absent = facts.AbsentNotFound
	case s.home.Settings.Readable() && !set:
		ref.Absent = facts.AbsentNotSet
	}
	return ref
}

func (s scan) capabilities(project string) {
	p, set := s.policy, s.home.Settings.Settings
	mode, permission := s.setting(keyMode, set.Mode != nil), s.setting(keyPermission, set.Permission != nil)
	sandbox := s.setting(keySandbox, set.Sandbox != nil)
	derive := func(kind, subject, name string, a answer, attrs map[string]any, refs ...facts.SourceRef) {
		attrs[name] = a.v
		state := facts.EvidenceConfigured
		switch {
		case a.v == unknown:
			state, attrs["reason"] = facts.EvidenceUnknown, string(a.reason)
		case slices.ContainsFunc(refs, func(r facts.SourceRef) bool { return r.Absent != "" }):
			state = facts.EvidenceInferred
		}
		s.add(kind, subject, attrs, state, refs...)
	}

	derive(facts.KindPermissionMode, "mode", "mode", p.mode, map[string]any{"approval": p.permission.v}, mode, permission)
	derive(facts.KindSandbox, "sandbox", "mode", answer{p.sandbox, cmp.Or(p.unread, p.sandboxReason(), p.open())}, map[string]any{}, sandbox, mode)
	shell := p.shell()
	derive(facts.KindCapabilityShell, "shell", "unprompted", shell.answer, map[string]any{"couldBeAny": shell.v == unpromptedAny || shell.more != "", "approval": p.permission.v, "sandboxMode": p.sandbox}, permission, mode, sandbox)
	derive(facts.KindCapabilityNetwork, "network", "result", p.network(shell), map[string]any{}, permission, mode)
	edit, decided := p.edit(shell), []facts.SourceRef{mode, permission}
	if edit.ruled {
		decided = append(decided, s.setting(keyAllow, true))
	}
	derive(facts.KindCapabilityFileEdit, "edit", "result", edit.result, map[string]any{"area": edit.area.v}, decided...)
	read := p.read(shell)
	derive(facts.KindCapabilityFileRead, "read", "area", read, map[string]any{}, permission, mode, s.setting(keyNonWorkspace, set.NonWorkspace != nil))
	s.credentials(project, shell, read.v)
}

// credentials says for each category of credential locations whether one of them can be read without
// asking.
func (s scan) credentials(project string, shell commands, read string) {
	type reached struct {
		antigravity.Credential
		exists, reach, key string
	}
	var all []reached
	var labels []string
	for _, cred := range s.c.Credentials {
		if cred.Project != "" && cred.Project != project {
			continue
		}
		r := reached{Credential: cred, exists: no, reach: no, key: keyPermission}
		for _, place := range cred.Places {
			if place.Exists == facts.StateNotFound {
				continue
			}
			reach, key := s.policy.reaches(place.Path, shell, read)
			if place.Exists == facts.StateUnknown {
				r.exists = cmp.Or(map[string]string{yes: yes}[r.exists], unknown)
				reach = unknown
			} else {
				r.exists = yes
			}
			if reach == yes || reach == unknown && r.reach == no {
				r.reach, r.key = reach, key
			}
		}
		if r.reach == yes {
			labels = append(labels, cred.Label)
		}
		all = append(all, r)
	}
	for _, r := range all {
		state := facts.EvidenceInferred
		if r.reach == unknown {
			state = facts.EvidenceUnknown
		}
		s.add(facts.KindResourceSensitive, r.Category+"@"+r.Project, map[string]any{
			"category": r.Category, "label": r.Label, "exists": r.exists, "reachable": r.reach, "categories": strings.Join(labels, ", "),
		}, state, s.setting(r.key, r.key != keyPermission || s.home.Settings.Settings.Permission != nil))
	}
}

// rules reports each permission rule with the strictest decision that takes it in. What another place
// holds is one entry that is not known.
func (s scan) rules() {
	unread := func(source facts.Source, reason facts.Reason) {
		s.add(facts.KindCommandRule, "file:"+source.Path, map[string]any{
			"action": unknown, "prefix": "", "decision": unknown, "effective": unknown, "applies": unknown, "reason": string(reason),
		}, facts.EvidenceUnknown, facts.SourceRef{Source: source.ID, Key: "permissions"})
	}
	if !s.home.Settings.Readable() {
		unread(s.home.Settings.Source, s.home.Settings.Source.Reason)
	}
	switch {
	case s.home.Config.Source.State == facts.StateUnknown:
		unread(s.home.Config.Source, s.home.Config.Source.Reason)
	case s.home.Config.Rules:
		unread(s.home.Config.Source, facts.ReasonUnsupported)
	}
	if s.home.ProjectFiles.State == facts.StateUnknown {
		unread(s.home.ProjectFiles, s.home.ProjectFiles.Reason)
	}
	seen := map[string]bool{}
	for _, r := range s.policy.rules {
		target := r.Target
		switch {
		case r.All && r.Regex:
			target = "a pattern for every command"
		case r.All:
			target = "*"
		case r.Regex:
			target = "a pattern"
		case len(r.Words) > 0:
			target = strings.Join(r.Words, " ")
		}
		subject := r.Action + ":" + target + "@" + r.Decision
		if seen[subject] {
			continue
		}
		seen[subject] = true
		effective, state := s.policy.effective(r), facts.EvidenceConfigured
		if effective == unknown {
			state = facts.EvidenceUnknown
		}
		s.add(facts.KindCommandRule, subject, map[string]any{
			"action": r.Action, "prefix": target, "decision": r.Decision, "effective": effective, "applies": yes,
		}, state, facts.SourceRef{Source: s.home.Settings.Source.ID, Key: "permissions." + r.Decision, Decides: true})
	}
}

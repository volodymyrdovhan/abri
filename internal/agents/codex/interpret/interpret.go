package interpret

import (
	"slices"
	"strings"
	"time"

	"github.com/volodymyrdovhan/abri/internal/agents/codex"
	"github.com/volodymyrdovhan/abri/internal/agents/mcpversion"
	"github.com/volodymyrdovhan/abri/internal/facts"
)

// Options are the scan inputs the interpreter needs.
type Options struct {
	Now time.Time
	// Version is the installed Codex version, "" when unknown.
	Version string
	// HostSandbox is the location table's flag of the same name.
	HostSandbox bool
}

const (
	limitNoEntry = "Codex has no trust entry for this folder. It asks on first start, and trusting the folder lets it write there without asking."
	limitAccount = "Without a named project the result is for a folder Codex has no trust entry for."
	limitReader  = "Under the untrusted policy a built-in list of read commands still runs without asking; Abri does not check which files they reach."
)

// Interpret builds one context per home and project, and one more per profile file, which is an
// alternative that never applies on its own (spec FR-004).
func Interpret(c codex.Collected, opt Options) facts.AgentResult {
	res := facts.AgentResult{Sources: c.Sources, Configured: c.Present == facts.StatePresent, Identities: facts.Identities{}, Packages: codex.Uses(c)}
	for _, h := range c.Homes {
		home := facts.Home{Agent: facts.AgentCodex, Path: h.Path, Assessed: !h.NotOwned}
		if h.NotOwned {
			home.Note = facts.HomeNotOwned
		} else {
			home.Managed = managed(c)
		}
		res.Homes = append(res.Homes, home)
		first := len(res.Contexts)
		profiles := []*codex.Profile{nil}
		for i := range h.Profiles {
			profiles = append(profiles, &h.Profiles[i])
		}
		for _, profile := range profiles {
			projects := h.Projects
			if profile != nil {
				projects = profile.Projects
			}
			if len(projects) == 0 {
				interpretContext(&res, c, opt, h, profile, nil)
			}
			for i := range projects {
				interpretContext(&res, c, opt, h, profile, &projects[i])
			}
		}
		unassessed(&res, opt, h, res.Contexts[first].ID)
	}
	for _, h := range c.Homes {
		for _, p := range h.Projects {
			if !slices.Contains(res.Projects, p.Path) {
				res.Projects = append(res.Projects, p.Path)
			}
		}
	}
	return res
}

func interpretContext(res *facts.AgentResult, c codex.Collected, opt Options, h codex.Home, profile *codex.Profile, project *codex.Project) {
	ctx := facts.Context{Agent: facts.AgentCodex, ConfigHome: h.Path, Session: facts.SessionInteractive}
	trust, path := codex.TrustNone, ""
	if project != nil {
		trust, path, ctx.Project = project.Trust, project.Path, project.Path
		ctx.Trusted, ctx.TrustReason = trustWords(project.Trust), project.TrustReason
	}
	ctx.ID = facts.ContextID(facts.AgentCodex, h.Path, path, ctx.Session)
	if profile != nil {
		ctx.Profile = profile.Name
		ctx.ID += "/" + facts.ShortID(profile.Name)
	}
	res.Contexts = append(res.Contexts, ctx)

	layers := stack(c, h, profile, project)
	e := resolve(c, layers, trust, project != nil, opt.HostSandbox)
	// A value no file sets rests on the absence of its key in the user's file (ADR 0020).
	for v, key := range map[*value]string{&e.approval: "approval_policy", &e.mode: "sandbox_mode", &e.reviewer: "approvals_reviewer"} {
		if v.ref.Source == "" {
			absent := facts.AbsentNotSet
			if h.User.Source.State == facts.StateNotFound {
				absent = facts.AbsentNotFound
			}
			v.ref = facts.SourceRef{Source: h.User.Source.ID, Key: key, Absent: absent}
		}
	}

	var limits []string
	switch {
	case project == nil:
		limits = append(limits, limitAccount)
	// Codex does not ask about a folder whose configuration it already loads.
	case project.Trust == codex.TrustNone && !slices.ContainsFunc(project.Folders, func(f codex.Folder) bool { return f.Trust == codex.TrustTrusted }):
		limits = append(limits, limitNoEntry)
	}
	if e.approval.v == approvalUntrusted {
		limits = append(limits, limitReader)
	}
	add := func(kind, subject string, attrs map[string]any, state facts.EvidenceState, refs ...facts.SourceRef) string {
		refs = slices.DeleteFunc(refs, func(r facts.SourceRef) bool { return r.Source == "" })
		// A result that could not be decided always says why.
		if r, _ := attrs["reason"].(string); r == "" && state == facts.EvidenceUnknown {
			attrs["reason"] = string(facts.ReasonApplicabilityUnknown)
		}
		f := facts.NewFact(kind, ctx.ID, subject, attrs, facts.Evidence{
			State: state, Sources: refs, Method: facts.MethodDerived, CollectedAt: opt.Now, Limitations: limits,
		})
		res.Facts = append(res.Facts, f)
		return f.ID
	}
	state := func(unsure bool, values ...value) facts.EvidenceState {
		switch {
		case unsure:
			return facts.EvidenceUnknown
		case slices.ContainsFunc(values, func(v value) bool { return !v.set }):
			return facts.EvidenceInferred
		default:
			return facts.EvidenceConfigured
		}
	}
	withReason := func(attrs map[string]any, unsure bool) map[string]any {
		if unsure && e.reason != "" {
			attrs["reason"] = string(e.reason)
		}
		return attrs
	}

	add(facts.KindPermissionMode, "approval", withReason(map[string]any{"approval": e.approval.v, "reviewer": e.reviewer.v}, e.approval.unknown()),
		state(e.approval.unknown(), e.approval), e.approval.ref, e.reviewer.ref)
	add(facts.KindSandbox, "sandbox", withReason(map[string]any{"mode": e.mode.v}, e.mode.unknown()), state(e.mode.unknown(), e.mode), e.mode.ref)
	add(facts.KindCapabilityShell, "shell", withReason(map[string]any{"unprompted": e.unprompted, "sandboxMode": e.mode.v, "approval": e.approval.v}, e.unprompted == unknown),
		state(e.unprompted == unknown, e.approval, e.mode), e.approval.ref, e.mode.ref)
	add(facts.KindCapabilityNetwork, "network", withReason(map[string]any{"result": e.network}, e.network == unknown),
		state(e.network == unknown, e.mode), e.approval.ref, e.mode.ref)

	area, edit := "none", resultDenied
	switch {
	case e.unprompted == unknown:
		area, edit = unknown, unknown
	case e.unprompted == unpromptedAny:
		area, edit = "anywhere", resultAllowed
	case e.unprompted == unpromptedSandboxed && e.mode.v == modeWorkspace:
		area, edit = "project", resultAllowed
	}
	add(facts.KindCapabilityFileEdit, "edit", withReason(map[string]any{"result": edit, "area": area}, edit == unknown),
		state(edit == unknown, e.approval, e.mode), e.approval.ref, e.mode.ref)
	// Every built-in mode reads the whole disk (research X12, X13).
	read := "whole-disk"
	switch e.unprompted {
	case unknown:
		read = unknown
	case unpromptedNone:
		read = unknown
	}
	add(facts.KindCapabilityFileRead, "read", withReason(map[string]any{"area": read}, read == unknown), state(read == unknown, e.mode), e.mode.ref)
	if e.mode.v == modeWorkspace || e.unverified {
		applies, evidence := yes, facts.EvidenceConfigured
		if e.rootsMaybe || e.unverified {
			applies, evidence = unknown, facts.EvidenceUnknown
		}
		for _, root := range e.roots {
			attrs := map[string]any{"path": root, "applies": applies}
			if e.unverified {
				attrs["reason"] = string(facts.ReasonSandboxUnverified)
			}
			add(facts.KindDirectoryAdditional, root, attrs, evidence, e.rootsRef)
		}
	}
	credentials(add, c, path, read, e.mode.ref)
	commandRules(add, c, h, project)

	// record adds the version record of the server fact added last.
	record := func(plugin string, launch mcpversion.Launch, o origin) {
		if server := &res.Facts[len(res.Facts)-1]; o.launch != "" && o.launch != o.source.ID {
			server.Evidence.Sources = append(server.Evidence.Sources, facts.SourceRef{Source: o.launch, Key: "mcp_servers." + server.Subject, Decides: true})
		}
		res.Facts = append(res.Facts, mcpversion.Record(ctx, res.Facts[len(res.Facts)-1], plugin, launch))
	}
	x := extensionScan{add: add, record: record, c: c, layers: layers, e: e, identities: res.Identities}
	x.servers()
	x.hooks(h, project)
	x.plugins(h)
	x.notify()
	x.literalSettings()
	x.marketplaces()
	x.instructions(h, project)
}

type adder func(kind, subject string, attrs map[string]any, state facts.EvidenceState, refs ...facts.SourceRef) string

// credentials are the credential locations a context can read without asking.
// The reach of a credential rests on what decides the sandbox mode.
func credentials(add adder, c codex.Collected, project, read string, mode facts.SourceRef) {
	var applies []codex.Credential
	var reachable []string
	for _, cred := range c.Credentials {
		if cred.Project != "" && cred.Project != project {
			continue
		}
		applies = append(applies, cred)
		if read == "whole-disk" && cred.Exists == facts.StatePresent {
			reachable = append(reachable, cred.Label)
		}
	}
	for _, cred := range applies {
		exists, reach := "no", "no"
		switch cred.Exists {
		case facts.StatePresent:
			exists, reach = "yes", "yes"
			if read != "whole-disk" {
				reach = unknown
			}
		case facts.StateUnknown:
			exists, reach = unknown, unknown
		case facts.StateNotFound:
		}
		state := facts.EvidenceInferred
		if reach == unknown {
			state = facts.EvidenceUnknown
		}
		add(facts.KindResourceSensitive, cred.Category+"@"+cred.Project, map[string]any{
			"category": cred.Category, "label": cred.Label, "exists": exists, "reachable": reach,
			"categories": strings.Join(reachable, ", "),
		}, state, mode)
	}
}

var strictness = map[string]int{codex.DecisionAllow: 1, codex.DecisionPrompt: 2, codex.DecisionForbidden: 3}

// commandRules reports each rule prefix with the strictest decision among the rules that cover it
// (research X15). The rules of a project folder apply only when it is trusted. While a rule file that
// applies, or may, was not read or understood, no decision is settled: the file could be stricter, and
// Codex drops the rules of every file when it cannot parse one (research X39).
func commandRules(add adder, c codex.Collected, h codex.Home, project *codex.Project) {
	type found struct {
		rule    codex.Rule
		source  facts.Source
		applies string
	}
	var all []found
	unread := false
	collect := func(files []codex.RuleFile, applies string) {
		for _, f := range files {
			if f.Source.State == facts.StateUnknown {
				unread = true
				add(facts.KindCommandRule, "file:"+f.Source.Path, map[string]any{
					"prefix": "", "decision": unknown, "effective": unknown, "applies": applies, "reason": string(f.Source.Reason),
				}, facts.EvidenceUnknown, facts.SourceRef{Source: f.Source.ID, Key: "prefix_rule"})
				continue
			}
			for _, r := range f.Rules {
				all = append(all, found{rule: r, source: f.Source, applies: applies})
			}
		}
	}
	collect(c.SystemRules, "yes")
	collect(h.Rules, "yes")
	if project != nil {
		for _, f := range project.Folders {
			switch f.Trust {
			case codex.TrustTrusted:
				collect(f.Rules, "yes")
			case codex.TrustUnknown:
				collect(f.Rules, unknown)
			case codex.TrustUntrusted, codex.TrustNone:
			}
		}
	}
	seen := map[string]bool{}
	for _, f := range all {
		prefix := strings.Join(f.rule.Prefix, " ")
		subject := prefix + "@" + f.source.Path + "@" + f.rule.Decision
		if seen[subject] {
			continue
		}
		seen[subject] = true
		effective, unsure := f.rule.Decision, false
		for _, other := range all {
			covers := len(other.rule.Prefix) <= len(f.rule.Prefix) && slices.Equal(other.rule.Prefix, f.rule.Prefix[:len(other.rule.Prefix)])
			if !covers || strictness[other.rule.Decision] <= strictness[f.rule.Decision] {
				continue
			}
			// Two reduced words may stand for different text, and a rule that may not apply
			// decides nothing: either leaves the stricter decision open.
			if slices.Contains(other.rule.Prefix, codex.Reduced) || other.applies == unknown && f.applies == yes {
				unsure = true
				continue
			}
			if strictness[other.rule.Decision] > strictness[effective] {
				effective = other.rule.Decision
			}
		}
		if unread || unsure && effective != codex.DecisionForbidden {
			effective = unknown
		}
		// A requirements file can add stricter rules that Abri does not read.
		if effective == codex.DecisionAllow && (c.Requirements.Rules || c.Requirements.Source.State == facts.StateUnknown || c.Profile != facts.StateNotFound) {
			effective = unknown
		}
		state := facts.EvidenceConfigured
		if effective == unknown || f.applies == unknown {
			state = facts.EvidenceUnknown
		}
		add(facts.KindCommandRule, subject, map[string]any{
			"prefix": prefix, "decision": f.rule.Decision, "effective": effective, "applies": f.applies,
		}, state, facts.SourceRef{Source: f.source.ID, Key: "prefix_rule: " + prefix, Decides: true})
	}
}

// unassessed lists the projects the trust tables name that were not assessed, once per home. A
// table that could not be read is one unknown entry, never an empty list.
func unassessed(res *facts.AgentResult, opt Options, h codex.Home, context string) {
	add := func(source, subject string, attrs map[string]any, state facts.EvidenceState) {
		res.Facts = append(res.Facts, facts.NewFact(facts.KindProjectUnassessed, context, subject, attrs, facts.Evidence{
			State: state, Sources: []facts.SourceRef{{Source: source, Key: "projects"}}, Method: facts.MethodFileParse, CollectedAt: opt.Now,
		}))
	}
	if !h.User.Readable() {
		add(h.User.Source.ID, "trust-table", map[string]any{"path": "", "state": unknown, "reason": string(h.User.Source.Reason)}, facts.EvidenceUnknown)
		return
	}
	for _, e := range h.Unassessed {
		add(e.Source, e.Path, map[string]any{"path": e.Path, "state": "unassessed"}, facts.EvidenceConfigured)
	}
}

// managed is what constrains a Codex home from outside it: the system's managed and requirements
// files and the managed preference, whose content Abri does not read.
func managed(c codex.Collected) *facts.ManagedPolicy {
	m := &facts.ManagedPolicy{State: facts.StateNotFound, Supplier: "none", Sources: []string{}, Lower: []string{}}
	for _, source := range []facts.Source{c.Managed.Source, c.Requirements.Source} {
		switch source.State {
		case facts.StatePresent:
			m.Sources, m.Supplier = append(m.Sources, source.Path), "files"
			if m.State == facts.StateNotFound {
				m.State = facts.StatePresent
			}
		case facts.StateUnknown:
			m.Sources = append(m.Sources, source.Path)
			m.State, m.Reason = facts.StateUnknown, source.Reason
		case facts.StateNotFound:
		}
	}
	if c.Profile != facts.StateNotFound {
		m.State, m.Reason = facts.StateUnknown, facts.ReasonManagedProfile
	}
	return m
}

func trustWords(t codex.Trust) string {
	switch t {
	case codex.TrustTrusted:
		return "true"
	case codex.TrustUntrusted:
		return "false"
	case codex.TrustNone:
		return "none"
	case codex.TrustUnknown:
		return unknown
	}
	return unknown
}

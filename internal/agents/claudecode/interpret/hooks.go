package interpret

import (
	"fmt"
	"slices"

	"github.com/volodymyrdovhan/abri/internal/agents/claudecode"
	"github.com/volodymyrdovhan/abri/internal/facts"
)

var (
	hookEvents        = []string{"SessionStart", "Setup", "UserPromptSubmit", "UserPromptExpansion", "PreToolUse", "PermissionRequest", "PermissionDenied", "PostToolUse", "PostToolUseFailure", "PostToolBatch", "Notification", "MessageDisplay", "SubagentStart", "SubagentStop", "TaskCreated", "TaskCompleted", "Stop", "StopFailure", "TeammateIdle", "InstructionsLoaded", "ConfigChange", "CwdChanged", "DirectoryAdded", "FileChanged", "WorktreeCreate", "WorktreeRemove", "PreCompact", "PostCompact", "PreModelSwitch", "PostModelSwitch", "Elicitation", "ElicitationResult", "SessionEnd"}
	commandLikeEvents = []string{"ConfigChange", "CwdChanged", "DirectoryAdded", "Elicitation", "ElicitationResult", "FileChanged", "InstructionsLoaded", "MessageDisplay", "Notification", "PostCompact", "PostModelSwitch", "PreCompact", "PreModelSwitch", "SessionEnd", "StopFailure", "SubagentStart", "WorktreeCreate", "WorktreeRemove"}
	toolHookEvents    = []string{"PreToolUse", "PostToolUse", "PostToolUseFailure", "PermissionRequest", "PermissionDenied"}
)

func hookShape(h claudecode.Hook) (string, facts.Reason) {
	if !slices.Contains(hookEvents, h.Event) {
		return "unknown", facts.ReasonUnsupported
	}
	if h.Condition != "" && !slices.Contains(toolHookEvents, h.Event) {
		return "no", ""
	}
	if h.Event == "Setup" && h.Type != "command" {
		return "no", ""
	}
	if h.Event == "SessionStart" && h.Type != "command" && h.Type != "mcp_tool" {
		return "no", ""
	}
	if slices.Contains(commandLikeEvents, h.Event) && (h.Type == "prompt" || h.Type == "agent") {
		return "no", ""
	}
	if h.Event == "PermissionRequest" && h.Type == "agent" {
		return "no", ""
	}
	switch h.Type {
	case "command":
		if h.Command == "" {
			return "unknown", facts.ReasonMalformed
		}
	case "http":
		if h.Endpoint.State != facts.StatePresent || h.Endpoint.Scheme != "http" && h.Endpoint.Scheme != "https" {
			return "unknown", facts.ReasonMalformed
		}
	case "mcp_tool":
		if h.Server == "" || h.Tool == "" {
			return "unknown", facts.ReasonMalformed
		}
	case "prompt", "agent":
		if !h.PromptPresent || !h.PromptValid {
			return "unknown", facts.ReasonMalformed
		}
	default:
		return "unknown", facts.ReasonUnsupported
	}
	return "yes", ""
}

func managedHookDocuments(m claudecode.Managed) []claudecode.Settings {
	merge := managedMerge(m.MCPAdminDocuments)
	var supplier string
	for _, doc := range m.MCPAdminDocuments {
		if hasManagedPolicy(doc) {
			supplier = doc.Scope
			break
		}
	}
	var out []claudecode.Settings
	for _, doc := range m.MCPAdminDocuments {
		if merge || doc.Scope == supplier {
			out = append(out, doc)
		}
	}
	return out
}

func (in interpreter) hookPolicy(h claudecode.Hook, l layer, ls []layer, m claudecode.Managed) (string, facts.Reason, []facts.SourceRef) {
	shape, reason := hookShape(h)
	if shape != "yes" {
		return shape, reason, nil
	}
	var refs []facts.SourceRef
	docs := managedHookDocuments(m)
	if !l.managed && !l.exemptHooks {
		if m.MCPAdminReason != "" {
			return "unknown", m.MCPAdminReason, refs
		}
		merge := managedMerge(m.MCPAdminDocuments)
		for _, doc := range docs {
			v := doc.ManagedHooksOnly
			if v.State == facts.StateUnknown {
				return "unknown", facts.ReasonMalformed, refs
			}
			if v.State == facts.StatePresent {
				refs = append(refs, facts.SourceRef{Source: doc.Source, Key: "allowManagedHooksOnly", Decides: true})
				if v.Bool {
					return "no", "", refs
				}
				if !merge {
					break
				}
			}
		}
	}
	if h.Type != "http" {
		return "yes", "", refs
	}
	var patterns []claudecode.PolicyPattern
	set, unknown := false, false
	add := func(doc claudecode.Settings) {
		list := doc.HTTPHookURLs
		if list.State == facts.StateUnknown {
			unknown = true
			return
		}
		if list.State != facts.StatePresent {
			return
		}
		set = true
		patterns = append(patterns, list.Items...)
		refs = append(refs, facts.SourceRef{Source: doc.Source, Key: "allowedHttpHookUrls"})
	}
	for _, doc := range docs {
		add(doc)
	}
	for _, layer := range ls {
		if layer.managed {
			continue
		}
		if layer.s.State == facts.StateUnknown {
			unknown = true
		}
		add(layer.s)
	}
	if m.MCPAdminReason != "" {
		unknown = true
	}
	matched := false
	server := claudecode.MCPServer{Transport: "http", Endpoint: h.Endpoint}
	for _, pattern := range patterns {
		switch mcpPatternMatch(pattern, server) {
		case "yes":
			matched = true
		case "unknown":
			unknown = true
		}
	}
	if set && !matched && !unknown {
		return "no", "", refs
	}
	if unknown && !matched {
		return "unknown", facts.ReasonUnsupported, refs
	}
	return "yes", "", refs
}

// hookFacts keeps each configured occurrence separate so later policy and route
// analysis can cite only the hook that supplies the route.
func (in interpreter) hookFacts(ctx facts.Context, ls []layer, trust *claudecode.Trust, managed claudecode.Managed) []facts.Fact {
	if managed.Reason == facts.ReasonManagedMerge && managed.MCPAdminReason == "" {
		var merged []layer
		for _, doc := range managedHookDocuments(managed) {
			merged = append(merged, layer{s: doc, managed: true})
		}
		for _, l := range ls {
			if !l.managed {
				merged = append(merged, l)
			}
		}
		ls = merged
	}
	var out []facts.Fact
	for _, l := range ls {
		if l.s.Hooks.State == facts.StateUnknown {
			attrs := map[string]any{"applies": "unknown", "reason": string(l.s.Hooks.Reason), "source": in.display(l.s.Source)}
			refs := []facts.SourceRef{{Source: l.s.Source, Key: "hooks", Decides: true}}
			out = append(out, facts.NewFact(facts.KindHook, ctx.ID, l.s.Source+":unknown", attrs, in.evidence(facts.EvidenceUnknown, refs, nil)))
		}
		// Position and count of each event's hooks in one source, over every matcher group (FR-617).
		perEvent, seen := map[string]int{}, map[string]int{}
		for _, hook := range l.s.Hooks.Items {
			perEvent[hook.Source+"\x00"+hook.Event]++
		}
		for _, hook := range l.s.Hooks.Items {
			position := hook.Source + "\x00" + hook.Event
			seen[position]++
			applies, reason := "yes", facts.Reason("")
			disabled, disableReason, disableRefs := hookDisabled(ls, l.managed)
			switch {
			case disabled == "yes":
				applies = "no"
			case disabled == "unknown":
				applies, reason = "unknown", disableReason
			case hook.State == facts.StateUnknown:
				applies, reason = "unknown", hook.Reason
			case l.project && ctx.Session == facts.SessionInteractive && trust == nil:
				applies, reason = "unknown", facts.ReasonStateFileNotFound
			case l.project && ctx.Session == facts.SessionInteractive && trust.State == claudecode.TrustUnknown:
				applies, reason = "unknown", trust.Reason
			case l.project && ctx.Session == facts.SessionInteractive && trust.State == claudecode.NotTrusted:
				applies = "no"
			}
			placement := applies
			key := hook.Key
			if key == "" {
				key = "hooks." + hook.Event
			}
			refs := append([]facts.SourceRef{{Source: hook.Source, Key: key, Decides: true}}, disableRefs...)
			if applies != "no" {
				policy, policyReason, policyRefs := in.hookPolicy(hook, l, ls, managed)
				refs = append(refs, policyRefs...)
				switch policy {
				case "no":
					applies, reason = "no", ""
				case "unknown":
					applies, reason = "unknown", policyReason
				}
			}
			if trust != nil && l.project {
				refs = append(refs, facts.SourceRef{Source: trust.Source, Key: trustEvidenceKey(trust)})
			}
			attrs := map[string]any{"event": hook.Event, "type": hook.Type, "matcher": hook.Matcher, "condition": hook.Condition, "placement": placement, "applies": applies, "scope": hook.Scope, "source": in.display(hook.Source), "scheme": hook.Endpoint.Scheme, "host": hook.Endpoint.Host, "port": hook.Endpoint.Port, "loopback": hook.Endpoint.Loopback, "server": hook.Server, "tool": hook.Tool}
			attrs["label"] = hookLabel(hook.Event, seen[position], perEvent[position], hook.Matcher)
			attrs["hostIsIP"] = hook.Endpoint.HostIsIP
			attrs["credentialEntries"] = credentialEntries(hook.Headers, "headers", hook.Credentials, "command-or-url", nil, "")
			attrs["credentialBase"] = hook.Key
			if hook.Type == "command" {
				in.noteUse(hook.Command, hook.Args, true, ls, managed, nil, hook.WorkingDirectory, hook.State == facts.StateUnknown)
				r := hookPackageRunner(hook.Command, hook.Args, in.opt.PackageRunners)
				if r.recognised {
					attrs["runnerResult"], attrs["launcher"], attrs["package"] = r.result, r.launcher, r.pkg
				}
			}
			origin := "no"
			if l.project && !l.local || l.s.ClaudeDirSymlink {
				origin = "yes"
			} else if l.project {
				origin = "unknown"
			}
			attrs["repositoryOrigin"] = origin
			if trust != nil {
				attrs["recordedTrust"] = string(trust.State)
				attrs["trustAtProjectRoot"] = trust.State == claudecode.Trusted && trust.Key == ctx.Project
			}
			if reason != "" {
				attrs["reason"] = string(reason)
			}
			state := facts.EvidenceConfigured
			if applies == "unknown" {
				state = facts.EvidenceUnknown
			}
			subject := fmt.Sprintf("%s:%s:%d", hook.Source, hook.Event, hook.Index)
			out = append(out, facts.NewFact(facts.KindHook, ctx.ID, subject, attrs, in.evidence(state, refs, []string{"Hook configuration describes possible execution, not an observed run."})))
		}
	}
	return out
}

// hookDisabled applies scalar precedence and does not let user or project
// settings disable hooks supplied by managed policy.
func hookDisabled(ls []layer, managedHook bool) (string, facts.Reason, []facts.SourceRef) {
	for _, l := range ls {
		if managedHook && !l.managed {
			continue
		}
		if l.s.State == facts.StateUnknown {
			return "unknown", l.valueReason(), []facts.SourceRef{{Source: l.s.Source, Key: "disableAllHooks"}}
		}
		v := l.s.DisableHooks
		switch v.State {
		case facts.StateNotFound:
		case facts.StateUnknown:
			return "unknown", facts.ReasonMalformed, []facts.SourceRef{{Source: l.s.Source, Key: "disableAllHooks"}}
		case facts.StatePresent:
			result := "no"
			if v.Bool {
				result = "yes"
			}
			return result, "", []facts.SourceRef{{Source: l.s.Source, Key: "disableAllHooks", Decides: true}}
		}
	}
	return "no", "", nil
}

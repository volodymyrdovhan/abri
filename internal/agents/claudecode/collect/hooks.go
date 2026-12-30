package collect

import (
	"encoding/json"
	"fmt"
	"net/url"
	"slices"
	"strings"

	"github.com/volodymyrdovhan/abri/internal/agents/claudecode"
	"github.com/volodymyrdovhan/abri/internal/facts"
)

// decodeHTTPHookPolicy drops URL paths and queries. A specific path cannot be
// compared after reduction and remains unknown when policy is applied.
func decodeHTTPHookPolicy(raw json.RawMessage) claudecode.PolicyList {
	list := extensionNames(raw)
	out := claudecode.PolicyList{State: list.State}
	if list.State != facts.StatePresent {
		if list.State == facts.StateUnknown {
			var entries []json.RawMessage
			if json.Unmarshal(raw, &entries) == nil && len(entries) > maxExtensionEntries {
				out.Reason = facts.ReasonOverLimit
			} else {
				out.Reason = facts.ReasonMalformed
			}
		}
		return out
	}
	for _, value := range list.Items {
		if value == "*" {
			out.Items = append(out.Items, claudecode.PolicyPattern{Kind: "url", PathClass: "any", State: facts.StatePresent})
			continue
		}
		u, err := url.Parse(value)
		if err != nil || strings.Contains(u.Host, "*") || u.Host == "" {
			out.Items = append(out.Items, claudecode.PolicyPattern{Kind: "url", State: facts.StateUnknown, Reason: facts.ReasonUnsupported})
			continue
		}
		class := "specific"
		if u.Path == "/*" && u.RawQuery == "" && u.Fragment == "" {
			class = "any"
		}
		endpoint := reduceEndpoint(value)
		out.Items = append(out.Items, claudecode.PolicyPattern{Kind: "url", Endpoint: endpoint, PathClass: class, State: endpoint.State, Reason: endpoint.Reason})
	}
	return out
}

// decodeHooks bounds the event and handler lists and returns only reduced fields.
func decodeHooks(raw json.RawMessage, source, scope string, names []string) claudecode.HookSource {
	out := claudecode.HookSource{State: facts.StateNotFound}
	if len(raw) == 0 || string(raw) == "null" {
		return out
	}
	if extensionEntriesOverLimit(raw) {
		return claudecode.HookSource{State: facts.StateUnknown, Reason: facts.ReasonOverLimit}
	}
	var events map[string]json.RawMessage
	if json.Unmarshal(raw, &events) != nil || events == nil {
		return claudecode.HookSource{State: facts.StateUnknown, Reason: facts.ReasonMalformed}
	}
	if len(events) > maxExtensionEntries {
		return claudecode.HookSource{State: facts.StateUnknown, Reason: facts.ReasonOverLimit}
	}
	keys := make([]string, 0, len(events))
	for event := range events {
		keys = append(keys, event)
	}
	slices.Sort(keys)
	out.State = facts.StatePresent
	for _, event := range keys {
		var groups []json.RawMessage
		if json.Unmarshal(events[event], &groups) != nil || groups == nil {
			return claudecode.HookSource{State: facts.StateUnknown, Reason: facts.ReasonMalformed}
		}
		if len(groups) > maxExtensionEntries {
			return claudecode.HookSource{State: facts.StateUnknown, Reason: facts.ReasonOverLimit}
		}
		for groupIndex, rawGroup := range groups {
			var group struct {
				Matcher string            `json:"matcher"`
				Hooks   []json.RawMessage `json:"hooks"`
			}
			if json.Unmarshal(rawGroup, &group) != nil || group.Hooks == nil {
				return claudecode.HookSource{State: facts.StateUnknown, Reason: facts.ReasonMalformed}
			}
			if len(group.Hooks) > maxExtensionEntries || len(out.Items)+len(group.Hooks) > maxExtensionEntries {
				return claudecode.HookSource{State: facts.StateUnknown, Reason: facts.ReasonOverLimit}
			}
			for hookIndex, rawHook := range group.Hooks {
				h := decodeHook(rawHook, names)
				h.Event, h.Matcher, h.Source, h.Scope, h.Index = event, safeHookMatcher(group.Matcher), source, scope, len(out.Items)
				h.Key = fmt.Sprintf("hooks.%s[%d].hooks[%d]", event, groupIndex, hookIndex)
				out.Items = append(out.Items, h)
			}
		}
	}
	return out
}

// A matcher is retained only when its alternatives are known tool names. Other
// regexes may contain arbitrary inspected text, so their match is undecidable.
func safeHookMatcher(value string) string {
	if value == "" || value == "*" {
		return value
	}
	parts := strings.Split(strings.ReplaceAll(value, ",", "|"), "|")
	if len(parts) == 0 {
		return "unknown"
	}
	for i, part := range parts {
		parts[i] = strings.TrimSpace(part)
		switch parts[i] {
		case "Bash", "Read", "Edit", "Write", "Glob", "Grep", "WebFetch", "WebSearch", "NotebookEdit":
		default:
			return "unknown"
		}
	}
	return strings.Join(parts, "|")
}

// decodeHook never returns event input, header contents or a raw URL.
func decodeHook(raw json.RawMessage, names []string) claudecode.Hook {
	out := claudecode.Hook{State: facts.StatePresent}
	var fields map[string]json.RawMessage
	if json.Unmarshal(raw, &fields) != nil || fields == nil {
		out.State, out.Reason = facts.StateUnknown, facts.ReasonMalformed
		return out
	}
	for name, dest := range map[string]*string{"type": &out.Type, "server": &out.Server, "tool": &out.Tool} {
		if len(fields[name]) > 0 && json.Unmarshal(fields[name], dest) != nil {
			out.State, out.Reason = facts.StateUnknown, facts.ReasonMalformed
			return out
		}
	}
	if rawPrompt, ok := fields["prompt"]; ok {
		out.PromptPresent = true
		var prompt string
		out.PromptValid = json.Unmarshal(rawPrompt, &prompt) == nil && prompt != ""
	}
	for name, dest := range map[string]*string{"command": &out.Command, "if": &out.Condition} {
		if len(fields[name]) > 0 {
			var value string
			if json.Unmarshal(fields[name], &value) != nil {
				out.State, out.Reason = facts.StateUnknown, facts.ReasonMalformed
				return out
			}
			if name == "if" && value != "" {
				*dest = "conditional"
			} else {
				*dest = reduceCommand(value, names)
				if name == "command" {
					out.Credentials = append(out.Credentials, credentialLocation(textCommandCredentials(value, names), "command")...)
				}
			}
		}
	}
	_, out.WorkingDirectory = fields["cwd"]
	if len(fields["args"]) > 0 {
		var args []string
		if json.Unmarshal(fields["args"], &args) != nil {
			out.State, out.Reason = facts.StateUnknown, facts.ReasonMalformed
			return out
		}
		if len(args) > maxExtensionEntries {
			out.State, out.Reason = facts.StateUnknown, facts.ReasonOverLimit
			return out
		}
		out.Credentials = append(out.Credentials, credentialLocation(commandCredentials(args, names), "args")...)
		out.Args = reduceArguments(args, names)
	}
	if len(fields["url"]) > 0 {
		var value string
		if json.Unmarshal(fields["url"], &value) != nil {
			out.Endpoint = claudecode.Endpoint{State: facts.StateUnknown, Reason: facts.ReasonMalformed}
		} else {
			out.Endpoint = reduceEndpoint(value)
			out.Credentials = append(out.Credentials, credentialLocation(urlCredentials(value, names), "url")...)
		}
	}
	if len(fields["headers"]) > 0 {
		var headers map[string]json.RawMessage
		if json.Unmarshal(fields["headers"], &headers) != nil || headers == nil {
			out.State, out.Reason = facts.StateUnknown, facts.ReasonMalformed
			return out
		}
		if len(headers) > maxExtensionEntries {
			out.State, out.Reason = facts.StateUnknown, facts.ReasonOverLimit
			return out
		}
		out.Headers, _, _ = reduceEnv(headers, names, false)
		for i := range out.Headers {
			entry := &out.Headers[i]
			var value string
			if json.Unmarshal(headers[entry.Name], &value) != nil {
				continue
			}
			if shellReference.MatchString(value) {
				entry.Form = claudecode.FormReference
				entry.CredentialNamed = entry.CredentialNamed || credentialNamed(value[1:], names)
			}
		}
	}
	if len(fields["allowedEnvVars"]) > 0 {
		if json.Unmarshal(fields["allowedEnvVars"], &out.AllowedEnvVars) != nil {
			out.State, out.Reason = facts.StateUnknown, facts.ReasonMalformed
		} else if len(out.AllowedEnvVars) > maxExtensionEntries {
			out.State, out.Reason = facts.StateUnknown, facts.ReasonOverLimit
		}
	}
	return out
}

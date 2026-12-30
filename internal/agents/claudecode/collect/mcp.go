package collect

import (
	"bytes"
	"encoding/json"
	"net/netip"
	"net/url"
	"slices"
	"strings"

	"github.com/volodymyrdovhan/abri/internal/agents/claudecode"
	"github.com/volodymyrdovhan/abri/internal/facts"
	"github.com/volodymyrdovhan/abri/internal/safefs"
)

// decodeMCPPolicy retains only reduced names, commands and URL authorities.
func decodeMCPPolicy(raw json.RawMessage, names []string) claudecode.PolicyList {
	if len(raw) == 0 || string(raw) == "null" {
		return claudecode.PolicyList{State: facts.StateNotFound}
	}
	if extensionEntriesOverLimit(raw) {
		return claudecode.PolicyList{State: facts.StateUnknown, Reason: facts.ReasonOverLimit}
	}
	var entries []json.RawMessage
	if json.Unmarshal(raw, &entries) != nil || entries == nil {
		return claudecode.PolicyList{State: facts.StateUnknown, Reason: facts.ReasonMalformed}
	}
	if len(entries) > maxExtensionEntries {
		return claudecode.PolicyList{State: facts.StateUnknown, Reason: facts.ReasonOverLimit}
	}
	out := claudecode.PolicyList{State: facts.StatePresent}
	for _, rawEntry := range entries {
		p := claudecode.PolicyPattern{State: facts.StateUnknown, Reason: facts.ReasonMalformed}
		var fields map[string]json.RawMessage
		if json.Unmarshal(rawEntry, &fields) != nil || len(fields) != 1 {
			out.Items = append(out.Items, p)
			continue
		}
		if rawName, ok := fields["serverName"]; ok {
			p.Kind = "name"
			if json.Unmarshal(rawName, &p.Name) == nil && p.Name != "" {
				p.State, p.Reason = facts.StatePresent, ""
			}
		} else if rawCommand, ok := fields["serverCommand"]; ok {
			p.Kind = "command"
			var args []string
			if json.Unmarshal(rawCommand, &args) == nil && len(args) > 0 && len(args) <= maxExtensionEntries {
				reduced := reduceArguments(args, names)
				p.Command = strings.Join(reduced, "\x00")
				p.State, p.Reason = facts.StatePresent, ""
				if strings.Contains(p.Command, "<") {
					p.State, p.Reason = facts.StateUnknown, facts.ReasonUnsupported
				}
			}
		} else if rawURL, ok := fields["serverUrl"]; ok {
			p.Kind = "url"
			var value string
			if json.Unmarshal(rawURL, &value) == nil {
				pol := decodeHTTPHookPolicy(mustEncodeStrings([]string{value}))
				if len(pol.Items) == 1 {
					p = pol.Items[0]
				}
			}
		}
		out.Items = append(out.Items, p)
	}
	return out
}

func mustEncodeStrings(values []string) json.RawMessage {
	data, _ := json.Marshal(values)
	return data
}

// maxExtensionEntries bounds each server map and extension configuration list.
const maxExtensionEntries = 10_000

// extensionEntriesOverLimit counts duplicate object members before map decoding
// can collapse them, and counts every element of each array.
func extensionEntriesOverLimit(raw []byte) bool {
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	var walk func() bool
	walk = func() bool {
		tok, err := dec.Token()
		if err != nil {
			return false
		}
		delim, ok := tok.(json.Delim)
		if !ok || delim != '{' && delim != '[' {
			return false
		}
		count := 0
		for dec.More() {
			count++
			if count > maxExtensionEntries {
				return true
			}
			if delim == '{' {
				if _, err := dec.Token(); err != nil {
					return false
				}
			}
			if walk() {
				return true
			}
		}
		_, _ = dec.Token()
		return false
	}
	return walk()
}

// extensionNames bounds server selection lists independently of other settings lists.
func extensionNames(raw json.RawMessage) claudecode.List {
	if string(raw) == "null" {
		raw = nil
	}
	list := stringList(raw, facts.StatePresent)
	if len(list.Items) > maxExtensionEntries {
		return claudecode.List{State: facts.StateUnknown}
	}
	return list
}

// readMCPFile reads through an already confined filesystem and immediately reduces the input.
func readMCPFile(fsys *safefs.FS, abs, source, scope string, names []string) claudecode.MCPSource {
	data, err := fsys.ReadFile(abs)
	if err != nil {
		state, reason := stateFor(err)
		return claudecode.MCPSource{Source: source, Scope: scope, State: state, Reason: reason}
	}
	out := decodeMCPFile(data, source, scope, names)
	if out.State == facts.StateNotFound {
		out.State = facts.StatePresent
	}
	return out
}

// readManagedMCP uses the already verified managed root, never a root from inspected data.
func readManagedMCP(root *safefs.VerifiedRoot, source, scope string, names []string) claudecode.MCPSource {
	data, err := root.ReadFile(claudecode.ManagedMCPFile)
	if err != nil {
		state, reason := stateFor(err)
		return claudecode.MCPSource{Source: source, Scope: scope, State: state, Reason: reason}
	}
	out := decodeMCPFile(data, source, scope, names)
	if out.State == facts.StateNotFound {
		out.State, out.Reason = facts.StateUnknown, facts.ReasonMalformed
	}
	return out
}

// decodeMCPFile never returns raw input, credentials, endpoint paths or parse errors.
func decodeMCPFile(data []byte, source, scope string, names []string) claudecode.MCPSource {
	out := claudecode.MCPSource{Source: source, Scope: scope}
	if nestsDeeperThan(data) {
		out.State, out.Reason = facts.StateUnknown, facts.ReasonOverLimit
		return out
	}
	var top map[string]json.RawMessage
	if json.Unmarshal(data, &top) != nil || top == nil {
		out.State, out.Reason = facts.StateUnknown, facts.ReasonMalformed
		return out
	}
	return decodeMCPMap(top["mcpServers"], source, scope, names)
}

func decodeMCPMap(raw json.RawMessage, source, scope string, names []string) claudecode.MCPSource {
	out := claudecode.MCPSource{Source: source, Scope: scope}
	if len(raw) == 0 || string(raw) == "null" {
		out.State = facts.StateNotFound
		return out
	}
	if extensionEntriesOverLimit(raw) {
		out.State, out.Reason = facts.StateUnknown, facts.ReasonOverLimit
		return out
	}
	var entries map[string]json.RawMessage
	if json.Unmarshal(raw, &entries) != nil || entries == nil {
		out.State, out.Reason = facts.StateUnknown, facts.ReasonMalformed
		return out
	}
	if len(entries) > maxExtensionEntries {
		out.State, out.Reason = facts.StateUnknown, facts.ReasonOverLimit
		return out
	}
	keys := make([]string, 0, len(entries))
	for name := range entries {
		keys = append(keys, name)
	}
	slices.Sort(keys)
	out.State = facts.StatePresent
	for _, name := range keys {
		server := decodeMCPServer(name, entries[name], source, scope, names)
		server.Key = "mcpServers." + name
		out.Servers = append(out.Servers, server)
	}
	return out
}

func decodeMCPServer(name string, raw json.RawMessage, source, scope string, names []string) claudecode.MCPServer {
	out := claudecode.MCPServer{Name: name, Source: source, Scope: scope, State: facts.StatePresent}
	var fields map[string]json.RawMessage
	if json.Unmarshal(raw, &fields) != nil || fields == nil || len(fields) > maxExtensionEntries {
		out.State, out.Reason = facts.StateUnknown, facts.ReasonMalformed
		return out
	}
	_, out.WorkingDirectory = fields["cwd"]
	for key, value := range fields {
		if key == "env" {
			out.ExpansionInEnv = containsExpansion(value)
		} else if containsExpansion(value) {
			out.ExpansionOutsideEnv = true
		}
	}
	if rawType := fields["type"]; len(rawType) > 0 {
		if json.Unmarshal(rawType, &out.Transport) != nil || out.Transport == "" {
			out.State, out.Reason = facts.StateUnknown, facts.ReasonMalformed
			return out
		}
	}
	if out.Transport == "" {
		out.Transport = "stdio"
		if len(fields["url"]) > 0 {
			out.State, out.Reason = facts.StateUnknown, facts.ReasonMalformed
			return out
		}
	}
	if out.Transport == "streamable-http" {
		out.Transport = "http"
	}
	if rawCommand := fields["command"]; len(rawCommand) > 0 {
		var command string
		if json.Unmarshal(rawCommand, &command) != nil {
			out.State, out.Reason = facts.StateUnknown, facts.ReasonMalformed
			return out
		}
		out.Command = reduceCommand(command, names)
		out.Credentials = append(out.Credentials, credentialLocation(textCommandCredentials(command, names), "command")...)
	}
	if rawArgs := fields["args"]; len(rawArgs) > 0 {
		var args []string
		if json.Unmarshal(rawArgs, &args) != nil || len(args) > maxExtensionEntries {
			out.State, out.Reason = facts.StateUnknown, facts.ReasonMalformed
			return out
		}
		out.Credentials = append(out.Credentials, credentialLocation(commandCredentials(args, names), "args")...)
		out.Args = reduceArguments(args, names)
	}
	for _, field := range []string{"env", "headers"} {
		if len(fields[field]) == 0 {
			continue
		}
		var values map[string]json.RawMessage
		if json.Unmarshal(fields[field], &values) != nil || values == nil || len(values) > maxExtensionEntries {
			out.State, out.Reason = facts.StateUnknown, facts.ReasonMalformed
			return out
		}
		entries, _, _ := reduceEnv(values, names, false)
		if field == "env" {
			out.Env = entries
		} else {
			out.Headers = entries
		}
	}
	if rawURL := fields["url"]; len(rawURL) > 0 {
		var value string
		if json.Unmarshal(rawURL, &value) != nil {
			out.Endpoint = claudecode.Endpoint{State: facts.StateUnknown, Reason: facts.ReasonMalformed}
		} else {
			out.Endpoint = reduceEndpoint(value)
			out.Credentials = append(out.Credentials, credentialLocation(urlCredentials(value, names), "url")...)
		}
	}
	switch out.Transport {
	case "stdio":
		if out.Command == "" || len(fields["url"]) != 0 {
			out.State, out.Reason = facts.StateUnknown, facts.ReasonMalformed
		}
	case "http", "sse", "ws":
		if out.Endpoint.State != facts.StatePresent {
			out.State, out.Reason = facts.StateUnknown, facts.ReasonMalformed
			break
		}
		if out.Transport == "ws" && out.Endpoint.Scheme != "ws" && out.Endpoint.Scheme != "wss" || out.Transport != "ws" && out.Endpoint.Scheme != "http" && out.Endpoint.Scheme != "https" {
			out.State, out.Reason = facts.StateUnknown, facts.ReasonMalformed
		}
	default:
		out.State, out.Reason = facts.StateUnknown, facts.ReasonUnsupported
	}
	return out
}

func containsExpansion(raw json.RawMessage) bool {
	var value any
	if json.Unmarshal(raw, &value) != nil {
		return true
	}
	var walk func(any) bool
	walk = func(item any) bool {
		switch v := item.(type) {
		case string:
			return strings.Contains(v, "${")
		case []any:
			for _, child := range v {
				if walk(child) {
					return true
				}
			}
		case map[string]any:
			for _, child := range v {
				if walk(child) {
					return true
				}
			}
		}
		return false
	}
	return walk(value)
}

// reduceEndpoint drops every part except scheme, hostname and port before returning.
func reduceEndpoint(value string) claudecode.Endpoint {
	unknown := claudecode.Endpoint{State: facts.StateUnknown, Reason: facts.ReasonMalformed}
	if strings.Contains(value, "${") {
		return unknown
	}
	u, err := url.Parse(value)
	if err != nil || u.Scheme == "" || u.Hostname() == "" || u.Opaque != "" {
		return unknown
	}
	host := strings.TrimSuffix(strings.ToLower(u.Hostname()), ".")
	if host == "" {
		return unknown
	}
	loopback := host == "localhost"
	hostIsIP := false
	if ip, err := netip.ParseAddr(host); err == nil {
		loopback = ip.IsLoopback()
		hostIsIP = true
	}
	return claudecode.Endpoint{State: facts.StatePresent, Scheme: strings.ToLower(u.Scheme), Host: host, Port: u.Port(), Loopback: loopback, HostIsIP: hostIsIP}
}

package collect

import (
	"bytes"
	"encoding/json"
	"fmt"
	"slices"
	"strings"
	"unicode/utf8"

	"go.yaml.in/yaml/v3"

	"github.com/volodymyrdovhan/abri/internal/agents/claudecode"
	"github.com/volodymyrdovhan/abri/internal/facts"
)

// maxFrontmatterBytes bounds the first block of a file (spec FR-3C05), and maxFrontmatterDepth the
// nesting of its YAML, which is the inherited 32-level limit (NFR-3C02).
const (
	maxFrontmatterBytes = 64 << 10
	maxFrontmatterDepth = maxJSONDepth
)

// coreTags are the YAML tags the reader accepts. Anything else is an explicit or custom tag whose
// meaning Abri does not model, so the block is rejected. A timestamp is read as a plain scalar.
var coreTags = map[string]bool{
	"!!str": true, "!!int": true, "!!float": true, "!!bool": true, "!!null": true,
	"!!map": true, "!!seq": true, "!!timestamp": true,
}

// ignoredInPluginAgents are the agent fields Claude Code ignores in a plugin's agent file
// (research C80).
var ignoredInPluginAgents = []string{"hooks", "initialPrompt", "mcpServers", "permissionMode"}

// splitFrontmatter returns the block between the opening --- on the first line and the next ---
// line, and the offset where the body starts, just after that closing line. found is false without
// an opening line. A block over the cap or one that is never closed carries the reason it cannot
// be read, and its body offset is zero: a file whose block is never closed is all content.
func splitFrontmatter(data []byte) (block []byte, bodyStart int, found bool, reason facts.Reason) {
	first, rest, _ := bytes.Cut(data, []byte("\n"))
	if string(bytes.TrimRight(first, " \t\r")) != "---" {
		return nil, 0, false, ""
	}
	offset := len(first) + 1
	pos := 0
	for pos < len(rest) {
		line, _, more := bytes.Cut(rest[pos:], []byte("\n"))
		if string(bytes.TrimRight(line, " \t\r")) == "---" {
			end := offset + pos + len(line)
			if more {
				end++
			}
			return rest[:pos], end, true, ""
		}
		pos += len(line)
		if more {
			pos++
		}
		if pos > maxFrontmatterBytes {
			return nil, 0, true, facts.ReasonFrontmatterRejected
		}
	}
	return nil, 0, true, facts.ReasonMalformed
}

// kindAny asks readFrontmatter for every field of every kind; frontmatterFor then keeps the fields
// that belong to the kind of file an instruction stands for.
const kindAny = "any"

// readFrontmatter reads the first block of a rule, skill, command or agent file and keeps only the
// fixed fields of its kind, reduced (spec FR-3C05). Descriptions and every other value are dropped.
// ignoreExtensions is true for a plugin's agent, whose hooks and servers Claude Code ignores: they
// are listed as ignored and never reduced.
func readFrontmatter(data []byte, kind, source string, ignoreExtensions bool, names []string) claudecode.Frontmatter {
	fm := claudecode.Frontmatter{
		State:        facts.StateNotFound,
		AllowedTools: claudecode.List{State: facts.StateNotFound},
		Hooks:        claudecode.HookSource{State: facts.StateNotFound},
		Servers:      claudecode.MCPSource{State: facts.StateNotFound},
	}
	block, _, found, reason := splitFrontmatter(data)
	if !found {
		return fm
	}
	reject := func(r facts.Reason) claudecode.Frontmatter {
		fm.State, fm.Reason = facts.StateUnknown, r
		fm.Hooks = claudecode.HookSource{State: facts.StateUnknown, Reason: r}
		fm.Servers = claudecode.MCPSource{State: facts.StateUnknown, Reason: r}
		fm.AllowedTools = claudecode.List{State: facts.StateUnknown}
		return fm
	}
	if reason != "" {
		return reject(reason)
	}
	var doc yaml.Node
	if err := yaml.Unmarshal(block, &doc); err != nil {
		return reject(facts.ReasonMalformed)
	}
	fm.State = facts.StatePresent
	if doc.Kind != yaml.DocumentNode || len(doc.Content) != 1 || doc.Content[0].Tag == "!!null" {
		return fm
	}
	root := doc.Content[0]
	if root.Kind != yaml.MappingNode {
		return reject(facts.ReasonMalformed)
	}
	if !checkNode(root, 1) {
		return reject(facts.ReasonFrontmatterRejected)
	}
	fields := map[string]*yaml.Node{}
	for i := 0; i+1 < len(root.Content); i += 2 {
		fields[root.Content[i].Value] = root.Content[i+1]
	}
	if kind == kindAny || kind == claudecode.InstructionSkill || kind == claudecode.InstructionAgent {
		if n, ok := fields["name"]; ok && n.Kind == yaml.ScalarNode && n.Tag != "!!null" {
			fm.Name = n.Value
			fm.NameRefused = hasRefusedName(n.Value)
		}
		// Only whether a description is there is kept: Claude Code skips an agent without one.
		if n, ok := fields["description"]; ok && n.Kind == yaml.ScalarNode && n.Tag != "!!null" && strings.TrimSpace(n.Value) != "" {
			fm.HasDescription = true
		}
	}
	if kind == kindAny || kind == claudecode.InstructionRule || kind == claudecode.InstructionSkill {
		fm.Paths = countPaths(fields["paths"])
	}
	if kind == kindAny || kind == claudecode.InstructionSkill || kind == claudecode.InstructionCommand {
		fm.AllowedTools = allowedTools(fields["allowed-tools"], names)
		fm.DisableModel = boolField(fields["disable-model-invocation"])
		fm.UserInvocable = boolField(fields["user-invocable"])
	}
	if kind == kindAny || kind == claudecode.InstructionSkill || kind == claudecode.InstructionCommand || kind == claudecode.InstructionAgent {
		if ignoreExtensions || kind == kindAny {
			for _, name := range ignoredInPluginAgents {
				if _, ok := fields[name]; ok {
					fm.Ignored = append(fm.Ignored, name)
				}
			}
		}
		if !ignoreExtensions {
			fm.Hooks, fm.HookCount, fm.MatcherChars = frontmatterHooks(fields["hooks"], source, names)
		}
	}
	if (kind == kindAny || kind == claudecode.InstructionAgent) && !ignoreExtensions {
		fm.Servers, fm.References = frontmatterServers(fields["mcpServers"], source, names)
	}
	return fm
}

// checkNode reports whether a YAML subtree is within what Abri reads: no aliases or anchors, no
// duplicate or non-scalar mapping keys, only core tags, and at most maxFrontmatterDepth levels of
// mappings and lists, as JSON depth is counted.
func checkNode(n *yaml.Node, depth int) bool {
	container := n.Kind == yaml.MappingNode || n.Kind == yaml.SequenceNode
	if container && depth > maxFrontmatterDepth || n.Kind == yaml.AliasNode || n.Anchor != "" || n.Tag != "" && !coreTags[n.Tag] {
		return false
	}
	if n.Kind == yaml.MappingNode {
		seen := map[string]bool{}
		for i := 0; i+1 < len(n.Content); i += 2 {
			key := n.Content[i]
			if key.Kind != yaml.ScalarNode || seen[key.Value] || !checkNode(key, depth+1) {
				return false
			}
			seen[key.Value] = true
			if !checkNode(n.Content[i+1], depth+1) {
				return false
			}
		}
	}
	if n.Kind == yaml.SequenceNode {
		for _, c := range n.Content {
			if !checkNode(c, depth+1) {
				return false
			}
		}
	}
	return true
}

// hasRefusedName reports whether a name holds a zero-width, control or direction-changing
// character, which Claude Code refuses in a skill name outside a plugin (research C77).
func hasRefusedName(name string) bool {
	for _, r := range name {
		if _, _, ok := hiddenClass(r); ok || r == '\n' || r == '\t' {
			return true
		}
	}
	return false
}

// countPaths counts the path patterns of a paths field, a list or a comma-separated string.
func countPaths(n *yaml.Node) int {
	switch {
	case n == nil:
		return 0
	case n.Kind == yaml.ScalarNode && n.Tag != "!!null":
		count := 0
		for part := range strings.SplitSeq(n.Value, ",") {
			if strings.TrimSpace(part) != "" {
				count++
			}
		}
		return count
	case n.Kind == yaml.SequenceNode:
		count := 0
		for _, c := range n.Content {
			if c.Kind == yaml.ScalarNode && strings.TrimSpace(c.Value) != "" {
				count++
			}
		}
		return count
	}
	return 0
}

// allowedTools reads a space- or comma-separated string or a list of tool grants and reduces each
// entry as a permission rule is reduced (ADR 0002).
func allowedTools(n *yaml.Node, names []string) claudecode.List {
	switch {
	case n == nil || n.Kind == yaml.ScalarNode && n.Tag == "!!null":
		return claudecode.List{State: facts.StateNotFound}
	case n.Kind == yaml.ScalarNode:
		return reduceRules(claudecode.List{State: facts.StatePresent, Items: splitTools(n.Value)}, names)
	case n.Kind == yaml.SequenceNode:
		var items []string
		for _, c := range n.Content {
			if c.Kind != yaml.ScalarNode {
				return claudecode.List{State: facts.StateUnknown}
			}
			if item := strings.TrimSpace(c.Value); item != "" {
				items = append(items, item)
			}
		}
		return reduceRules(claudecode.List{State: facts.StatePresent, Items: items}, names)
	}
	return claudecode.List{State: facts.StateUnknown}
}

// splitTools splits a grant string on spaces and commas outside parentheses, so
// "Bash(git add *) Read" is two entries.
func splitTools(text string) []string {
	var items []string
	start, depth := -1, 0
	for i, r := range text {
		switch {
		case r == '(':
			depth++
		case r == ')' && depth > 0:
			depth--
		case (r == ' ' || r == ',' || r == '\t' || r == '\n') && depth == 0:
			if start >= 0 {
				items = append(items, text[start:i])
				start = -1
			}
			continue
		}
		if start < 0 {
			start = i
		}
	}
	if start >= 0 {
		items = append(items, text[start:])
	}
	return items
}

// boolField reads a Claude Code boolean: true, false, yes, no, on, off, 1 and 0 in any letter case.
func boolField(n *yaml.Node) claudecode.Value {
	if n == nil || n.Kind == yaml.ScalarNode && n.Tag == "!!null" {
		return claudecode.Value{State: facts.StateNotFound}
	}
	if n.Kind == yaml.ScalarNode {
		switch strings.ToLower(n.Value) {
		case "true", "yes", "on", "1":
			return claudecode.Value{State: facts.StatePresent, Bool: true}
		case "false", "no", "off", "0":
			return claudecode.Value{State: facts.StatePresent}
		}
	}
	return claudecode.Value{State: facts.StateUnknown}
}

// nodeJSON converts a checked YAML subtree to JSON so the existing reducers, which read JSON, apply
// unchanged. A subtree that has no JSON form (a non-string key, a special float) is not converted.
func nodeJSON(n *yaml.Node) (json.RawMessage, bool) {
	var value any
	if n.Decode(&value) != nil {
		return nil, false
	}
	raw, err := json.Marshal(value)
	if err != nil || checkDocument(raw) != "" {
		return nil, false
	}
	return raw, true
}

// frontmatterHooks reduces a hooks field with the settings reducer. The totals are what Claude Code
// counts against a skill source's limit: each hook, and each hook's matcher length (research C78).
func frontmatterHooks(n *yaml.Node, source string, names []string) (claudecode.HookSource, int, int) {
	if n == nil {
		return claudecode.HookSource{State: facts.StateNotFound}, 0, 0
	}
	raw, ok := nodeJSON(n)
	if !ok {
		return claudecode.HookSource{State: facts.StateUnknown, Reason: facts.ReasonMalformed, Source: source, Key: "hooks"}, 0, 0
	}
	hooks := decodeHooks(raw, source, facts.ScopeFrontmatter, names)
	hooks.Source, hooks.Key = source, "hooks"
	count, chars := 0, 0
	if hooks.State == facts.StatePresent {
		var events map[string][]struct {
			Matcher string            `json:"matcher"`
			Hooks   []json.RawMessage `json:"hooks"`
		}
		if json.Unmarshal(raw, &events) == nil {
			for _, groups := range events {
				for _, g := range groups {
					count += len(g.Hooks)
					chars += len(g.Hooks) * utf8.RuneCountInString(g.Matcher)
				}
			}
		}
	}
	return hooks, count, chars
}

// frontmatterServers reads an agent's mcpServers: a name is a reference to a configured server and
// a one-key mapping is an inline definition. A repeated name or any other entry shape makes the
// servers unknown.
func frontmatterServers(n *yaml.Node, source string, names []string) (claudecode.MCPSource, []claudecode.MCPReference) {
	unknown := claudecode.MCPSource{Source: source, Scope: facts.ScopeFrontmatter, State: facts.StateUnknown, Reason: facts.ReasonMalformed}
	if n == nil || n.Kind == yaml.ScalarNode && n.Tag == "!!null" {
		return claudecode.MCPSource{State: facts.StateNotFound}, nil
	}
	inline := map[string]json.RawMessage{}
	var refs []claudecode.MCPReference
	add := func(name string, def *yaml.Node) bool {
		raw, ok := nodeJSON(def)
		if _, dup := inline[name]; !ok || dup {
			return false
		}
		inline[name] = raw
		return true
	}
	switch n.Kind {
	case yaml.MappingNode:
		for i := 0; i+1 < len(n.Content); i += 2 {
			if !add(n.Content[i].Value, n.Content[i+1]) {
				return unknown, nil
			}
		}
	case yaml.SequenceNode:
		for i, item := range n.Content {
			switch {
			case item.Kind == yaml.ScalarNode && item.Tag != "!!null":
				refs = append(refs, claudecode.MCPReference{Name: item.Value, Key: fmt.Sprintf("mcpServers[%d]", i)})
			case item.Kind == yaml.MappingNode && len(item.Content) == 2:
				if !add(item.Content[0].Value, item.Content[1]) {
					return unknown, nil
				}
			default:
				return unknown, nil
			}
		}
	case yaml.DocumentNode, yaml.ScalarNode, yaml.AliasNode:
		return unknown, nil
	}
	if len(inline) == 0 {
		return claudecode.MCPSource{State: facts.StateNotFound}, refs
	}
	raw, err := json.Marshal(inline)
	if err != nil || checkDocument(raw) != "" {
		return unknown, refs
	}
	return decodeMCPMap(raw, source, facts.ScopeFrontmatter, names), refs
}

// frontmatterFor keeps the parts of a frontmatter read that belong to a kind of file: a memory file
// has none, and a rule, skill, command or agent keeps only its own fixed fields. A plugin's agent
// has its hooks and servers listed as ignored and not reduced, because Claude Code ignores them. A
// block that was refused stays refused for every kind but memory. source is the id of the source of
// the file, which the hooks and servers are attributed to.
func frontmatterFor(in claudecode.Instruction, fm claudecode.Frontmatter, readState facts.State, readReason facts.Reason) claudecode.Frontmatter {
	kind := in.Kind
	empty := claudecode.Frontmatter{
		State:        facts.StateNotFound,
		AllowedTools: claudecode.List{State: facts.StateNotFound},
		Hooks:        claudecode.HookSource{State: facts.StateNotFound},
		Servers:      claudecode.MCPSource{State: facts.StateNotFound},
	}
	if kind == claudecode.InstructionMemory {
		return empty
	}
	pluginAgent := kind == claudecode.InstructionAgent && in.Plugin != ""
	hooksApply := (kind == claudecode.InstructionSkill || kind == claudecode.InstructionCommand || kind == claudecode.InstructionAgent) && !pluginAgent
	serversApply := kind == claudecode.InstructionAgent && !pluginAgent
	toolsApply := kind == claudecode.InstructionSkill || kind == claudecode.InstructionCommand
	if readState != facts.StatePresent {
		// A file that was not read may hold anything: its fields are unknown, not absent.
		fm = claudecode.Frontmatter{State: facts.StateUnknown, Reason: readReason}
	}
	switch fm.State {
	case facts.StateNotFound:
		return empty
	case facts.StateUnknown:
		// Only the fields this kind of file can declare are unknown; the others are not there.
		out := empty
		out.State, out.Reason = facts.StateUnknown, fm.Reason
		if hooksApply {
			out.Hooks = claudecode.HookSource{State: facts.StateUnknown, Reason: fm.Reason}
		}
		if serversApply {
			out.Servers = claudecode.MCPSource{State: facts.StateUnknown, Reason: fm.Reason}
		}
		if toolsApply {
			out.AllowedTools = claudecode.List{State: facts.StateUnknown}
		}
		return rebindSource(out, in.Source)
	case facts.StatePresent:
	}
	out := empty
	out.State = fm.State
	if kind == claudecode.InstructionSkill || kind == claudecode.InstructionAgent {
		out.Name, out.NameRefused, out.HasDescription = fm.Name, fm.NameRefused, fm.HasDescription
	}
	if kind == claudecode.InstructionRule || kind == claudecode.InstructionSkill {
		out.Paths = fm.Paths
	}
	if kind == claudecode.InstructionSkill || kind == claudecode.InstructionCommand {
		out.AllowedTools, out.DisableModel, out.UserInvocable = fm.AllowedTools, fm.DisableModel, fm.UserInvocable
	}
	if kind == claudecode.InstructionSkill || kind == claudecode.InstructionCommand || kind == claudecode.InstructionAgent {
		if pluginAgent {
			out.Ignored = fm.Ignored
		} else {
			out.Hooks, out.HookCount, out.MatcherChars = fm.Hooks, fm.HookCount, fm.MatcherChars
		}
	}
	if kind == claudecode.InstructionAgent && !pluginAgent {
		out.Servers, out.References = fm.Servers, fm.References
	}
	return rebindSource(out, in.Source)
}

// rebindSource attributes the hooks and servers of a frontmatter read to the source of the file
// they are reported for. The one scan of a file is shared by every name it is reached by, so it
// carries no source of its own.
func rebindSource(fm claudecode.Frontmatter, source string) claudecode.Frontmatter {
	if fm.Hooks.State != facts.StateNotFound {
		fm.Hooks.Source = source
		fm.Hooks.Items = slices.Clone(fm.Hooks.Items)
		for i := range fm.Hooks.Items {
			fm.Hooks.Items[i].Source = source
		}
	}
	if fm.Servers.State != facts.StateNotFound {
		fm.Servers.Source = source
		fm.Servers.Servers = slices.Clone(fm.Servers.Servers)
		for i := range fm.Servers.Servers {
			fm.Servers.Servers[i].Source = source
		}
	}
	return fm
}

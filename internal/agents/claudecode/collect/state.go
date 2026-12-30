package collect

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"path/filepath"
	"slices"

	"github.com/volodymyrdovhan/abri/internal/agents/claudecode"
	"github.com/volodymyrdovhan/abri/internal/facts"
	"github.com/volodymyrdovhan/abri/internal/safefs"
)

// State file limits (spec FR-205). The size limit is safefs's 16 MiB.
const (
	maxStateProjects = 100_000
	trustKey         = "hasTrustDialogAccepted"
)

// stateRead is what the token reader keeps of a state file: the project path keys and, for each,
// whether hasTrustDialogAccepted is true. Every other value is discarded as it is read (spec
// FR-205, FR-034); no prompt, history, account or session value is ever held.
type stateRead struct {
	state  facts.State
	reason facts.Reason
	// projects maps each project path key to the trust flag.
	projects    map[string]bool
	userMCP     claudecode.MCPSource
	mcpProjects map[string]claudecode.ProjectMCPState
	connectors  claudecode.Value
}

// readStateSelected retains extension configuration only for explicitly selected project keys.
// The original state token walk validates depth and bounds before any extension is reduced.
func readStateSelected(fsys *safefs.FS, abs, source string, selected map[string]bool, names []string) stateRead {
	data, err := fsys.ReadFile(abs)
	if err != nil {
		state, reason := stateFor(err)
		return stateRead{state: state, reason: reason, connectors: claudecode.Value{State: facts.StateUnknown}}
	}
	projects, reason := parseState(data)
	if reason != "" {
		return stateRead{state: facts.StateUnknown, reason: reason, connectors: claudecode.Value{State: facts.StateUnknown}}
	}
	out := stateRead{state: facts.StatePresent, projects: projects, mcpProjects: map[string]claudecode.ProjectMCPState{}, userMCP: claudecode.MCPSource{Source: source, Scope: facts.ScopeUser, State: facts.StateNotFound}, connectors: claudecode.Value{State: facts.StateNotFound}}
	dec := json.NewDecoder(bytes.NewReader(data))
	if _, err := dec.Token(); err != nil {
		return stateRead{state: facts.StateUnknown, reason: facts.ReasonMalformed}
	}
	for dec.More() {
		key, err := stringToken(dec)
		if err != nil {
			return stateRead{state: facts.StateUnknown, reason: facts.ReasonMalformed}
		}
		switch key {
		case "claudeAiMcpEverConnected":
			var raw json.RawMessage
			if dec.Decode(&raw) != nil {
				return stateRead{state: facts.StateUnknown, reason: facts.ReasonMalformed}
			}
			if string(raw) == "null" {
				raw = nil
			}
			out.connectors = boolValue(raw, facts.StatePresent)
		case "mcpServers":
			var raw json.RawMessage
			if dec.Decode(&raw) != nil {
				return stateRead{state: facts.StateUnknown, reason: facts.ReasonMalformed}
			}
			out.userMCP = decodeMCPMap(raw, source, facts.ScopeUser, names)
		case "projects":
			out.mcpProjects = map[string]claudecode.ProjectMCPState{}
			if err := readSelectedProjectMCP(dec, selected, source, names, out.mcpProjects); err != nil {
				return stateRead{state: facts.StateUnknown, reason: facts.ReasonMalformed}
			}
		default:
			if skipValue(dec, 1) != nil {
				return stateRead{state: facts.StateUnknown, reason: facts.ReasonMalformed}
			}
		}
	}
	return out
}

func readSelectedProjectMCP(dec *json.Decoder, selected map[string]bool, source string, names []string, out map[string]claudecode.ProjectMCPState) error {
	tok, err := dec.Token()
	if err != nil {
		return err
	}
	if tok == nil {
		return nil
	}
	if tok != json.Delim('{') {
		return stateError(facts.ReasonMalformed)
	}
	for dec.More() {
		key, err := stringToken(dec)
		if err != nil {
			return err
		}
		if !selected[key] {
			if err := skipValue(dec, 2); err != nil {
				return err
			}
			continue
		}
		value, err := dec.Token()
		if err != nil {
			return err
		}
		if value != json.Delim('{') {
			if err := skipRest(dec, value, 2); err != nil {
				return err
			}
			continue
		}
		project := claudecode.ProjectMCPState{
			State:            facts.StatePresent,
			Source:           source,
			Key:              "projects." + key,
			Servers:          claudecode.MCPSource{Source: source, Scope: facts.ScopeProjectLocal, State: facts.StateNotFound},
			Enabled:          claudecode.List{State: facts.StateNotFound},
			Disabled:         claudecode.List{State: facts.StateNotFound},
			DisabledServers:  claudecode.List{State: facts.StateNotFound},
			ExternalIncludes: claudecode.Value{State: facts.StateNotFound},
		}
		for dec.More() {
			field, err := stringToken(dec)
			if err != nil {
				return err
			}
			switch field {
			case "mcpServers", "enabledMcpjsonServers", "disabledMcpjsonServers", "disabledMcpServers":
				var raw json.RawMessage
				if err := dec.Decode(&raw); err != nil {
					return err
				}
				switch field {
				case "mcpServers":
					project.Servers = decodeMCPMap(raw, source, facts.ScopeProjectLocal, names)
					project.Servers.Key = project.Key + ".mcpServers"
					for i := range project.Servers.Servers {
						server := &project.Servers.Servers[i]
						server.Key = "projects." + key + ".mcpServers." + server.Name
					}
				case "enabledMcpjsonServers":
					project.Enabled = extensionNames(raw)
				case "disabledMcpjsonServers":
					project.Disabled = extensionNames(raw)
				case "disabledMcpServers":
					project.DisabledServers = extensionNames(raw)
				}
			case claudecode.ExternalIncludesApprovedKey:
				var raw json.RawMessage
				if err := dec.Decode(&raw); err != nil {
					return err
				}
				if string(raw) != "null" {
					project.ExternalIncludes = boolValue(raw, facts.StatePresent)
				}
			default:
				if err := skipValue(dec, 3); err != nil {
					return err
				}
			}
		}
		if _, err := dec.Token(); err != nil {
			return err
		}
		out[key] = project
	}
	_, err = dec.Token()
	return err
}

// readState reads a home's state file. A missing file is not-found (never "not trusted", because
// a file that has not been written yet records nothing); a file that cannot be read, parsed or
// is over a limit is unknown with its reason.
func readState(fsys *safefs.FS, abs string) stateRead {
	data, err := fsys.ReadFile(abs)
	if err != nil {
		state, reason := stateFor(err)
		return stateRead{state: state, reason: reason}
	}
	projects, reason := parseState(data)
	if reason != "" {
		return stateRead{state: facts.StateUnknown, reason: reason}
	}
	return stateRead{state: facts.StatePresent, projects: projects}
}

// stateError is the reason a parse stopped.
type stateError facts.Reason

func (e stateError) Error() string { return string(e) }

// parseState walks the document with the token API. Only the keys of the object under "projects"
// and each project's trust flag are kept; everything else is skipped by a depth counter. The
// later of two equal keys wins, as in a JSON parse.
func parseState(data []byte) (map[string]bool, facts.Reason) {
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.UseNumber()
	projects, err := readTop(dec)
	if err == nil {
		if _, tail := dec.Token(); !errors.Is(tail, io.EOF) {
			err = stateError(facts.ReasonMalformed)
		}
	}
	if err != nil {
		var se stateError
		if errors.As(err, &se) {
			return nil, facts.Reason(se)
		}
		return nil, facts.ReasonMalformed
	}
	return projects, ""
}

func readTop(dec *json.Decoder) (map[string]bool, error) {
	if tok, err := dec.Token(); err != nil || tok != json.Delim('{') {
		return nil, stateError(facts.ReasonMalformed)
	}
	projects := map[string]bool{}
	for dec.More() {
		key, err := stringToken(dec)
		if err != nil {
			return nil, err
		}
		if key != "projects" {
			if err := skipValue(dec, 1); err != nil {
				return nil, err
			}
			continue
		}
		projects = map[string]bool{}
		if err := readProjects(dec, projects); err != nil {
			return nil, err
		}
	}
	if _, err := dec.Token(); err != nil {
		return nil, stateError(facts.ReasonMalformed)
	}
	return projects, nil
}

// readProjects reads the value of "projects": an object of project path keys, or null.
func readProjects(dec *json.Decoder, out map[string]bool) error {
	tok, err := dec.Token()
	if err != nil {
		return stateError(facts.ReasonMalformed)
	}
	if tok == nil {
		return nil
	}
	if tok != json.Delim('{') {
		return stateError(facts.ReasonMalformed)
	}
	const projectsDepth = 2
	members := 0
	for dec.More() {
		path, err := stringToken(dec)
		if err != nil {
			return err
		}
		flag, err := readProject(dec, projectsDepth)
		if err != nil {
			return err
		}
		out[path] = flag
		// Every key counts, repeated or not, so duplicates cannot hide a long list.
		members++
		if members > maxStateProjects {
			return stateError(facts.ReasonOverLimit)
		}
	}
	if _, err := dec.Token(); err != nil {
		return stateError(facts.ReasonMalformed)
	}
	return nil
}

// readProject reads one project's value and returns whether hasTrustDialogAccepted is true. A
// project that is not an object has no flag.
func readProject(dec *json.Decoder, depth int) (bool, error) {
	tok, err := dec.Token()
	if err != nil {
		return false, stateError(facts.ReasonMalformed)
	}
	if d, ok := tok.(json.Delim); !ok || d != '{' {
		return false, skipRest(dec, tok, depth)
	}
	if depth+1 > maxJSONDepth {
		return false, stateError(facts.ReasonOverLimit)
	}
	flag := false
	for dec.More() {
		key, err := stringToken(dec)
		if err != nil {
			return false, err
		}
		if key != trustKey {
			if err := skipValue(dec, depth+1); err != nil {
				return false, err
			}
			continue
		}
		tok, err := dec.Token()
		if err != nil {
			return false, stateError(facts.ReasonMalformed)
		}
		b, isBool := tok.(bool)
		flag = isBool && b
		if err := skipRest(dec, tok, depth+1); err != nil {
			return false, err
		}
	}
	if _, err := dec.Token(); err != nil {
		return false, stateError(facts.ReasonMalformed)
	}
	return flag, nil
}

// stringToken reads an object key.
func stringToken(dec *json.Decoder) (string, error) {
	tok, err := dec.Token()
	if err != nil {
		return "", stateError(facts.ReasonMalformed)
	}
	s, ok := tok.(string)
	if !ok {
		return "", stateError(facts.ReasonMalformed)
	}
	return s, nil
}

// skipValue reads and discards the next value, which sits inside depth levels of nesting.
func skipValue(dec *json.Decoder, depth int) error {
	tok, err := dec.Token()
	if err != nil {
		return stateError(facts.ReasonMalformed)
	}
	return skipRest(dec, tok, depth)
}

// skipRest discards the rest of a value whose first token is tok: nothing for a scalar, up to the
// matching close for an object or array. depth is the nesting around the value.
func skipRest(dec *json.Decoder, tok json.Token, depth int) error {
	d, ok := tok.(json.Delim)
	if !ok || (d != '{' && d != '[') {
		return nil
	}
	level := depth + 1
	if level > maxJSONDepth {
		return stateError(facts.ReasonOverLimit)
	}
	for level > depth {
		tok, err := dec.Token()
		if err != nil {
			return stateError(facts.ReasonMalformed)
		}
		if d, ok := tok.(json.Delim); ok {
			switch d {
			case '{', '[':
				level++
				if level > maxJSONDepth {
					return stateError(facts.ReasonOverLimit)
				}
			default:
				level--
			}
		}
	}
	return nil
}

// unassessedProjects lists the project paths of the state file that were not named, each lexically
// cleaned, de-duplicated and in path order (spec FR-212). Paths from the state file are untrusted
// text: they are compared as strings and never touched. named holds every form a named project
// is known by (its canonical path and the path as given).
func unassessedProjects(projects map[string]bool, named []string) []string {
	known := map[string]bool{}
	for _, n := range named {
		known[filepath.Clean(n)] = true
	}
	var out []string
	for key := range projects {
		clean := filepath.Clean(key)
		if !known[clean] {
			out = append(out, clean)
		}
	}
	slices.Sort(out)
	return slices.Compact(out)
}

package collect

import (
	"errors"

	"github.com/pelletier/go-toml/v2"

	"github.com/volodymyrdovhan/abri/internal/agents/codex"
)

// maxTOMLBytes bounds one configuration file, which also bounds how deep it can nest.
const maxTOMLBytes = 1 << 20

var (
	errMalformed   = errors.New("malformed")
	errUnsupported = errors.New("unsupported")
	errHardLinked  = errors.New("hard linked")
	// errMainCheckout says what is asked for may live in the main checkout of a git worktree.
	errMainCheckout = errors.New("main checkout")
)

// table decodes one TOML file. The decoder's error quotes the file, so it is never passed on.
func table(data []byte) (map[string]any, error) {
	doc := map[string]any{}
	if err := toml.Unmarshal(data, &doc); err != nil {
		return nil, errMalformed
	}
	return doc, nil
}

// decodeSettings keeps the keys Abri reads and drops every other value with the decoded document.
// A key of the wrong type makes the file malformed: what Codex would do with it is not known.
func decodeSettings(data []byte) (codex.Settings, error) {
	var s codex.Settings
	doc, err := table(data)
	if err != nil {
		return s, err
	}
	d := &decoder{}
	s.Approval = d.approval(doc["approval_policy"])
	s.Reviewer = d.word(doc, "approvals_reviewer")
	s.SandboxMode = d.word(doc, "sandbox_mode")
	s.DefaultPermissions = d.word(doc, "default_permissions")
	s.WebSearch = d.word(doc, "web_search")
	if ws, ok := d.sub(doc, "sandbox_workspace_write"); ok {
		if v, set := ws["network_access"]; set {
			b, ok := v.(bool)
			d.bad = d.bad || !ok
			s.NetworkAccess = &b
		}
		s.WritableRoots = d.words(ws, "writable_roots")
	}
	_, s.Permissions = d.sub(doc, "permissions")
	if projects, ok := d.sub(doc, "projects"); ok {
		s.Projects = map[string]string{}
		for path, v := range projects {
			entry, ok := v.(map[string]any)
			if !ok {
				d.bad = true
				continue
			}
			level := ""
			if w := d.word(entry, "trust_level"); w != nil {
				level = *w
			}
			s.Projects[path] = level
		}
	}
	s.RootMarkers = d.words(doc, "project_root_markers")
	s.FallbackNames = d.words(doc, "project_doc_fallback_filenames")
	if skills, ok := d.sub(doc, "skills"); ok {
		s.Skills = d.skills(skills["config"])
		if bundled, ok := d.sub(skills, "bundled"); ok {
			s.BundledSkills = d.enabled(bundled)
		}
	}
	if d.bad {
		return codex.Settings{}, errMalformed
	}
	return s, nil
}

// decodeRequirements keeps the allowlists of a requirements file.
func decodeRequirements(data []byte) (codex.Requirements, error) {
	var r codex.Requirements
	doc, err := table(data)
	if err != nil {
		return r, err
	}
	d := &decoder{}
	r.Approvals = d.words(doc, "allowed_approval_policies")
	r.Sandboxes = d.words(doc, "allowed_sandbox_modes")
	r.Reviewers = d.words(doc, "allowed_approvals_reviewers")
	for _, key := range []string{"allowed_permission_profiles", "default_permissions", "permissions", "remote_sandbox_config"} {
		if _, ok := doc[key]; ok {
			r.Profiles = true
		}
	}
	_, r.Rules = doc["rules"]
	_, r.Servers = doc["mcp_servers"]
	_, r.Hooks = doc["hooks"]
	if v, ok := doc["allow_managed_hooks_only"]; ok {
		b, isBool := v.(bool)
		d.bad = d.bad || !isBool
		r.ManagedHooksOnly = b
	}
	if d.bad {
		return codex.Requirements{}, errMalformed
	}
	return r, nil
}

// decoder records that some key had a type Abri does not expect.
type decoder struct{ bad bool }

func (d *decoder) word(m map[string]any, key string) *string {
	v, ok := m[key]
	if !ok {
		return nil
	}
	s, ok := v.(string)
	if !ok {
		d.bad = true
		return nil
	}
	return &s
}

// approval reads approval_policy, which is a word or a granular table.
func (d *decoder) approval(v any) *string {
	var word string
	switch a := v.(type) {
	case nil:
		return nil
	case string:
		word = a
	case map[string]any:
		if _, ok := a["granular"]; !ok {
			d.bad = true
			return nil
		}
		word = "granular"
	default:
		d.bad = true
		return nil
	}
	return &word
}

func (d *decoder) words(m map[string]any, key string) []string {
	v, ok := m[key]
	if !ok {
		return nil
	}
	list, ok := v.([]any)
	if !ok {
		d.bad = true
		return nil
	}
	out := make([]string, 0, len(list))
	for _, item := range list {
		s, ok := item.(string)
		if !ok {
			d.bad = true
			return nil
		}
		out = append(out, s)
	}
	return out
}

func (d *decoder) sub(m map[string]any, key string) (map[string]any, bool) {
	v, ok := m[key]
	if !ok {
		return nil, false
	}
	t, ok := v.(map[string]any)
	if !ok {
		d.bad = true
		return nil, false
	}
	return t, true
}

// skills reads the [[skills.config]] entries.
func (d *decoder) skills(v any) []codex.SkillToggle {
	if v == nil {
		return nil
	}
	list, ok := v.([]any)
	if !ok {
		d.bad = true
		return nil
	}
	var out []codex.SkillToggle
	for _, item := range list {
		entry, ok := item.(map[string]any)
		if !ok {
			d.bad = true
			return nil
		}
		var t codex.SkillToggle
		if p := d.word(entry, "path"); p != nil {
			t.Path = *p
		}
		if n := d.word(entry, "name"); n != nil {
			t.Name = *n
		}
		enabled := d.enabled(entry)
		t.Enabled = enabled == nil || *enabled
		out = append(out, t)
	}
	return out
}

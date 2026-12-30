package collect

import (
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"io/fs"
	"path/filepath"
	"regexp"
	"slices"
	"strings"

	"go.yaml.in/yaml/v3"

	"github.com/volodymyrdovhan/abri/internal/agents/antigravity"
	"github.com/volodymyrdovhan/abri/internal/agents/hidden"
	"github.com/volodymyrdovhan/abri/internal/facts"
	"github.com/volodymyrdovhan/abri/internal/safefs"
)

// Names inside a customisation folder (research G22 to G31).
const (
	serversFile = "mcp_config.json"
	hooksFile   = "hooks.json"
	rulesDir    = "rules"
	skillsDir   = "skills"
	agentsDir   = "agents"
	pluginsDir  = "plugins"
	skillFile   = "SKILL.md"
	agentFile   = "agent.md"
	markdown    = ".md"

	// repositoryConfig may name a personal folder inside the repository.
	repositoryConfig = ".gemini/config.json"
	personalFolder   = "personal_customization_dir"
	// agentSchema marks a plugin of the Agent Plugins format, which names its files differently.
	agentSchema = "https://agent-plugins.org/schemas/"
)

var (
	guidanceFiles = []string{"AGENTS.md", "GEMINI.md"}
	// projectDirs are the names of a project's customisation folder.
	projectDirs     = []string{".agents", ".agent", "_agents", "_agent"}
	repositoryMarks = []string{".git", ".jj"}
	manifests       = []string{"skills.json", "rules.json", "agents.json", "plugins.json"}
	pluginManifests = []string{".antigravity-plugin/plugin.json", "plugin.json", ".gemini-plugin/plugin.json"}

	release = regexp.MustCompile(`^v?[0-9]+\.[0-9]+\.[0-9]+(-[0-9A-Za-z.-]+)?(\+[0-9A-Za-z.-]+)?$`)
)

// folder reads one customisation folder and its plugins.
func (c *collector) folder(dir, scope string) antigravity.Folder {
	f := c.parts(dir, scope)
	entries, err := c.list(filepath.Join(dir, pluginsDir))
	if err != nil {
		f.Elsewhere = append(f.Elsewhere, c.source(filepath.Join(dir, pluginsDir), scope, facts.RoleSettings, err))
	}
	for _, e := range entries {
		if !strings.HasPrefix(e.Name(), ".") && (e.IsDir() || e.Type()&fs.ModeSymlink != 0) {
			if p, ok := c.plugin(filepath.Join(dir, pluginsDir, e.Name())); ok {
				f.Plugins = append(f.Plugins, p)
			}
		}
	}
	return f
}

// parts reads what a customisation folder and a plugin both may hold.
func (c *collector) parts(dir, scope string) antigravity.Folder {
	var f antigravity.Folder
	f.Servers.Source, f.Servers.Servers = optional(c, dir, serversFile, scope, c.servers)
	f.Hooks.Source, f.Hooks.Hooks = optional(c, dir, hooksFile, scope, c.hooks)
	f.Instructions = slices.Concat(c.rules(filepath.Join(dir, rulesDir), scope), c.skills(filepath.Join(dir, skillsDir), scope), c.agents(filepath.Join(dir, agentsDir), scope))
	for _, name := range manifests {
		path := filepath.Join(dir, name)
		if _, err := c.lstat(path); !errors.Is(err, safefs.ErrNotFound) {
			f.Elsewhere = append(f.Elsewhere, c.source(path, scope, facts.RoleSettings, errUnsupported))
		}
	}
	return f
}

// plugin reads one plugin folder. A folder without a manifest is no plugin.
func (c *collector) plugin(dir string) (antigravity.Plugin, bool) {
	p := antigravity.Plugin{Name: filepath.Base(dir), Title: filepath.Base(dir)}
	if info, err := c.lstat(dir); err == nil && !info.IsDir() {
		// The folder is a link, which is not followed.
		p.Source = c.source(dir, facts.ScopePlugin, facts.RoleSettings, safefs.ErrOutsideScope)
		return p, true
	}
	var manifest map[string]any
	err := safefs.ErrNotFound
	for _, name := range pluginManifests {
		var data []byte
		if data, err = c.read(dir, name); errors.Is(err, safefs.ErrNotFound) {
			continue
		}
		if err == nil {
			manifest, err = object(data)
		}
		break
	}
	if errors.Is(err, safefs.ErrNotFound) {
		return p, false
	}
	d := &decoder{}
	if title := value[string](d, manifest, "name"); title != nil {
		p.Title = *title
	}
	if v := value[string](d, manifest, "version"); v != nil && release.MatchString(*v) {
		p.Version = *v
	}
	p.Disabled = d.on(manifest, "disabled")
	schema, _ := manifest["$schema"].(string)
	switch {
	case err == nil && d.bad:
		err = errMalformed
	case strings.HasPrefix(schema, agentSchema):
		err = errUnsupported
	}
	p.Source = c.source(dir, facts.ScopePlugin, facts.RoleSettings, err)
	if err == nil {
		p.Folder = c.parts(dir, facts.ScopePlugin)
	}
	return p, true
}

// project reads the customisations of a project: its own folder and those above it up to the root of
// its repository, or its own folder alone when it is in none (research G22).
func (c *collector) project(p string, settings antigravity.Document) antigravity.Project {
	out := antigravity.Project{Canonical: filepath.ToSlash(p), Path: c.agent.Anchors.DisplayPath(p)}
	out.Trust, out.TrustReason = c.trust(p, settings)
	root, err := c.repository(p)
	if err != nil {
		out.Folders = append(out.Folders, antigravity.Folder{Elsewhere: []facts.Source{c.source(p, facts.ScopeProject, facts.RoleSettings, err)}})
	}
	var dirs []string
	for dir := p; ; dir = filepath.Dir(dir) {
		dirs = append(dirs, dir)
		if dir == root {
			break
		}
	}
	slices.Reverse(dirs)
	for _, dir := range dirs {
		out.Folders = append(out.Folders, antigravity.Folder{Instructions: c.guidance(dir, facts.ScopeProject)})
		for _, name := range projectDirs {
			at := filepath.Join(dir, name)
			if _, err := c.lstat(at); !errors.Is(err, safefs.ErrNotFound) {
				out.Folders = append(out.Folders, c.folder(at, facts.ScopeProject))
			}
		}
	}
	personal, named := optional(c, root, repositoryConfig, facts.ScopeProject, func(data []byte) (bool, error) {
		doc, err := object(data)
		_, named := doc[personalFolder]
		return named, err
	})
	if named || personal.State == facts.StateUnknown {
		personal.State, personal.Reason = facts.StateUnknown, facts.ReasonUnsupported
		out.Folders = append(out.Folders, antigravity.Folder{Elsewhere: []facts.Source{personal}})
	}
	return out
}

// trust says whether the settings list the folder. Whether trust passes from a folder to those in it
// is not documented for the CLI (research G21).
func (c *collector) trust(p string, settings antigravity.Document) (antigravity.Trust, facts.Reason) {
	if !settings.Readable() {
		return antigravity.TrustUnknown, settings.Source.Reason
	}
	trust, reason := antigravity.TrustNone, facts.Reason("")
	for _, written := range settings.Settings.Trusted {
		if c.sameFolder(p, written) {
			return antigravity.TrustTrusted, ""
		}
		if strings.HasPrefix(p, strings.TrimSuffix(filepath.Clean(written), string(filepath.Separator))+string(filepath.Separator)) {
			trust, reason = antigravity.TrustUnknown, facts.ReasonApplicabilityUnknown
		}
	}
	return trust, reason
}

// repository is the nearest folder at or above p with a repository in it, or p itself.
func (c *collector) repository(p string) (string, error) {
	for dir := p; ; dir = filepath.Dir(dir) {
		for _, mark := range repositoryMarks {
			switch _, err := c.lstat(filepath.Join(dir, mark)); {
			case err == nil:
				return dir, nil
			case !errors.Is(err, safefs.ErrNotFound):
				return p, err
			}
		}
		if dir == c.platformRoot || dir == filepath.Dir(dir) {
			return p, nil
		}
	}
}

// frontMatterFields are what Abri keeps of a file's front matter.
type frontMatterFields struct {
	Name, Description, Trigger string
	Servers                    any `yaml:"mcpServers"`
	Hooks                      any
}

// instruction reads one file below dir and keeps what is hidden in it. A file that does not exist
// gives nothing.
func (c *collector) instruction(dir, name, scope, kind string) (antigravity.Instruction, bool) {
	out := antigravity.Instruction{Kind: kind, Loads: antigravity.LoadsAlways}
	data, path, err := c.open(dir, name)
	if errors.Is(err, safefs.ErrNotFound) {
		return out, false
	}
	if err == nil {
		out.Found, out.Classes = hidden.Scan(data)
		block, found := frontMatter(data)
		var meta frontMatterFields
		reduced := !found || yaml.Unmarshal(block, &meta) == nil
		if found {
			out.Found, out.Classes = hidden.Add(out.Found, out.Classes, hidden.Escapes(block, maxDepth))
		}
		out.Servers, out.Hooks = meta.Servers != nil, meta.Hooks != nil
		if kind == antigravity.KindRule && !slices.Contains(guidanceFiles, filepath.Base(name)) {
			out.Loads = loads(meta.Trigger, reduced)
		}
		id := identity(data, block, meta, found, reduced)
		if !strings.EqualFold(filepath.Ext(path), markdown) {
			// A link to a file of another kind, which may hold a literal secret.
			id = facts.NewIdentity(facts.ContentIdentityUnknown, facts.IdentityReasonConfiguration, "", "")
		}
		out.Identity = &id
	}
	out.Source = c.source(filepath.Join(dir, filepath.FromSlash(name)), scope, facts.RoleInstruction, err)
	return out, true
}

// loads says when a rule file applies. One without a valid trigger is discarded (research G24).
func loads(trigger string, readable bool) antigravity.Loading {
	switch {
	case !readable:
		return antigravity.LoadsUnclear
	case trigger == "always_on":
		return antigravity.LoadsAlways
	case trigger == "model_decision" || trigger == "glob" || trigger == "manual":
		return antigravity.LoadsMatched
	}
	return antigravity.LoadsNever
}

// frontMatter is the text between the opening --- line and the next one.
func frontMatter(data []byte) ([]byte, bool) {
	rest, ok := bytes.CutPrefix(bytes.ReplaceAll(data, []byte("\r\n"), []byte("\n")), []byte("---\n"))
	if !ok {
		return nil, false
	}
	block, _, ok := bytes.Cut(rest, []byte("\n---"))
	return block, ok
}

// identity is the hash of a file's text and of the name and description its front matter gives, never
// of other front matter values. It reaches only the protected snapshot (ADR 0018).
func identity(data, block []byte, meta frontMatterFields, found, reduced bool) facts.Identity {
	if !reduced {
		return facts.NewIdentity(facts.ContentIdentityUnknown, facts.IdentityReasonFrontmatter, "", "")
	}
	body := data
	if found {
		data = bytes.ReplaceAll(data, []byte("\r\n"), []byte("\n"))
		body = data[len("---\n")+len(block):]
	}
	h := sha256.New()
	for _, part := range [][]byte{[]byte(meta.Name), []byte(meta.Description), body} {
		h.Write(binary.AppendUvarint(nil, uint64(len(part))))
		h.Write(part)
	}
	return facts.NewIdentity(facts.ContentIdentityObserved, "", hex.EncodeToString(h.Sum(nil)), "")
}

// guidance are the AGENTS.md and GEMINI.md of a folder, which are both read.
func (c *collector) guidance(dir, scope string) []antigravity.Instruction {
	var out []antigravity.Instruction
	for _, name := range guidanceFiles {
		if in, ok := c.instruction(dir, name, scope, antigravity.KindGuidance); ok {
			out = append(out, in)
		}
	}
	return out
}

// entries lists a folder of instruction files. One that cannot be listed is an entry of its own, so
// what it may hold is not passed over in silence.
func (c *collector) entries(dir, scope, kind string) ([]fs.DirEntry, []antigravity.Instruction) {
	entries, err := c.list(dir)
	if err != nil {
		return nil, []antigravity.Instruction{{Kind: kind, Loads: antigravity.LoadsUnclear, Source: c.source(dir, scope, facts.RoleInstruction, err)}}
	}
	return slices.DeleteFunc(entries, func(e fs.DirEntry) bool { return strings.HasPrefix(e.Name(), ".") }), nil
}

func (c *collector) rules(dir, scope string) []antigravity.Instruction {
	entries, out := c.entries(dir, scope, antigravity.KindRule)
	for _, e := range entries {
		if !e.IsDir() && strings.HasSuffix(e.Name(), markdown) {
			if in, ok := c.instruction(dir, e.Name(), scope, antigravity.KindRule); ok {
				out = append(out, in)
			}
		}
	}
	return out
}

// agents are the files agents/<name>.md and agents/<name>/agent.md.
func (c *collector) agents(dir, scope string) []antigravity.Instruction {
	entries, out := c.entries(dir, scope, antigravity.KindAgent)
	for _, e := range entries {
		name := e.Name()
		if !strings.HasSuffix(name, markdown) {
			if !mayBeFolder(e) {
				continue
			}
			name += "/" + agentFile
		}
		if in, ok := c.instruction(dir, name, scope, antigravity.KindAgent); ok {
			out = append(out, in)
		}
	}
	return out
}

func mayBeFolder(e fs.DirEntry) bool { return e.IsDir() || e.Type()&fs.ModeSymlink != 0 }

// skills are the files skills/<name>/SKILL.md, and each version of a package,
// skills/<package>/<version>/SKILL.md. Which version of several is taken depends on a channel Abri does
// not read.
func (c *collector) skills(dir, scope string) []antigravity.Instruction {
	if scope == facts.ScopeProject && dir == filepath.Join(c.realUserHome, filepath.FromSlash(c.row.UserSkills.Path)) {
		// The home folder is a repository: these skills are the user's own, listed as such.
		return nil
	}
	entries, out := c.entries(dir, scope, antigravity.KindSkill)
	for _, e := range entries {
		if !mayBeFolder(e) {
			continue
		}
		if in, ok := c.instruction(dir, e.Name()+"/"+skillFile, scope, antigravity.KindSkill); ok {
			out = append(out, in)
			continue
		}
		if !e.IsDir() {
			continue
		}
		versions, unlisted := c.entries(filepath.Join(dir, e.Name()), scope, antigravity.KindSkill)
		out = append(out, unlisted...)
		var found []antigravity.Instruction
		for _, v := range versions {
			if !release.MatchString(v.Name()) || !mayBeFolder(v) {
				continue
			}
			if in, ok := c.instruction(dir, e.Name()+"/"+v.Name()+"/"+skillFile, scope, antigravity.KindSkill); ok {
				found = append(found, in)
			}
		}
		if len(found) > 1 {
			for i := range found {
				found[i].Loads = antigravity.LoadsUnclear
			}
		}
		out = append(out, found...)
	}
	return out
}

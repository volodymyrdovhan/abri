package collect

import (
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"path/filepath"
	"strings"
	"unicode/utf8"

	"go.yaml.in/yaml/v3"

	"github.com/volodymyrdovhan/abri/internal/agents/codex"
	"github.com/volodymyrdovhan/abri/internal/agents/hidden"
	"github.com/volodymyrdovhan/abri/internal/facts"
	"github.com/volodymyrdovhan/abri/internal/safefs"
)

// Instruction places (research X22 to X24).
const (
	guidanceFile     = "AGENTS.md"
	guidanceOverride = "AGENTS.override.md"
	userSkills       = ".agents/skills"
	skillsDir        = "skills"
	skillFile        = "SKILL.md"
	// bundledSkills is the folder below a home's skills that Codex fills itself.
	bundledSkills = ".system"
	agentsDir     = "agents"
	promptsDir    = "prompts"
	// maxDepth bounds the front matter walk.
	maxDepth = 64
)

// instruction reads one file below dir and keeps what is hidden in it.
func (c *collector) instruction(dir, name, shown, scope, kind string) codex.Instruction {
	path := filepath.Join(dir, filepath.FromSlash(name))
	out := codex.Instruction{Kind: kind, Path: path}
	data, err := c.read(dir, name)
	if err == nil {
		out.Found, out.Classes = hidden.Scan(data)
		if strings.HasSuffix(name, ".toml") {
			var escapes []hidden.Occurrence
			if escapes, err = tomlEscapes(data); err == nil {
				out.Found, out.Classes = hidden.Add(out.Found, out.Classes, escapes)
			}
		} else {
			block, found := frontMatter(data)
			var meta struct{ Name, Description string }
			reduced := !found || yaml.Unmarshal(block, &meta) == nil
			if found {
				out.Found, out.Classes = hidden.Add(out.Found, out.Classes, hidden.Escapes(block, maxDepth))
				out.Name = meta.Name
			}
			id := identity(data, block, meta.Name, meta.Description, found, reduced)
			out.Identity = &id
		}
	}
	out.Source = c.record(path, shown, scope, facts.RoleInstruction, err)
	return out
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

// tomlEscapes finds the hidden characters a TOML string spells as an escape: those its decoded
// values hold beyond the ones the bytes of the file already do. Their position is not known.
func tomlEscapes(data []byte) ([]hidden.Occurrence, error) {
	doc, err := table(data)
	if err != nil {
		return nil, err
	}
	raw := map[rune]int{}
	for i := 0; i < len(data); {
		r, size := utf8.DecodeRune(data[i:])
		if _, _, ok := hidden.Class(r); ok {
			raw[r]++
		}
		i += size
	}
	var out []hidden.Occurrence
	var walk func(v any)
	walk = func(v any) {
		switch x := v.(type) {
		case string:
			for _, r := range x {
				class, definite, ok := hidden.Class(r)
				// A carriage return is ordinary before a line feed.
				if !ok || r == '\r' {
					continue
				}
				if raw[r] > 0 {
					raw[r]--
					continue
				}
				out = append(out, hidden.Occurrence{CodePoint: r, Class: class, Definite: definite})
			}
		case []any:
			for _, item := range x {
				walk(item)
			}
		case map[string]any:
			for _, item := range x {
				walk(item)
			}
		}
	}
	walk(doc)
	return out, nil
}

// present says whether a name exists, or could not be checked, which the read then reports.
func (c *collector) present(path string) bool {
	_, err := c.lstat(path)
	return !errors.Is(err, safefs.ErrNotFound)
}

// guidance is the one instruction file Codex takes from a folder: the first that exists.
func (c *collector) guidance(dir, scope string, names []string) []codex.Instruction {
	for _, name := range names {
		if name == "" || name == "." || name == ".." || strings.ContainsAny(name, "/\x00") {
			continue
		}
		if c.present(filepath.Join(dir, name)) {
			return []codex.Instruction{c.instruction(dir, name, "", scope, codex.KindGuidance)}
		}
	}
	return nil
}

// prompts are the prompt files of a home, which are not looked for in nested folders.
func (c *collector) prompts(dir string) []codex.Instruction {
	names, err := c.list(dir, ".md")
	if err != nil {
		return []codex.Instruction{{Kind: codex.KindPrompt, Path: dir, Source: c.record(dir, "", scopeUser, facts.RoleInstruction, err)}}
	}
	var out []codex.Instruction
	for _, name := range names {
		out = append(out, c.instruction(dir, name, "", scopeUser, codex.KindPrompt))
	}
	return out
}

func (c *collector) homeInstructions(home string) []codex.Instruction {
	out := c.guidance(home, scopeUser, []string{guidanceOverride, guidanceFile})
	out = append(out, c.tree(filepath.Join(home, agentsDir), "", scopeUser, agentTree)...)
	out = append(out, c.prompts(filepath.Join(home, promptsDir))...)
	out = append(out, c.tree(filepath.Join(home, skillsDir), "", scopeUser, skillTree)...)
	for _, s := range c.tree(filepath.Join(home, skillsDir, bundledSkills), "", scopeUser, bundledTree) {
		s.Bundled = true
		out = append(out, s)
	}
	return out
}

func (c *collector) folderInstructions(dir string, fallbacks []string) []codex.Instruction {
	out := c.guidance(dir, scopeProject, append([]string{guidanceOverride, guidanceFile}, fallbacks...))
	// The user's own skills are not a project's, even when the home is a project folder.
	if dir != c.agent.canonical([]string{c.userHome})[0] {
		out = append(out, c.tree(filepath.Join(dir, filepath.FromSlash(userSkills)), "", scopeProject, skillTree)...)
	}
	return out
}

// layerInstructions are the skills and agents of a project's configuration folder.
func (c *collector) layerInstructions(config string, trust codex.Trust) []codex.Instruction {
	out := c.tree(filepath.Join(config, skillsDir), "", scopeProject, skillTree)
	for _, a := range c.tree(filepath.Join(config, agentsDir), "", scopeProject, agentTree) {
		a.Trust = trust
		out = append(out, a)
	}
	return out
}

// identity is the hash of a Markdown file's text and of the name and description its front matter
// gives, never of other front matter values. It reaches only the protected snapshot.
func identity(data, block []byte, name, description string, found, reduced bool) facts.Identity {
	if !reduced {
		return facts.NewIdentity(facts.ContentIdentityUnknown, facts.IdentityReasonFrontmatter, "", "")
	}
	body := data
	if found {
		data = bytes.ReplaceAll(data, []byte("\r\n"), []byte("\n"))
		body = data[len("---\n")+len(block):]
	}
	h := sha256.New()
	for _, part := range [][]byte{[]byte(name), []byte(description), body} {
		h.Write(binary.AppendUvarint(nil, uint64(len(part))))
		h.Write(part)
	}
	return facts.NewIdentity(facts.ContentIdentityObserved, "", hex.EncodeToString(h.Sum(nil)), "")
}

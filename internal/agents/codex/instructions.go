package codex

import (
	"github.com/volodymyrdovhan/abri/internal/agents/hidden"
	"github.com/volodymyrdovhan/abri/internal/facts"
)

// Kinds of instruction file.
const (
	KindGuidance = "instructions"
	KindSkill    = "skill"
	KindAgent    = "agent"
	KindPrompt   = "prompt"
)

// Instruction is one file of text Codex may be told. Its content is never kept, only what is
// hidden in it.
type Instruction struct {
	Source facts.Source
	Kind   string
	// Name is a skill's name and Path its SKILL.md, which is how configuration refers to it.
	Name, Path string
	Found      []hidden.Occurrence
	Classes    []hidden.ClassCount
	// Trust is the trust of the project folder whose configuration an agent file belongs to; an agent
	// file outside a project has none.
	Trust Trust
	// Bundled says the skill came with Codex, which one setting turns off.
	Bundled bool
	// NotLoaded says Codex passes the file over: a skill file that is a link.
	NotLoaded bool
	// Identity is the protected content identity of a Markdown file; a TOML file has none.
	Identity *facts.Identity
}

// SkillToggle is one [[skills.config]] entry.
type SkillToggle struct {
	Path, Name string
	Enabled    bool
}

package collect

import (
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strings"

	"github.com/volodymyrdovhan/abri/internal/agents/protect"
	"github.com/volodymyrdovhan/abri/internal/safefs"
)

// Claude Code configuration may name, import or link to another agent's files. Codex and
// Antigravity keep sign-in tokens and transcripts in files of their homes, and Codex's TOML files may
// hold literal secrets (spec v0.1-8 NFR-002): the first are never opened, the second never get a
// content identity.
const codexHomeVariable = "CODEX_HOME"

type foreignFiles struct {
	// named says whether a path is that of another agent's private file.
	named func(string) bool
	// credentials are the absolute paths of the credential files Abri knows of.
	credentials []string
}

// otherCredentials takes the spellings of the user's home, the Codex homes that CODEX_HOME and
// --codex-home name and the .gemini folders that --antigravity-home names. A home that is a link
// counts under its link-free path too.
func otherCredentials(userHomes, codexHomes, antigravityHomes []string, observe func(safefs.Op, string)) foreignFiles {
	spellings := func(dir string, named []string) []string {
		homes := protect.Homes(dir, userHomes, named)
		homes = append(homes, canonical(homes, nil, observe)...)
		slices.Sort(homes)
		return slices.Compact(homes)
	}
	codex, gemini := spellings(protect.CodexDir, codexHomes), spellings(protect.AntigravityDir, antigravityHomes)
	isCodex, isAntigravity := protect.Codex(codex), protect.Antigravity(gemini)
	return foreignFiles{
		named:       func(path string) bool { return isCodex(path) || isAntigravity(path) },
		credentials: slices.Concat(protect.CodexFiles(codex), protect.AntigravityFiles(gemini)),
	}
}

// deny refuses such a file by name, wherever it sits, and any other name of one of the
// known files: a hard link is compared by what the system calls the file, from metadata only.
func (f foreignFiles) deny(opt safefs.Options) func(string, fs.FileInfo) bool {
	meta := safefs.New(nil, f.credentials, opt)
	return func(path string, info fs.FileInfo) bool {
		if f.named(path) {
			return true
		}
		return slices.ContainsFunc(f.credentials, func(c string) bool {
			known, err := meta.Lstat(c)
			return err == nil && os.SameFile(known, info)
		})
	}
}

// denyCredentials refuses every credential file whatever configuration file or link leads to it. The
// state files hold secrets too, but Abri reads the assessed homes' own and reduces them, so exactly
// these pass the check by name. A folder is refused when what it holds is protected: its own name,
// such as "app.env", does not protect the files in it.
func denyCredentials(protected func(string) bool, other func(string, fs.FileInfo) bool, stateFiles map[string]string) func(string, fs.FileInfo) bool {
	own := map[string]bool{}
	for _, file := range stateFiles {
		own[file] = true
	}
	return func(path string, info fs.FileInfo) bool {
		name := path
		if info.IsDir() {
			name = filepath.Join(path, "any")
		}
		return (!own[path] && protected(name)) || other(path, info)
	}
}

// holdsSecrets says whether a file may hold literal secrets in a form Abri does not reduce, so its
// digest would change with them. It is decided by the name alone: a path spelling or a link cannot
// get round it.
func holdsSecrets(path string) bool {
	return strings.EqualFold(filepath.Ext(path), ".toml")
}

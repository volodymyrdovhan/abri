package collect

import (
	"path/filepath"
	"slices"
	"strings"

	"github.com/volodymyrdovhan/abri/internal/agents/claudecode"
	"github.com/volodymyrdovhan/abri/internal/facts"
	"github.com/volodymyrdovhan/abri/internal/safefs"
)

// Import limits. Claude Code loads at most four hops (research C73); Abri inspects one more, so it
// can say a fifth is not loaded, and leaves anything deeper unopened (spec FR-3C07). The other two
// bound the work a hostile file can ask for.
const (
	maxLoadedImportHops    = 4
	maxInspectedImportHops = 5
	maxImportsPerFile      = 256
	maxImportedFiles       = 256
)

// scopeDir is a directory whose files an import may name. A parent folder of a project is read for
// the files directly in it only; the others, to any depth below.
type scopeDir struct {
	dir       string
	recursive bool
}

// pendingImports is a memory file whose imports are resolved once its whole scope is listed.
type pendingImports struct {
	index  int
	origin string
	abs    string
	canon  string
	tokens []importToken
}

// locate finds the verified root that may hold an absolute path: the directory and the path inside
// it. A path outside every scope directory is not found, however it is approved.
func (r *instructionReader) locate(abs string) (dir, rel string, ok bool) {
	for _, s := range r.scope {
		if !within(s.dir, abs) {
			continue
		}
		rel, err := filepath.Rel(s.dir, abs)
		if err != nil || rel == "." {
			continue
		}
		if s.recursive || !strings.Contains(rel, string(filepath.Separator)) {
			return s.dir, filepath.ToSlash(rel), true
		}
	}
	return "", "", false
}

// within reports whether abs lies below dir, comparing cleaned absolute paths.
func within(dir, abs string) bool {
	rel, err := filepath.Rel(dir, abs)
	return err == nil && rel != ".." && !strings.HasPrefix(rel, ".."+string(filepath.Separator)) && !filepath.IsAbs(rel)
}

// rootFor opens, once, the verified root of a scope directory.
func (r *instructionReader) rootFor(dir string) (*safefs.VerifiedRoot, error) {
	if root, ok := r.roots[dir]; ok {
		return root, nil
	}
	root, err := r.c.openInstructionRoot(dir)
	if err != nil {
		return nil, err
	}
	if r.roots == nil {
		r.roots = map[string]*safefs.VerifiedRoot{}
	}
	r.roots[dir] = root
	return root, nil
}

// finish resolves the imports of the memory files read so far and closes the roots opened for them.
func (r *instructionReader) finish() {
	for _, p := range r.pending {
		r.resolveImports(p)
	}
	r.pending = nil
	for _, root := range r.roots {
		_ = root.Close()
	}
	r.roots = nil
}

// target is the absolute path an import names: relative to the importing file, from the user's home
// after ~/, or as written when absolute. The path is cleaned, so a ../ cannot hide where it leads.
func (r *instructionReader) target(written, importerAbs string) string {
	switch {
	case strings.HasPrefix(written, "~/"):
		return filepath.Join(r.c.userHome, written[2:])
	case filepath.IsAbs(written):
		return r.c.onDisk(filepath.Clean(written))
	}
	return filepath.Join(filepath.Dir(importerAbs), written)
}

// resolveImports follows the imports of one memory file breadth first, so a file reached by two
// routes is taken at its shorter one. It opens a target only when its cleaned path is inside a scope
// directory, resolves it inside that directory's verified root, and reads it through the guarded
// body reader, so a link out of the root, a protected file and a missing file are told apart and
// none is read. A written path is kept only for a target that exists inside the roots.
func (r *instructionReader) resolveImports(p pendingImports) {
	r.importSource = r.out[p.index].Source
	type node struct {
		abs       string
		display   string
		tokens    []importToken
		hop       int
		ancestors []string
	}
	queue := []node{{abs: p.abs, tokens: p.tokens, ancestors: []string{p.canon}}}
	visited := map[string]bool{p.canon: true}
	var imports []claudecode.Import
	files := 0
	for len(queue) > 0 {
		n := queue[0]
		queue = queue[1:]
		tokens := n.tokens
		if len(tokens) > maxImportsPerFile {
			tokens = tokens[:maxImportsPerFile]
		}
		for _, t := range tokens {
			imp := claudecode.Import{Ordinal: t.Ordinal, From: n.display, Hop: n.hop + 1}
			switch {
			case t.Unknown:
				imp.Status, imp.Reason = claudecode.ImportUnknown, facts.ReasonUnsupported
			case imp.Hop > maxInspectedImportHops:
				imp.Status = claudecode.ImportBeyondBound
			default:
				abs := r.target(t.Path, n.abs)
				imp.External = r.projectLevel(p.origin) && !within(r.project, abs)
				next := r.follow(&imp, abs, n.ancestors, p.origin)
				switch {
				case next == nil || visited[next.canon]:
				case files >= maxImportedFiles:
					// Its own imports are not followed, which is said rather than left silent.
					imp.Status, imp.Reason = claudecode.ImportUnknown, facts.ReasonOverLimit
				default:
					visited[next.canon] = true
					files++
					queue = append(queue, node{abs: abs, display: imp.Path, tokens: next.tokens, hop: imp.Hop, ancestors: append(append([]string{}, n.ancestors...), next.canon)})
				}
			}
			imports = append(imports, imp)
		}
		if len(n.tokens) > maxImportsPerFile {
			imports = append(imports, claudecode.Import{Ordinal: maxImportsPerFile + 1, From: n.display, Hop: n.hop + 1, Status: claudecode.ImportUnknown, Reason: facts.ReasonOverLimit})
		}
	}
	r.out[p.index].Imports = imports
}

// projectLevel says whether a memory file of this origin belongs to the project, whose imports
// outside the project directory need the user's approval (research C73).
func (r *instructionReader) projectLevel(origin string) bool {
	return origin == claudecode.OriginProject || origin == claudecode.OriginParent || origin == claudecode.OriginLocal
}

// followed is what a followed import yields: the target's link-free path and its own import tokens.
type followed struct {
	canon  string
	tokens []importToken
}

// follow classifies one import and, for a target that exists inside the roots, reads it once and
// lists it as a file of its own unless the inventory already has it.
func (r *instructionReader) follow(imp *claudecode.Import, abs string, ancestors []string, origin string) *followed {
	dir, rel, ok := r.locate(abs)
	if !ok {
		imp.Status = claudecode.ImportOutside
		return nil
	}
	root, err := r.rootFor(dir)
	if err != nil {
		imp.Status = claudecode.ImportUnknown
		_, imp.Reason = stateFor(err)
		return nil
	}
	if r.c.instructionFiles >= maxInstructionFiles {
		imp.Status, imp.Reason = claudecode.ImportUnknown, facts.ReasonOverLimit
		return nil
	}
	res := r.c.body.read(root, rel, bodyRequest{names: r.c.data.CredentialNames})
	switch {
	case res.State == facts.StateNotFound:
		imp.Status = claudecode.ImportMissing
		return nil
	case res.Reason == facts.ReasonProtectedTarget:
		imp.Status, imp.Reason = claudecode.ImportProtected, res.Reason
		return nil
	case res.Reason == facts.ReasonOutsideScope:
		imp.Status = claudecode.ImportOutside
		return nil
	}
	imp.Path = r.c.anchors.DisplayPath(filepath.Join(dir, filepath.FromSlash(rel)))
	switch {
	case res.State != facts.StatePresent:
		imp.Status, imp.Reason = claudecode.ImportUnknown, res.Reason
		return nil
	case slices.Contains(ancestors, res.Canonical):
		imp.Status = claudecode.ImportCycle
		return nil
	}
	imp.Status = claudecode.ImportInside
	if r.c.markListed(res.Canonical, claudecode.InstructionMemory) {
		r.c.instructionFiles++
		display := imp.Path
		src := facts.Source{ID: r.sourceID(display), Path: display, Scope: scopeOf(origin), Role: facts.RoleInstruction, State: res.State, Reason: res.Reason}
		r.c.sources = append(r.c.sources, src)
		inst := reduceBody(claudecode.Instruction{
			Kind: claudecode.InstructionMemory, Origin: origin, Path: display, Source: src.ID, Key: rel,
			Imported: true, ImportHop: imp.Hop, ImportedBy: r.importSource, ImportExternal: imp.External,
		}, res)
		inst.Identity = r.c.keepFile(res)
		r.out = append(r.out, inst)
	}
	return &followed{canon: res.Canonical, tokens: res.Imports}
}

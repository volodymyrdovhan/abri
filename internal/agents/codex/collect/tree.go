package collect

import (
	"errors"
	"io/fs"
	"path/filepath"
	"strings"

	"github.com/volodymyrdovhan/abri/internal/agents/codex"
	"github.com/volodymyrdovhan/abri/internal/facts"
	"github.com/volodymyrdovhan/abri/internal/safefs"
)

// Codex stops looking for skills below one folder at these (research X23). Agents have no such limit
// in Codex; the same ones bound what Abri reads.
const (
	maxTreeFolders = 2000
	maxTreeEntries = 20000
)

// treeKind says how Codex searches a folder for one kind of instruction file.
type treeKind struct {
	kind string
	// depth is how many levels of folders below the first are searched; 0 means every one.
	depth int
	// hidden says folders whose name starts with a dot are searched too.
	hidden bool
	suffix string
}

var (
	skillTree   = treeKind{kind: codex.KindSkill, depth: 6, suffix: skillFile}
	bundledTree = treeKind{kind: codex.KindSkill, depth: 1, suffix: skillFile}
	agentTree   = treeKind{kind: codex.KindAgent, hidden: true, suffix: ".toml"}
)

func (k treeKind) wants(name string) bool {
	return name == k.suffix || k.kind == codex.KindAgent && strings.HasSuffix(name, k.suffix)
}

// node is one result of a walk, by its path below the folder that was walked: an instruction file, or
// a place that could not be searched.
type node struct {
	path string
	link bool
	err  error
}

// tree reads the instruction files of one kind in a folder and the folders below it. A place that
// could not be searched is an entry of its own, so what it may hold is not passed over in silence.
func (c *collector) tree(dir, shownDir, scope string, k treeKind) []codex.Instruction {
	nodes, err := c.walk(dir, k)
	if errors.Is(err, safefs.ErrNotFound) {
		return nil
	}
	if err != nil {
		nodes = []node{{path: ".", err: err}}
	}
	var out []codex.Instruction
	for _, n := range nodes {
		shown := ""
		if shownDir != "" {
			shown = filepath.ToSlash(filepath.Join(shownDir, n.path))
		}
		if n.err != nil {
			path := filepath.Join(dir, n.path)
			out = append(out, codex.Instruction{Kind: k.kind, Path: path, Source: c.record(path, shown, scope, facts.RoleInstruction, n.err)})
			continue
		}
		in := c.instruction(dir, n.path, shown, scope, k.kind)
		if in.Source.State == facts.StateNotFound {
			continue
		}
		if k.kind == codex.KindSkill {
			// Codex follows a link to a folder, and passes over a skill file that is one.
			in.NotLoaded = n.link
			if in.Name == "" {
				in.Name = filepath.Base(filepath.Dir(in.Path))
			}
		}
		out = append(out, in)
	}
	return out
}

// walk finds the files of one kind, a level at a time. Every folder is listed through the verified
// root under its link-free name, once, so a link that leaves dir is not followed and a protected
// folder is not listed.
func (c *collector) walk(dir string, k treeKind) ([]node, error) {
	root, err := c.dir(dir)
	if err != nil {
		return nil, err
	}
	defer func() { _ = root.Close() }()
	type folder struct {
		path  string
		depth int
	}
	var out []node
	queue, seen := []folder{{path: "."}}, map[string]bool{".": true}
	files, listed := 0, 0
	for len(queue) > 0 {
		at := queue[0]
		queue = queue[1:]
		entries, err := root.ReadDir(at.path)
		if err != nil {
			out = append(out, node{path: at.path, err: err})
			continue
		}
		listed += len(entries)
		for _, e := range entries {
			path, link := filepath.Join(at.path, e.Name()), e.Type()&fs.ModeSymlink != 0
			isDir, target := e.IsDir(), path
			if link {
				target, err = root.ResolveDir(path)
				isDir = err == nil
				switch {
				// A broken link leads nowhere, and a hidden folder of skills is passed over.
				case errors.Is(err, safefs.ErrNotFound), !k.hidden && strings.HasPrefix(e.Name(), "."):
					continue
				case isDir, errors.Is(err, safefs.ErrNotDirectory), k.wants(e.Name()):
				default:
					// It may lead to a folder.
					out = append(out, node{path: path, err: err})
					continue
				}
			}
			switch {
			case !isDir && k.wants(e.Name()):
				files++
				out = append(out, node{path: path, link: link})
			case !isDir, seen[target], !k.hidden && strings.HasPrefix(e.Name(), "."), k.depth > 0 && at.depth == k.depth:
			default:
				seen[target] = true
				queue = append(queue, folder{path: target, depth: at.depth + 1})
			}
			if files > maxEntries || listed > maxTreeEntries || len(seen) > maxTreeFolders {
				return append(out, node{path: ".", err: safefs.ErrOverLimit}), nil
			}
		}
	}
	return out, nil
}

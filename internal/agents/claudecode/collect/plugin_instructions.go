package collect

import (
	"encoding/json"
	"fmt"
	"path"
	"strings"

	"github.com/volodymyrdovhan/abri/internal/agents/claudecode"
	"github.com/volodymyrdovhan/abri/internal/facts"
)

// instructions reads the skills, agents and commands of an installed plugin through the
// installation's own root, so nothing in it can lead into a sibling plugin (spec FR-3C01, research
// C80). The manifest's skills add to the default skills folder, its agents and commands replace
// the default folders, and a SKILL.md at the plugin root is one skill when neither the folder nor
// the manifest key exists. A command written inline in the manifest has no file: it is listed as
// not assessed.
func (in *installation) instructions(manifest map[string]json.RawMessage) {
	r := &instructionReader{c: in.r.c, plugin: in.rec.ID, salt: fmt.Sprint(in.rec.Position)}
	origin := claudecode.OriginPlugin

	listed := r.skills(in.root, in.dir, claudecode.PluginSkillsDir, origin)
	paths, set := in.declaredInstructionPaths(r, manifest, "skills", claudecode.InstructionSkill)
	for _, p := range paths {
		single := path.Join(p, claudecode.SkillFile)
		if _, err := in.root.Resolve(single); err == nil {
			r.add(instructionFile{root: in.root, dir: in.dir, rel: single, kind: claudecode.InstructionSkill, origin: origin})
		} else {
			r.skills(in.root, in.dir, p, origin)
		}
	}
	if !listed && !set {
		r.add(instructionFile{root: in.root, dir: in.dir, rel: claudecode.SkillFile, kind: claudecode.InstructionSkill, origin: origin})
	}

	for _, c := range []struct{ field, dir, kind string }{
		{"agents", claudecode.PluginAgentsDir, claudecode.InstructionAgent},
		{"commands", claudecode.PluginCommandsDir, claudecode.InstructionCommand},
	} {
		paths, set := in.declaredInstructionPaths(r, manifest, c.field, c.kind)
		if !set {
			r.markdownFiles(in.root, in.dir, c.dir, c.kind, origin, 0)
			continue
		}
		for _, p := range paths {
			if strings.HasSuffix(p, ".md") {
				r.add(instructionFile{root: in.root, dir: in.dir, rel: p, kind: c.kind, origin: origin})
			} else {
				r.markdownFiles(in.root, in.dir, p, c.kind, origin, 0)
			}
		}
	}
	in.rec.Instructions = r.out
}

// declaredInstructionPaths returns the contained paths a manifest field names. set is true when the
// field is present, even if no path could be used: a field that is not a path or a list of paths
// (an inline command) and a path that leaves the installation are listed as unknown.
func (in *installation) declaredInstructionPaths(r *instructionReader, manifest map[string]json.RawMessage, field, kind string) (paths []string, set bool) {
	raw, ok := manifest[field]
	if !ok || string(raw) == "null" {
		return nil, false
	}
	label := claudecode.PluginManifestFile + "#" + field
	list, ok := pathList(raw)
	if !ok {
		r.record(in.dir, label, kind, claudecode.OriginPlugin, facts.StateUnknown, facts.ReasonUnsupported)
		return nil, true
	}
	for i, p := range list {
		clean, contained := declaredPath(p)
		if !contained {
			r.record(in.dir, fmt.Sprintf("%s[%d]", label, i), kind, claudecode.OriginPlugin, facts.StateUnknown, facts.ReasonOutsideScope)
			continue
		}
		paths = append(paths, path.Clean(strings.ReplaceAll(clean, "\\", "/")))
	}
	return paths, true
}

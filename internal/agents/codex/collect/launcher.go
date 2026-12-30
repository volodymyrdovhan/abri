package collect

import (
	"path/filepath"
	"regexp"
	"strings"

	"github.com/volodymyrdovhan/abri/internal/agents/codex"
	"github.com/volodymyrdovhan/abri/internal/facts"
	"github.com/volodymyrdovhan/abri/internal/safefs"
)

type version struct {
	number, source string
	reason         facts.Reason
}

var releaseName = regexp.MustCompile(`^([0-9]+\.[0-9]+\.[0-9]+)-`)

// launchers finds codex on the search path. The version is read from the standalone installer's
// link layout only, never by running the program (research X26).
func (c *collector) launchers(env map[string]string) (version, []facts.Launcher) {
	var dirs []string
	for _, d := range filepath.SplitList(env["PATH"]) {
		if filepath.IsAbs(d) {
			dirs = append(dirs, filepath.Clean(d))
		}
	}
	if len(dirs) == 0 {
		for _, l := range c.row.LauncherDirs {
			if d, ok := c.agent.anchor(l); ok {
				dirs = append(dirs, d)
			}
		}
	}
	var out []facts.Launcher
	for _, dir := range dirs {
		path := filepath.Join(dir, codex.LauncherName)
		if _, err := c.lstat(path); err != nil {
			continue
		}
		l := facts.Launcher{
			Path: c.agent.Anchors.DisplayPath(path), Kind: facts.LauncherUnmapped, Version: "unknown",
			Evidence: facts.EvidenceUnknown, State: facts.StatePresent, Reason: facts.ReasonLauncherUnmapped,
		}
		if v := c.standalone(path); v != "" {
			l.Kind, l.Version, l.Source, l.Evidence, l.Reason = facts.LauncherNative, v, "link-target", facts.EvidenceConfigured, ""
		} else if v := c.npm(path); v != "" {
			l.Kind, l.Version, l.Source, l.Evidence, l.Reason = facts.LauncherNPM, v, "package-metadata", facts.EvidenceConfigured, ""
		}
		out = append(out, l)
	}
	switch {
	case len(out) == 0:
		return version{reason: facts.ReasonNoLauncherFound}, nil
	case out[0].Kind != facts.LauncherUnmapped:
		return version{number: out[0].Version, source: out[0].Source}, out
	default:
		return version{reason: facts.ReasonLauncherUnmapped}, out
	}
}

// link returns where the link at p points, as an absolute path, or "" when p is not a link.
func (c *collector) link(p string) string {
	meta := safefs.New(nil, []string{p}, c.opts)
	target, err := meta.Readlink(p)
	if err != nil {
		return ""
	}
	if !filepath.IsAbs(target) {
		target = filepath.Join(filepath.Dir(p), target)
	}
	return filepath.Clean(target)
}

// standalone returns the release a launcher link points at, or "".
func (c *collector) standalone(launcher string) string {
	target := filepath.ToSlash(c.link(launcher))
	before, after, ok := strings.Cut(target, "/"+codex.StandaloneDir+"/")
	if !ok {
		return ""
	}
	name, ok := strings.CutPrefix(after, "releases/")
	if !ok {
		if after != "current/bin/"+codex.LauncherName {
			return ""
		}
		name = filepath.Base(c.link(filepath.FromSlash(before + "/" + codex.StandaloneDir + "/current")))
	}
	if m := releaseName.FindStringSubmatch(name); m != nil {
		return m[1]
	}
	return ""
}

// npm returns the version of the npm package a launcher link points into, or "". This is the
// layout of a global install, under nvm, Homebrew's Node or the system's.
func (c *collector) npm(launcher string) string {
	pkg, ok := strings.CutSuffix(filepath.ToSlash(c.link(launcher)), "/bin/"+codex.LauncherName+".js")
	if !ok || !strings.HasSuffix(pkg, "/node_modules/"+codex.NPMPackage) {
		return ""
	}
	doc, err := c.jsonObject(filepath.FromSlash(pkg), "package.json")
	if err != nil || doc["name"] != codex.NPMPackage {
		return ""
	}
	v, _ := doc["version"].(string)
	if !semantic.MatchString(v) {
		return ""
	}
	return v
}

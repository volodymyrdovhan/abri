package report

import (
	"maps"
	"slices"
	"strconv"
	"strings"

	"github.com/volodymyrdovhan/abri/internal/facts"
)

// instructionInventory lists the instruction files with how Claude Code would load them (spec
// FR-3C13, FR-408). By default it is a summary: counts per origin and kind, then one line for each
// file that has a finding, hidden characters or a state other than present, and imports as counts.
// With full it lists every file and every import. It names files and states, never their text;
// every name came from a file system and is escaped.
func instructionInventory(p func(string, ...any), s facts.Scan, contexts map[string]facts.Context, full bool) {
	// Codex and Antigravity load files by their own rules, so they are listed apart from Claude Code's.
	var groups []subjectGroup
	others := map[string][]subjectGroup{}
	for _, g := range groupBySubject(s, facts.KindInstruction) {
		if agent := contexts[g.facts[0].Context].Agent; agent == facts.AgentCodex || agent == facts.AgentAntigravity {
			others[agent] = append(others[agent], g)
		} else {
			groups = append(groups, g)
		}
	}
	if len(groups)+len(others) == 0 {
		return
	}
	imports := map[string][]facts.Fact{}
	for _, g := range groupBySubject(s, facts.KindInstructionImport) {
		first := g.facts[0]
		imports[attr(first, "importerSource")] = append(imports[attr(first, "importerSource")], first)
	}
	p("")
	p("Instruction files")
	if full {
		for _, g := range groups {
			first := g.facts[0]
			p("  %s %s: %s", Escape(instructionLabel(first)), Escape(instructionPath(first)), stateText(g, contexts, instructionState))
			for _, im := range imports[attr(first, "sourceId")] {
				p("    %s", importLine(im))
			}
		}
	} else {
		instructionSummary(p, s, contexts, groups, imports)
	}
	for _, agent := range []string{facts.AgentCodex, facts.AgentAntigravity} {
		agentInstructions(p, facts.AgentName(agent), s, contexts, others[agent], full)
	}
	p("  Not assessed: auto memory and agent memory; CLAUDE.md files and skills in subfolders of a project; folders added with --add-dir and agents passed with --agents; commands written inside a plugin's manifest; output styles and workflows.")
}

var instructionKindText = map[string]string{
	"instruction": "instruction file",
	"rule":        "rule",
	"skill":       "skill",
	"agent":       "agent",
	"command":     "command",
}

var instructionOriginText = map[string]string{
	"managed":        "managed",
	"managed-inline": "managed settings",
	"user":           "user",
	"project":        "project",
	"local":          "local",
	"parent":         "parent folder",
	"synced":         "claude.ai",
	"above-root":     "above the repository",
}

func instructionLabel(f facts.Fact) string {
	if f.Attrs["imported"] == true {
		return instructionOriginText[attr(f, "origin")] + " imported file"
	}
	kind := instructionKindText[attr(f, "kind")]
	if kind == "" {
		kind = attr(f, "kind")
	}
	if f.Attrs["location"] == true {
		kind += " location"
	}
	origin := instructionOriginText[attr(f, "origin")]
	if attr(f, "origin") == "plugin" {
		origin = "plugin " + attr(f, "pluginName")
	}
	if origin == "" {
		origin = attr(f, "origin")
	}
	return origin + " " + kind
}

func instructionPath(f facts.Fact) string {
	path := attr(f, "path")
	if attr(f, "origin") == "managed-inline" {
		return path + " (in the managed settings)"
	}
	return path
}

var instructionBecause = map[string]string{
	"agents-md-version":                         "this Claude Code version does not read AGENTS.md",
	"approval-required":                         "Claude Code asks for the user's approval before loading an import outside the project, and none is recorded",
	"four-hop-limit":                            "Claude Code loads imports at most four hops deep",
	"agents-md-session":                         "whether AGENTS.md is read depends on the session",
	"claude-md-present":                         "a CLAUDE.md file is present, so AGENTS.md is not read",
	"claude-md-unchecked":                       "a place that could hold a CLAUDE.md could not be checked",
	"no-claude-md":                              "no CLAUDE.md file is present, so AGENTS.md is read",
	"instruction-files":                         "the Project instructions setting could not be decided",
	"instruction-files-claude-md":               "the Project instructions setting reads CLAUDE.md files only",
	"instruction-files-managed-only":            "the Project instructions setting reads only the managed instructions",
	"instruction-files-claude-md-and-agents-md": "the Project instructions setting reads both",
	"instruction-files-claude-md-or-agents-md":  "the Project instructions setting is the default",
	"may-be-excluded":                           "a claudeMdExcludes pattern could exclude it, and Abri does not match the patterns",
	"excludes-unknown":                          "a settings file that could set claudeMdExcludes could not be read, so it may be excluded",
	"over-launch-limit":                         "the file is over 4 MiB, and the Claude Code versions that skip such files are not documented",
	"path-scoped":                               "only when files matching its paths are used",
	"invoked":                                   "when Claude or you invoke it",
	"name-refused":                              "Claude Code refuses its name",
	"name-undecodable":                          "its name is not valid UTF-8",
	"agent-skipped":                             "Claude Code skips an agent without a valid name",
	"plugin-disabled":                           "its plugin is not enabled",
	"plugin-unknown":                            "whether its plugin is enabled is not known",
	"synced":                                    "it is downloaded from your claude.ai account, so whether it applies depends on the account",
	"strict-customisation":                      "a managed policy may allow only plugin-provided ones",
	"parent-rules":                              "the documentation does not say whether Claude Code reads rules in a parent folder",
	"parent-commands":                           "the documentation does not say whether Claude Code reads commands in a parent folder",
	"frontmatter-rejected":                      "its front matter uses something Abri does not read (aliases, repeated keys, custom tags, deep nesting or a block over 64 KiB)",
	"location-unlisted":                         "the folder could not be listed",
	"main-checkout-read-through":                "this project has none of its own, and Claude Code may load them from the main checkout of a git worktree, which Abri does not open",
	"above-root-unchecked":                      "the name could not be checked",
	"unreadable":                                "the file could not be read, so what it declares is not known",
	"importer-not-loaded":                       "the file that imports it is not loaded, or not known to be",
}

// instructionNeedsReason lists the causes whose sentence does not say why the result is unknown.
var instructionNeedsReason = map[string]bool{
	"instruction-files": true, "location-unlisted": true, "plugin-unknown": true, "excludes-unknown": true, "above-root-unchecked": true, "unreadable": true,
}

func because(f facts.Fact) string {
	slug := attr(f, "because")
	if text, ok := instructionBecause[slug]; ok {
		return text
	}
	return slug
}

// instructionState says in words when Claude Code loads a file and what is not known.
func instructionState(f facts.Fact) string {
	var text string
	switch attr(f, "applies") {
	case "yes":
		text = "loaded at startup"
		if b := because(f); b != "" {
			text += " (" + b + ")"
		}
	case "conditional":
		text = "loaded " + because(f)
	case "no":
		text = "not loaded (" + because(f) + ")"
	default:
		text = "unknown"
		var why []string
		if b := because(f); b != "" {
			why = append(why, b)
		}
		// Most reasons are already said by the sentence for the cause; these four need the detail.
		if r := attr(f, "reason"); r != "" && (len(why) == 0 || instructionNeedsReason[attr(f, "because")]) {
			why = append(why, reason(facts.Reason(r)))
		}
		if len(why) > 0 {
			text += " (" + strings.Join(why, "; ") + ")"
		}
	}
	if f.Attrs["alias"] == true {
		text += "; another name for a file listed here"
	}
	if ignored := attr(f, "ignoredFields"); ignored != "" {
		text += "; Claude Code ignores its " + Escape(ignored)
	}
	if tools := attr(f, "allowedTools"); tools != "" {
		text += "; allowed-tools: " + Escape(tools)
	}
	switch {
	case attr(f, "origin") == "above-root":
		text += "; only its name was checked, not its content"
	case attr(f, "read") == "unknown" && f.Attrs["location"] != true:
		text += "; content not read (" + reason(facts.Reason(attr(f, "readReason"))) + ")"
	}
	return text
}

var importStatusText = map[string]string{
	"inside":        "",
	"outside-scope": "outside what Abri reads, so it was not opened",
	"protected":     "a credential or environment file, so it was not opened",
	"missing":       "no such file",
	"cycle":         "a file already being loaded (a cycle)",
	"beyond-bound":  "deeper than the five levels Abri inspects, so it was not opened",
}

// importLine says where one import leads, with the project's approval of imports outside the project
// beside it and whether Claude Code loads it. A written path is shown only for a target that exists
// inside the roots; the others are described, not named.
func importLine(f facts.Fact) string {
	where := "import " + strconv.Itoa(intAttr(f, "ordinal"))
	if from := attr(f, "from"); from != "" {
		where += " in " + Escape(from)
	}
	where += " (hop " + strconv.Itoa(intAttr(f, "hop")) + ")"
	var parts []string
	status := attr(f, "status")
	switch {
	case status == "inside" || status == "cycle" || status == "unknown" && attr(f, "path") != "":
		text := Escape(attr(f, "path"))
		if t := importStatusText[status]; t != "" {
			text += ", " + t
		}
		if status == "unknown" {
			text += ", unknown (" + reason(facts.Reason(attr(f, "reason"))) + ")"
		}
		parts = append(parts, text)
	case status == "unknown":
		parts = append(parts, "unknown ("+reason(facts.Reason(attr(f, "reason")))+")")
	default:
		parts = append(parts, importStatusText[status])
	}
	if f.Attrs["external"] == true {
		parts = append(parts, "outside the project; the user's approval of such imports: "+attr(f, "approval"))
	}
	switch attr(f, "loadsBecause") {
	case "four-hop-limit":
		parts = append(parts, "not loaded by Claude Code (four-hop limit)")
	case "agents-md-unapproved":
		parts = append(parts, "an AGENTS.md loads an outside import only if it was already approved")
	case "approval-required":
		parts = append(parts, "Claude Code asks for approval before loading it")
	case "importer-not-loaded":
		parts = append(parts, "the file that imports it is not loaded, or not known to be")
	}
	return where + ": " + strings.Join(parts, "; ")
}

func intAttr(f facts.Fact, key string) int {
	switch v := f.Attrs[key].(type) {
	case int:
		return v
	case float64:
		return int(v)
	}
	return 0
}

// instructionOriginOrder is the order the summary lists origins in.
var instructionOriginOrder = []string{"managed", "managed-inline", "user", "synced", "project", "local", "parent", "plugin", "above-root"}

// instructionKindOrder is the order of kinds within an origin.
var instructionKindOrder = []string{"instruction", "rule", "skill", "agent", "command"}

// instructionSummary prints counts per origin and kind, the files that need a person's attention
// and the imports as counts.
func instructionSummary(p func(string, ...any), s facts.Scan, contexts map[string]facts.Context, groups []subjectGroup, imports map[string][]facts.Fact) {
	flagged := flaggedSources(s)
	counts := map[string]map[string]int{}
	var attention []subjectGroup
	for _, g := range groups {
		first := g.facts[0]
		if first.Attrs["imported"] == true {
			continue
		}
		// A location is not a file, and an alias is a second name for a file counted once.
		if first.Attrs["location"] != true && first.Attrs["alias"] != true {
			origin, kind := attr(first, "origin"), attr(first, "kind")
			if counts[origin] == nil {
				counts[origin] = map[string]int{}
			}
			counts[origin][kind]++
		}
		if needsAttention(g, first, flagged) {
			attention = append(attention, g)
		}
	}
	origins := slices.Clone(instructionOriginOrder)
	for origin := range counts {
		if !slices.Contains(origins, origin) {
			origins = append(origins, origin)
		}
	}
	for _, origin := range origins {
		byKind := counts[origin]
		if len(byKind) == 0 {
			continue
		}
		var parts []string
		for _, kind := range instructionKindOrder {
			if n := byKind[kind]; n > 0 {
				parts = append(parts, plural(n, instructionKindText[kind]))
			}
		}
		name := instructionOriginText[origin]
		if name == "" {
			name = Escape(origin)
		}
		p("  %s: %s", name, strings.Join(parts, ", "))
	}
	for _, g := range attention {
		first := g.facts[0]
		p("  %s %s: %s", Escape(instructionLabel(first)), Escape(instructionPath(first)), stateText(g, contexts, instructionState))
	}
	total, outside, undecided := 0, 0, 0
	for _, list := range imports {
		for _, im := range list {
			total++
			if im.Attrs["external"] == true {
				outside++
			}
			if attr(im, "status") == "unknown" {
				undecided++
			}
		}
	}
	if total > 0 {
		p("  %s, %d outside the project, %d not decided", plural(total, "import"), outside, undecided)
	}
	p("  Run with --versions to list every file and import.")
}

func plural(n int, noun string) string {
	if n == 1 {
		return "1 " + noun
	}
	return strconv.Itoa(n) + " " + noun + "s"
}

// flaggedSources are the instruction files that something in the scan points at: hidden characters
// that are present or not decided, and any finding that cites the file.
func flaggedSources(s facts.Scan) map[string]bool {
	out := map[string]bool{}
	for _, f := range s.Facts {
		if f.Kind == facts.KindInstructionHidden && attr(f, "hidden") != "no" {
			for _, ref := range f.Evidence.Sources {
				out[ref.Source] = true
			}
		}
	}
	paths := map[string]string{}
	for _, src := range s.Sources {
		paths[src.Path] = src.ID
	}
	for _, f := range s.Findings {
		for _, src := range f.Sources {
			if id, ok := paths[src.Path]; ok {
				out[id] = true
			}
		}
	}
	return out
}

// needsAttention reports whether a file is listed on its own line in the summary.
func needsAttention(g subjectGroup, first facts.Fact, flagged map[string]bool) bool {
	if flagged[attr(first, "sourceId")] {
		return true
	}
	for _, f := range g.facts {
		if (attr(f, "read") != "" && attr(f, "read") != string(facts.StatePresent)) || attr(f, "applies") == "unknown" {
			return true
		}
	}
	return false
}

var agentKindText = map[string]string{
	"instructions": "instruction file",
	"skill":        "skill",
	"agent":        "agent",
	"prompt":       "prompt",
	"rule":         "rule",
	"manifest":     "list of customisations kept elsewhere",
}

var agentAppliesText = map[string]string{"yes": "loaded", "no": "not loaded", "conditional": "loaded on some conditions"}

// agentState says in words whether an agent other than Claude Code loads a file.
func agentState(f facts.Fact) string {
	if text, ok := agentAppliesText[attr(f, "applies")]; ok {
		return text
	}
	return "not known whether it is loaded"
}

// agentInstructions prints the instruction files of an agent other than Claude Code: a count per kind, then the files that need
// attention, or with full every file.
func agentInstructions(p func(string, ...any), agent string, s facts.Scan, contexts map[string]facts.Context, groups []subjectGroup, full bool) {
	if len(groups) == 0 {
		return
	}
	flagged := flaggedSources(s)
	sources := map[string]string{}
	for _, src := range s.Sources {
		sources[src.Path] = src.ID
	}
	counts := map[string]int{}
	var listed []subjectGroup
	for _, g := range groups {
		first := g.facts[0]
		counts[attr(first, "kind")]++
		if full || flagged[sources[attr(first, "path")]] || attr(first, "applies") == "unknown" {
			listed = append(listed, g)
		}
	}
	var parts []string
	for _, kind := range slices.Sorted(maps.Keys(counts)) {
		name := agentKindText[kind]
		if name == "" {
			name = Escape(kind)
		}
		parts = append(parts, plural(counts[kind], name))
	}
	p("  %s: %s", agent, strings.Join(parts, ", "))
	for _, g := range listed {
		first := g.facts[0]
		kind := agentKindText[attr(first, "kind")]
		if kind == "" {
			kind = Escape(attr(first, "kind"))
		}
		p("  %s %s %s: %s", agent, kind, Escape(attr(first, "path")), stateText(g, contexts, agentState))
	}
}

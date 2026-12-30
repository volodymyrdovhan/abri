package interpret

import (
	"fmt"
	"path"
	"slices"
	"strconv"
	"strings"

	"github.com/volodymyrdovhan/abri/internal/agents/claudecode"
	"github.com/volodymyrdovhan/abri/internal/facts"
)

// Load phases of an instruction file (spec FR-3C02): what Claude Code reads at the start of a
// session, what it reads when it works on matching files, and what it reads when asked.
const (
	phaseStartup    = "startup"
	phaseOnDemand   = "on-demand"
	phaseInvocation = "invocation"
	phaseUnknown    = "unknown"
)

// Applicability of an instruction file, besides yes and unknown (reach.go). "conditional" is
// content that loads only when its condition is met, which is never asserted as loaded.
const (
	appliesNo          = "no"
	appliesConditional = "conditional"
)

// maxLoadedImportHops is how many imports deep Claude Code loads (research C73).
const maxLoadedImportHops = 4

// originAboveRoot labels an instruction file name found by metadata above the repository root.
const originAboveRoot = "above-root"

// decision is what an instruction file's load phase and applicability came to, and why.
type decision struct {
	phase, applies string
	reason         facts.Reason
	// because is a short slug the report turns into words.
	because  string
	evidence facts.EvidenceState
	refs     []facts.SourceRef
	limits   []string
}

func (d decision) unknown(reason facts.Reason, because string) decision {
	d.applies, d.reason, d.because, d.evidence = appliesUnknown, reason, because, facts.EvidenceUnknown
	return d
}

// filesMode is the instructionFiles setting in effect: which instruction files Claude Code reads
// (research C72).
type filesMode struct {
	mode    string
	unknown bool
	reason  facts.Reason
	refs    []facts.SourceRef
}

// excludes says whether claudeMdExcludes is set in a layer that applies.
type excludes struct {
	state  string
	reason facts.Reason
	refs   []facts.SourceRef
}

const (
	excludesNone    = "none"
	excludesSet     = "set"
	excludesUnknown = "unknown"
)

// because is the slug for an instruction file that claudeMdExcludes may affect: a pattern is set,
// or a settings file that could hold one could not be read.
func (e excludes) because() string {
	if e.state == excludesUnknown {
		return "excludes-unknown"
	}
	return "may-be-excluded"
}

// instructionEnv is what is decided once per context and shared by its instruction files.
type instructionEnv struct {
	ls       []layer
	project  *claudecode.Project
	mode     filesMode
	excludes excludes
	strict   strictCustomisation
	// projectSets says a project or local settings file sets the Project instructions option, which
	// Claude Code ignores there.
	projectSets bool
	// agents is the AGENTS.md condition, computed on first use.
	agents *decision
}

func (in interpreter) newInstructionEnv(ls []layer, p *claudecode.Project) *instructionEnv {
	env := &instructionEnv{ls: ls, project: p, mode: in.instructionFilesMode(ls), excludes: claudeMdExcludes(ls), strict: strictPolicy(ls)}
	for _, l := range ls {
		set := l.s.Plugins.InstructionFiles
		if l.project && (set.Current.State != facts.StateNotFound || set.Legacy.State != facts.StateNotFound) {
			env.projectSets = true
		}
	}
	return env
}

// instructionFilesMode finds the option under the built-in plugin's ids in the user and managed
// settings, the managed document first. Project and local settings are ignored by Claude Code. Two
// documents of one layer that disagree, a value that is not one of the four, or a layer that
// cannot be read, make the mode unknown. Before 2.1.285 only the older id counts, and before
// 2.1.277 the plugin does not exist.
func (in interpreter) instructionFilesMode(ls []layer) filesMode {
	known, ge277 := versionAtLeast(in.opt.Version, "2.1.277")
	if known && !ge277 {
		return filesMode{mode: claudecode.ModeClaudeOrAgents}
	}
	_, ge285 := versionAtLeast(in.opt.Version, "2.1.285")
	for _, l := range ls {
		if l.project {
			continue
		}
		ref := []facts.SourceRef{{Source: l.s.Source, Key: "pluginConfigs", Decides: true}}
		if l.s.State == facts.StateUnknown {
			return filesMode{unknown: true, reason: l.s.Reason, refs: ref}
		}
		setting := l.s.Plugins.InstructionFiles
		candidates := []claudecode.InstructionMode{setting.Legacy}
		if !known || ge285 {
			candidates = append(candidates, setting.Current)
		}
		var set []string
		for _, c := range candidates {
			switch c.State {
			case facts.StateUnknown:
				return filesMode{unknown: true, reason: facts.ReasonUnsupported, refs: ref}
			case facts.StatePresent:
				set = append(set, c.Mode)
			case facts.StateNotFound:
			}
		}
		if len(set) == 2 && set[0] != set[1] {
			return filesMode{unknown: true, reason: facts.ReasonManagedTypeConflict, refs: ref}
		}
		if len(set) > 0 {
			return filesMode{mode: set[0], refs: ref}
		}
	}
	return filesMode{mode: claudecode.ModeClaudeOrAgents}
}

// claudeMdExcludes reports whether any settings layer sets claudeMdExcludes. The patterns are
// globs over absolute paths and are not evaluated: a file that one could match is unknown, never
// reported as not loaded (research C75).
func claudeMdExcludes(ls []layer) excludes {
	out := excludes{state: excludesNone}
	for _, l := range ls {
		ref := facts.SourceRef{Source: l.s.Source, Key: claudecode.ClaudeMdExcludesKey, Decides: true}
		switch {
		case l.s.State == facts.StateUnknown:
			return excludes{state: excludesUnknown, reason: l.s.Reason, refs: []facts.SourceRef{ref}}
		case l.s.ClaudeMdExcludes.State == facts.StateUnknown:
			return excludes{state: excludesUnknown, reason: facts.ReasonMalformed, refs: []facts.SourceRef{ref}}
		case l.s.ClaudeMdExcludes.State == facts.StatePresent && l.s.ClaudeMdExcludes.Count > 0:
			out.state, out.reason = excludesSet, facts.ReasonMayBeExcluded
			out.refs = append(out.refs, ref)
		}
	}
	return out
}

// isAgentsFile reports whether a memory file name is one of the two AGENTS.md locations.
func isAgentsFile(key string) bool {
	return key == claudecode.AgentsFile || key == claudecode.DotAgentsFile
}

// isClaudeMemoryName reports whether a name counts as a CLAUDE.md for the AGENTS.md condition: a
// CLAUDE.md, .claude/CLAUDE.md or CLAUDE.local.md (research C71).
func isClaudeMemoryName(key string) bool {
	return key == claudecode.MemoryFile || key == claudecode.DotMemoryFile || key == claudecode.LocalMemoryFile
}

// claudeMdFound looks for a file that makes Claude Code read CLAUDE.md files instead of AGENTS.md:
// in the project directory, in a parent up to the repository root, or in a folder above it. It
// returns whether one was found, and whether a place that could hold one could not be checked.
func claudeMdFound(p *claudecode.Project) (found, unknown bool, ref facts.SourceRef) {
	if p == nil {
		return false, false, facts.SourceRef{}
	}
	for _, inst := range p.Instructions {
		if inst.Kind != claudecode.InstructionMemory || inst.Origin != claudecode.OriginProject && inst.Origin != claudecode.OriginParent && inst.Origin != claudecode.OriginLocal {
			continue
		}
		switch {
		case inst.Location:
			unknown = true
		case isClaudeMemoryName(inst.Key):
			return true, false, facts.SourceRef{Source: inst.Source, Key: inst.Key, Decides: true}
		}
	}
	for _, e := range p.AboveRoot {
		if !isClaudeMemoryName(e.Name) {
			continue
		}
		switch e.State {
		case facts.StatePresent:
			return true, false, facts.SourceRef{Source: e.Source, Key: e.Name, Decides: true}
		case facts.StateUnknown:
			unknown = true
		case facts.StateNotFound:
		}
	}
	return false, unknown, facts.SourceRef{}
}

// agentsMD decides whether an AGENTS.md is read in the context. Below 2.1.277 it is not; from
// 2.1.277 to 2.1.280 some sessions cannot read it and the file alone does not tell which; from
// 2.1.281 it follows the instructionFiles setting, whose default is to read AGENTS.md only when
// no CLAUDE.md counts (research C71, C72). The conditions no file shows are stated as limits.
func (in interpreter) agentsMD(env *instructionEnv) decision {
	if env.agents != nil {
		return *env.agents
	}
	d := decision{phase: phaseStartup, evidence: facts.EvidenceConfigured}
	known277, ge277 := versionAtLeast(in.opt.Version, "2.1.277")
	_, ge281 := versionAtLeast(in.opt.Version, "2.1.281")
	switch {
	case !known277:
		d = d.unknown(facts.ReasonVersionUnknown, "agents-md-version")
	case !ge277:
		d.applies, d.because = appliesNo, "agents-md-version"
	case !ge281:
		d = d.unknown(facts.ReasonSessionDependent, "agents-md-session")
	case env.mode.unknown:
		d = d.unknown(env.mode.reason, "instruction-files")
		d.refs = env.mode.refs
	default:
		d.refs = env.mode.refs
		d.limits = []string{"A session after an upgrade from 2.1.276 or earlier, a --settings file, or a disabled built-in plugin can change whether AGENTS.md is read; none is visible from files."}
		if env.projectSets {
			d.limits = append(d.limits, "A project or local settings file sets the Project instructions option, which Claude Code ignores there.")
		}
		switch env.mode.mode {
		case claudecode.ModeManagedOnly, claudecode.ModeClaudeOnly:
			d.applies, d.because = appliesNo, "instruction-files-"+env.mode.mode
		case claudecode.ModeClaudeAndAgent:
			d.applies, d.because = appliesYes, "instruction-files-"+env.mode.mode
		default:
			found, unknown, ref := claudeMdFound(env.project)
			switch {
			case found && env.excludes.state != excludesNone:
				// The CLAUDE.md that decides may itself be excluded, and whether an excluded file
				// still counts is not documented.
				d.refs = append(d.refs, ref)
				d.refs = append(d.refs, env.excludes.refs...)
				d = d.unknown(env.excludes.reason, env.excludes.because())
			case found:
				d.applies, d.because = appliesNo, "claude-md-present"
				d.refs = append(d.refs, ref)
			case unknown:
				d = d.unknown(facts.ReasonUnreadable, "claude-md-unchecked")
			default:
				d.applies, d.because = appliesYes, "no-claude-md"
			}
		}
	}
	env.agents = &d
	return d
}

// decide works out the load phase and applicability of one instruction file in a context.
func (in interpreter) decide(env *instructionEnv, inst claudecode.Instruction) decision {
	d := decision{phase: phaseStartup, applies: appliesYes, evidence: facts.EvidenceConfigured}
	if inst.Location {
		d.phase = phaseUnknown
		if inst.Reason == facts.ReasonGitfileMainCheckout {
			return d.unknown(inst.Reason, "main-checkout-read-through")
		}
		return d.unknown(inst.Reason, "location-unlisted")
	}
	if inst.State != facts.StatePresent && inst.Kind != claudecode.InstructionMemory {
		// A file that was not read may hold a block that changes whether it loads.
		d.phase = phaseUnknown
		return d.unknown(inst.Reason, "unreadable")
	}
	switch inst.Kind {
	case claudecode.InstructionMemory:
		d = in.decideMemory(env, inst, d)
	case claudecode.InstructionRule:
		d = in.decideRule(env, inst, d)
	default:
		d = in.decideComponent(env, inst, d)
	}
	return d
}

// notLoadedByMode applies the managed-only value: only the managed CLAUDE.md is read at launch.
func notLoadedByMode(env *instructionEnv) (bool, facts.Reason) {
	if env.mode.unknown {
		return true, env.mode.reason
	}
	return env.mode.mode == claudecode.ModeManagedOnly, ""
}

func (in interpreter) decideMemory(env *instructionEnv, inst claudecode.Instruction, d decision) decision {
	if inst.Origin == originAboveRoot && inst.State != facts.StatePresent {
		// The name could not be checked, so whether the file is there is not known.
		d.phase = phaseUnknown
		return d.unknown(inst.Reason, "above-root-unchecked")
	}
	switch {
	case inst.Origin == claudecode.OriginManaged || inst.Origin == claudecode.OriginManagedInline:
		if inst.OverLaunchLimit {
			return d.unknown(facts.ReasonLaunchLimit, "over-launch-limit")
		}
		return d
	case inst.Imported && inst.ImportHop > maxLoadedImportHops:
		d.applies, d.because = appliesNo, "four-hop-limit"
		return d
	case isAgentsFile(inst.Key) && !inst.Imported:
		d = in.agentsMD(env)
	default:
		if skip, reason := notLoadedByMode(env); skip {
			if env.mode.unknown {
				d.refs = env.mode.refs
				return d.unknown(reason, "instruction-files")
			}
			d.applies, d.because, d.refs = appliesNo, "instruction-files-"+env.mode.mode, env.mode.refs
			return d
		}
	}
	if d.applies == appliesYes {
		d = in.limitedByExcludes(env, inst, d)
	}
	return d
}

// limitedByExcludes makes an otherwise applying file unknown when claudeMdExcludes could match it
// or the file is over the size Claude Code loads at launch.
func (in interpreter) limitedByExcludes(env *instructionEnv, inst claudecode.Instruction, d decision) decision {
	switch {
	case env.excludes.state != excludesNone:
		d.refs = append(d.refs, env.excludes.refs...)
		return d.unknown(env.excludes.reason, env.excludes.because())
	case inst.OverLaunchLimit && inst.Kind == claudecode.InstructionMemory:
		return d.unknown(facts.ReasonLaunchLimit, "over-launch-limit")
	}
	return d
}

func (in interpreter) decideRule(env *instructionEnv, inst claudecode.Instruction, d decision) decision {
	fm := inst.Frontmatter
	switch {
	case fm.State == facts.StateUnknown && fm.Reason == facts.ReasonFrontmatterRejected:
		d.phase = phaseUnknown
		return d.unknown(fm.Reason, "frontmatter-rejected")
	case fm.State == facts.StateUnknown:
		// A rule whose YAML does not parse loads as if it had no paths (research C76).
		d.evidence = facts.EvidenceInferred
	case fm.Paths > 0:
		d.phase = phaseOnDemand
	}
	if inst.Origin == claudecode.OriginParent {
		return d.unknown(facts.ReasonNoDocumentedBasis, "parent-rules")
	}
	if d.phase == phaseStartup {
		if skip, reason := notLoadedByMode(env); skip {
			if env.mode.unknown {
				d.refs = env.mode.refs
				return d.unknown(reason, "instruction-files")
			}
			d.applies, d.because, d.refs = appliesNo, "instruction-files-"+env.mode.mode, env.mode.refs
			return d
		}
	} else {
		d.applies, d.because = appliesConditional, "path-scoped"
	}
	if env.excludes.state != excludesNone {
		d.refs = append(d.refs, env.excludes.refs...)
		return d.unknown(env.excludes.reason, env.excludes.because())
	}
	if d.phase == phaseStartup {
		d.because = ""
	}
	return d
}

// decideComponent covers skills, agents and commands: they load when invoked, so they apply only
// conditionally. A skill whose folder or name Claude Code refuses does not load outside a plugin.
func (in interpreter) decideComponent(env *instructionEnv, inst claudecode.Instruction, d decision) decision {
	d.phase, d.applies, d.because = phaseInvocation, appliesConditional, "invoked"
	fm := inst.Frontmatter
	plugin := inst.Origin == claudecode.OriginPlugin
	if fm.State == facts.StateUnknown && fm.Reason == facts.ReasonFrontmatterRejected {
		d.phase = phaseUnknown
		return d.unknown(fm.Reason, "frontmatter-rejected")
	}
	switch inst.Kind {
	case claudecode.InstructionSkill:
		if !plugin {
			switch {
			case inst.NameUndecodable:
				return d.unknown(facts.ReasonInvalidEncoding, "name-undecodable")
			case inst.NameRefused || fm.NameRefused:
				d.applies, d.because, d.reason = appliesNo, "name-refused", facts.ReasonNameRefused
				return d
			}
		}
		if fm.State == facts.StateUnknown {
			// A skill whose YAML does not parse still loads, with no fields (research C77).
			d.evidence = facts.EvidenceInferred
		}
	case claudecode.InstructionAgent:
		d = decideAgent(inst, d, plugin)
	case claudecode.InstructionCommand:
		if fm.State == facts.StateUnknown {
			d.evidence = facts.EvidenceInferred
		}
		if inst.Origin == claudecode.OriginParent {
			return d.unknown(facts.ReasonNoDocumentedBasis, "parent-commands")
		}
	}
	if d.applies != appliesConditional {
		return d
	}
	switch {
	case inst.Origin == claudecode.OriginSynced:
		return d.unknown(facts.ReasonAccountDependent, "synced")
	case !plugin && inst.Origin != claudecode.OriginManaged && env.strict.instructions[inst.Kind]:
		d.refs = append(d.refs, env.strict.refs...)
		return d.unknown(facts.ReasonPluginPolicyUnproven, "strict-customisation")
	}
	return d
}

// decideAgent applies how Claude Code treats a subagent file whose block is missing or broken:
// outside a plugin it is skipped, inside one it loads under its file name (research C79, C80).
func decideAgent(inst claudecode.Instruction, d decision, plugin bool) decision {
	fm := inst.Frontmatter
	if plugin {
		if fm.State == facts.StateUnknown {
			d.evidence = facts.EvidenceInferred
		}
		return d
	}
	if fm.State == facts.StateNotFound || fm.State == facts.StateUnknown || fm.Name == "" || !fm.HasDescription {
		d.applies, d.because, d.reason = appliesNo, "agent-skipped", facts.ReasonAgentSkipped
		if fm.State == facts.StateUnknown {
			d.evidence = facts.EvidenceInferred
		}
	}
	return d
}

// overlayPlugin applies a plugin's own applicability to one of its instruction files.
func overlayPlugin(d decision, st pluginState) decision {
	d.refs = append(d.refs, st.refs...)
	switch {
	case st.applies == appliesNo:
		d.applies, d.because, d.reason = appliesNo, "plugin-disabled", ""
	case st.applies == appliesUnknown && d.applies != appliesNo:
		d = d.unknown(st.reason, "plugin-unknown")
	}
	return d
}

// instructionFacts builds the instruction file facts of one context: the managed files and the
// managed claudeMd text, the user's, the project's and its parents', the names found above the
// repository root, and each plugin's. They are session independent, so they are built once, for the
// interactive session.
func (in interpreter) instructionFacts(ctx facts.Context, h claudecode.Home, p *claudecode.Project, ls []layer, plug pluginResult) []facts.Fact {
	env := in.newInstructionEnv(ls, p)
	var out []facts.Fact
	decided := map[string]decision{}
	add := func(list []claudecode.Instruction, st *pluginState) {
		for _, inst := range list {
			d := in.decide(env, inst)
			if by, ok := decided[inst.ImportedBy]; ok && inst.Imported && by.applies != appliesYes && d.applies == appliesYes {
				// A file is imported only if the file that imports it is loaded.
				d.because = "importer-not-loaded"
				if by.applies == appliesNo {
					d.applies = appliesNo
				} else {
					d = d.unknown(by.reason, "importer-not-loaded")
				}
			}
			if inst.Imported && inst.ImportExternal && d.applies == appliesYes && importApproval(h, p, inst) != approvalYes {
				d = d.unknown(facts.ReasonApprovalRequired, "approval-required")
			}
			if st != nil {
				d = overlayPlugin(d, *st)
			}
			decided[inst.Source] = d
			out = append(out, in.instructionFact(ctx, inst, d, st))
			if hidden, ok := in.hiddenFact(ctx, inst, st); ok {
				out = append(out, hidden)
			}
			out = append(out, in.importFacts(ctx, h, p, inst, d)...)
			if tools, ok := in.toolsFact(ctx, inst, d, st, ls); ok {
				out = append(out, tools)
			}
			if shell, ok := in.shellFact(ctx, inst, d, st, ls); ok {
				out = append(out, shell)
			}
		}
	}
	add(h.Managed.Instructions, nil)
	for _, l := range ls {
		if l.managed && l.s.ClaudeMd.Kind != "" {
			add([]claudecode.Instruction{l.s.ClaudeMd}, nil)
			break
		}
	}
	add(h.Instructions, nil)
	if p != nil {
		add(p.Instructions, nil)
		for _, e := range p.AboveRoot {
			inst := claudecode.Instruction{
				Kind: claudecode.InstructionMemory, Origin: originAboveRoot, Path: e.Dir + "/" + e.Name,
				Source: e.Source, Key: e.Name, State: e.State, Reason: e.Reason,
			}
			out = append(out, in.instructionFact(ctx, inst, in.decide(env, inst), nil))
		}
	}
	for i := range plug.states {
		add(plug.states[i].rec.Instructions, &plug.states[i])
	}
	return out
}

// instructionFact turns an instruction file and its decision into a fact. It carries locations and
// counts, never text (spec FR-3C08).
func (in interpreter) instructionFact(ctx facts.Context, inst claudecode.Instruction, d decision, st *pluginState) facts.Fact {
	attrs := map[string]any{
		"kind": inst.Kind, "origin": inst.Origin, "path": inst.Path, "phase": d.phase, "applies": d.applies,
		"because": d.because, "read": string(inst.State), "alias": inst.Alias, "location": inst.Location,
		"overLaunchLimit": inst.OverLaunchLimit, "frontmatter": string(inst.Frontmatter.State),
		"sourceId": inst.Source, "imported": inst.Imported, "importHop": inst.ImportHop,
	}
	id, haveID := in.identityFor(inst.Identity)
	setIdentity(attrs, id, haveID)
	if tools := inst.Frontmatter.AllowedTools; tools.State == facts.StatePresent && len(tools.Items) > 0 {
		attrs["allowedTools"] = toolList(tools.Items)
	}
	if len(inst.Frontmatter.Ignored) > 0 {
		attrs["ignoredFields"] = strings.Join(inst.Frontmatter.Ignored, ", ")
	}
	if d.reason != "" {
		attrs["reason"] = string(d.reason)
	}
	if inst.Reason != "" {
		attrs["readReason"] = string(inst.Reason)
	}
	if inst.Frontmatter.Reason != "" {
		attrs["frontmatterReason"] = string(inst.Frontmatter.Reason)
	}
	refs := slices.Clone(d.refs)
	if inst.Source != "" {
		refs = append([]facts.SourceRef{{Source: inst.Source, Key: inst.Key, Decides: true}}, refs...)
	}
	subject := inst.Origin + ":" + inst.Source + ":" + path.Base(inst.Key)
	if inst.Origin == claudecode.OriginManagedInline {
		subject = "managed-inline:" + inst.Source
	}
	limits := slices.Clone(d.limits)
	if unseen(id, haveID) {
		limits = append([]string{limitContentUnseen}, limits...)
	}
	f := facts.NewFact(facts.KindInstruction, ctx.ID, subject, attrs, in.evidence(d.evidence, refs, limits))
	f = stampPlugin(ctx, f, st)
	in.keepIdentity(f, id, haveID)
	return f
}

// Values of the hidden attribute: whether a file holds a character in the FR-3C09 set.
const (
	hiddenYes     = "yes"
	hiddenNo      = "no"
	hiddenUnknown = "unknown"
)

// hiddenFact is the hidden-character result of one file. It describes the findings of the scan as
// escaped code points with their positions and exact counts, never the text (spec FR-3C09,
// FR-3C10). A file that could not be read, or holds only joiners and marks whose use is not
// recognised, or invalid UTF-8, is unknown. A file that is another name for one already listed,
// a name found above the repository root, and a folder that could not be listed carry no result:
// the first is reported once, and the others were not scanned.
func (in interpreter) hiddenFact(ctx facts.Context, inst claudecode.Instruction, st *pluginState) (facts.Fact, bool) {
	if inst.Alias || inst.Location || inst.Origin == originAboveRoot {
		return facts.Fact{}, false
	}
	attrs := map[string]any{"kind": inst.Kind, "origin": inst.Origin, "path": inst.Path}
	state := facts.EvidenceConfigured
	if inst.State != facts.StatePresent {
		attrs["hidden"], attrs["reason"] = hiddenUnknown, string(inst.Reason)
		state = facts.EvidenceUnknown
	} else {
		definite, unknown := 0, 0
		classes := make([]any, 0, len(inst.Classes))
		invalid := false
		for _, c := range inst.Classes {
			if c.Definite {
				definite += c.N
			} else {
				unknown += c.N
			}
			invalid = invalid || c.Class == claudecode.ClassInvalidEncoding
			classes = append(classes, map[string]any{"class": c.Class, "definite": c.Definite, "count": c.N})
		}
		attrs["hidden"] = hiddenNo
		switch {
		case definite > 0:
			attrs["hidden"] = hiddenYes
		case unknown > 0:
			attrs["hidden"] = hiddenUnknown
			attrs["reason"] = string(facts.ReasonContextUnrecognised)
			if invalid {
				attrs["reason"] = string(facts.ReasonInvalidEncoding)
			}
			state = facts.EvidenceUnknown
		}
		occurrences := make([]any, 0, len(inst.Occurrences))
		places := make([]string, 0, len(inst.Occurrences))
		for _, o := range inst.Occurrences {
			name := codePointName(o)
			occurrences = append(occurrences, map[string]any{"codePoint": name, "class": o.Class, "line": o.Line, "column": o.Column, "definite": o.Definite})
			place := name + " at " + strconv.Itoa(o.Line) + ":" + strconv.Itoa(o.Column)
			if !o.Definite {
				place += " (use not recognised)"
			}
			places = append(places, place)
		}
		locations := strings.Join(places, ", ")
		if more := definite + unknown - len(inst.Occurrences); more > 0 {
			locations += " and " + strconv.Itoa(more) + " more"
		}
		attrs["definiteCount"], attrs["unknownCount"] = definite, unknown
		attrs["occurrences"], attrs["classes"], attrs["locations"] = occurrences, classes, locations
	}
	refs := []facts.SourceRef{{Source: inst.Source, Key: inst.Key, Decides: true}}
	subject := "hidden:" + inst.Origin + ":" + inst.Source
	f := facts.NewFact(facts.KindInstructionHidden, ctx.ID, subject, attrs, in.evidence(state, refs, nil))
	f = stampPlugin(ctx, f, st)
	return f, true
}

// codePointName writes a code point the way the report prints it: U+ and at least four hex digits.
func codePointName(o claudecode.Occurrence) string {
	if o.Class == claudecode.ClassInvalidEncoding {
		return "invalid UTF-8"
	}
	return fmt.Sprintf("U+%04X", o.CodePoint)
}

// Values of an import's approval attribute: whether the user approved imports of files outside the
// project, from the project's state flag. It is shown beside the containment result and never
// decides what Abri opens.
const (
	approvalYes           = "yes"
	approvalNo            = "no"
	approvalUnknown       = "unknown"
	approvalNotApplicable = "not-applicable"
)

// importApproval reads the approval of external imports for a project-level memory file. An absent
// flag is not approved. The flag is per project and per configuration home.
func importApproval(h claudecode.Home, p *claudecode.Project, inst claudecode.Instruction) string {
	if p == nil || inst.Origin != claudecode.OriginProject && inst.Origin != claudecode.OriginParent && inst.Origin != claudecode.OriginLocal {
		return approvalNotApplicable
	}
	state := h.State.MCPProjects[p.Path]
	switch {
	case state.State == facts.StateUnknown || state.State == "":
		return approvalUnknown
	case state.ExternalIncludes.State == facts.StateUnknown:
		return approvalUnknown
	case state.ExternalIncludes.State == facts.StatePresent && state.ExternalIncludes.Bool:
		return approvalYes
	}
	return approvalNo
}

// importFacts describes the imports found in a memory file and in the files it imports: where each
// leads, whether the project's approval is on record beside it, and whether Claude Code loads it. A
// target beyond four hops is inspected but not loaded; an external target is never opened by Abri,
// approved or not (spec FR-3C07). An AGENTS.md read through the setting loads an external import
// only if it was already approved (research C72).
func (in interpreter) importFacts(ctx facts.Context, h claudecode.Home, p *claudecode.Project, inst claudecode.Instruction, d decision) []facts.Fact {
	var out []facts.Fact
	approval := importApproval(h, p, inst)
	for _, im := range inst.Imports {
		attrs := map[string]any{
			"importer": inst.Path, "importerSource": inst.Source, "from": im.From, "ordinal": im.Ordinal, "hop": im.Hop,
			"status": im.Status, "path": im.Path, "external": im.External, "approval": approvalNotApplicable,
		}
		if im.External {
			attrs["approval"] = approval
		}
		if im.Reason != "" {
			attrs["reason"] = string(im.Reason)
		}
		loads, because := d.applies, ""
		switch {
		case d.applies != appliesYes:
			// Nothing is imported by a file that is not loaded, or not known to be.
			because = "importer-not-loaded"
		case im.Hop > maxLoadedImportHops:
			loads, because = appliesNo, "four-hop-limit"
		case im.External && approval == approvalUnknown:
			loads, because = appliesUnknown, "approval-required"
		case im.External && approval != approvalYes && isAgentsFile(inst.Key):
			loads, because = appliesNo, "agents-md-unapproved"
		case im.External && approval != approvalYes:
			loads, because = appliesUnknown, "approval-required"
		case im.Status != claudecode.ImportInside && im.Status != claudecode.ImportOutside:
			loads = appliesUnknown
		}
		attrs["loads"], attrs["loadsBecause"] = loads, because
		subject := "import:" + inst.Source + ":" + im.From + ":" + strconv.Itoa(im.Ordinal) + ":" + strconv.Itoa(im.Hop)
		state := facts.EvidenceConfigured
		if loads == appliesUnknown {
			state = facts.EvidenceUnknown
		}
		refs := []facts.SourceRef{{Source: inst.Source, Key: inst.Key, Decides: true}}
		out = append(out, facts.NewFact(facts.KindInstructionImport, ctx.ID, subject, attrs, in.evidence(state, refs, []string{"An import is followed only inside the roots Abri reads; outside them its target is never opened."})))
	}
	return out
}

// stampPlugin records the plugin a component fact came from and gives the fact a subject and
// identity of its own, so records that share an installation keep distinct facts. A nil state is
// not a plugin component and leaves the fact as it was.
func stampPlugin(ctx facts.Context, f facts.Fact, st *pluginState) facts.Fact {
	if st == nil {
		return f
	}
	f.Attrs["plugin"], f.Attrs["pluginName"], f.Attrs["pluginScope"] = st.rec.ID, st.rec.Name, st.rec.Scope
	f.Subject = "plugin:" + strconv.Itoa(st.rec.Position) + ":" + f.Subject
	f.ID = facts.ShortID(f.Kind, ctx.ID, f.Subject)
	return f
}

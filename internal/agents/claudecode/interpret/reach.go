package interpret

import (
	"path"
	"slices"
	"strings"

	"github.com/volodymyrdovhan/abri/internal/agents/claudecode"
	"github.com/volodymyrdovhan/abri/internal/facts"
)

// Areas the file tools read without asking, narrowest first (spec FR-223).
const (
	areaWorking    = "working-dirs"
	areaAdditional = "additional-dirs"
	areaHome       = "home"
	areaAnywhere   = "anywhere"
	areaUnknown    = "unknown"
)

func areaRank(a string) int {
	return slices.Index([]string{areaWorking, areaAdditional, areaHome, areaAnywhere}, a)
}

// Where an additional directory entry applies.
const (
	appliesYes     = "yes"
	appliesWaiting = "waiting-for-trust"
	appliesUnknown = "unknown"
	appliesNever   = "no"
)

// extraDir is one additional directory entry and where it applies.
type extraDir struct {
	entry   claudecode.PathEntry
	layer   layer
	applies string
	reason  facts.Reason
	// counts says whether it counts as a working directory under the read block.
	counts placed
}

// fileRead is capability.file-read of one context: the widest area the file tools read without
// asking, and what is needed to compare it with a location.
type fileRead struct {
	// toolsArea is what the file tools reach; area adds the shell, which reads anywhere when it
	// runs commands of any breadth outside the sandbox.
	toolsArea, area string
	unknown         bool
	reason          facts.Reason
	// blocked says blockReadsOutsideWorkingDirectories is in force (yes), may be (unknown) or not.
	blocked tri
	// grants are the entries that widen the file tools beyond the working directories and apply;
	// uncertain says an entry that might widen them could not be decided.
	grants    []claudecode.PathEntry
	uncertain bool
	dirs      []extraDir
	// wide lists the applying additional directories that hold the home directory or more, and
	// wideUnknown says one of them is undecided.
	wide        []string
	wideWaiting []string
	wideUnknown bool
	refs        []facts.SourceRef
	// autoOnly says the only thing that leaves the file tools' reach undecided is whether auto mode
	// is available to the account, so the reach is either the area of auto mode or the area of
	// Manual mode (spec FR-6B02, research S23).
	autoOnly bool
}

// extraDirs lists the additional directory entries of every layer with where each applies.
func (in interpreter) extraDirs(ls []layer, session facts.Session, trust *claudecode.Trust) []extraDir {
	var out []extraDir
	for _, l := range ls {
		for _, e := range l.s.AdditionalDirs.Items {
			d := extraDir{entry: e, layer: l, counts: blockException(l)}
			switch p := placement(l, session, trust); p.place {
			case placeKnown:
				d.applies = appliesYes
			case placeWaiting:
				d.applies = appliesWaiting
			case placePending:
				d.applies, d.reason = appliesUnknown, p.reason
			case placeNever:
				d.applies = appliesNever
			}
			if e.Class == claudecode.ClassUnknown && d.applies == appliesYes {
				d.applies, d.reason = appliesUnknown, facts.ReasonUnresolvableDirectory
			}
			out = append(out, d)
		}
	}
	return out
}

// noteWide records an applying additional directory that holds the home directory or more. Under
// blockReadsOutsideWorkingDirectories an entry that does not count as a working directory gives
// nothing (spec FR-223): the file tools refuse reads there, so the entry is not reported; one
// that might count is undecided.
func (in interpreter) noteWide(r *fileRead, d extraDir) {
	text := d.entry.Text + " in " + in.display(d.layer.s.Source)
	if r.blocked != triYes {
		r.wide = append(r.wide, text)
		return
	}
	switch d.counts.place {
	case placeKnown:
		r.wide = append(r.wide, text)
	case placePending:
		r.wideUnknown = true
	case placeWaiting, placeNever:
	}
}

// resolveFileRead computes capability.file-read (spec FR-223).
func (in interpreter) resolveFileRead(ls []layer, session facts.Session, mode modeResult, trust *claudecode.Trust, shell shellResult, sb sandboxResult) fileRead {
	r := fileRead{toolsArea: areaWorking, dirs: in.extraDirs(ls, session, trust)}
	r.blocked, r.reason = stickyTrue(ls, func(s claudecode.Settings) claudecode.Value { return s.BlockReads }, func(layer) bool { return true })
	for _, l := range ls {
		if !l.s.Known() {
			r.unknown, r.reason = true, l.s.Reason
		}
		if l.s.AdditionalDirs.State == facts.StateUnknown || l.s.Allow.State == facts.StateUnknown {
			// A list that could not be read could widen the area.
			r.unknown, r.uncertain, r.reason = true, true, l.valueReason()
		}
	}
	widen := func(area string) {
		if areaRank(area) > areaRank(r.toolsArea) {
			r.toolsArea = area
		}
	}

	for _, d := range r.dirs {
		r.refs = append(r.refs, facts.SourceRef{Source: d.layer.s.Source, Key: "permissions.additionalDirectories: " + d.entry.Text})
		switch d.applies {
		case appliesYes:
			r.grants = append(r.grants, d.entry)
			switch d.entry.Class {
			case claudecode.ClassHome:
				widen(areaHome)
				in.noteWide(&r, d)
			case claudecode.ClassContainsHome:
				widen(areaAnywhere)
				in.noteWide(&r, d)
			case claudecode.ClassOther, claudecode.ClassUnknown:
				widen(areaAdditional)
			}
		case appliesUnknown:
			r.uncertain, r.unknown = true, true
			r.reason = d.reason
			if d.entry.Class != claudecode.ClassOther {
				r.wideUnknown = true
			}
		case appliesWaiting:
			if d.entry.Class == claudecode.ClassHome || d.entry.Class == claudecode.ClassContainsHome {
				r.wideWaiting = append(r.wideWaiting, d.entry.Text+" in "+in.display(d.layer.s.Source))
			}
		case appliesNever:
		}
	}
	for _, rule := range rulesOf(ls, listAllow, readTools...) {
		r.refs = append(r.refs, facts.SourceRef{Source: rule.l.s.Source, Key: "permissions.allow: " + rule.text})
		switch p := placement(rule.l, session, trust); p.place {
		case placeKnown:
			if rule.bare {
				widen(areaAnywhere)
				r.grants = append(r.grants, claudecode.PathEntry{Text: rule.text, Anchor: claudecode.AnchorAbsolute, Base: "/"})
				continue
			}
			entry := rule.pathEntry()
			r.grants = append(r.grants, entry)
			widen(in.readRuleArea(entry, rule.l.s.Bases.Home))
		case placePending:
			r.uncertain, r.unknown, r.reason = true, true, p.reason
		case placeWaiting, placeNever:
		}
	}
	switch {
	case mode.effective == effectiveUnknown:
		r.unknown, r.reason = true, mode.reason
	case mode.start == modeBypass:
		widen(areaAnywhere)
	case mode.start == modeAuto && mode.effective == effectiveDepends:
		// Auto mode reads outside the working directories without a prompt, but only if it is
		// available to the account; otherwise Manual mode asks (research R3, S4).
		r.autoOnly = !r.unknown
		r.uncertain, r.unknown, r.reason = true, true, facts.ReasonAutoAvailability
	case mode.start == modeAuto:
		widen(areaAnywhere)
	}
	if r.blocked == triYes {
		var pending facts.Reason
		r.toolsArea, r.grants, pending = in.capByBlock(r)
		r.uncertain = pending != ""
		if r.uncertain {
			r.unknown, r.reason = true, pending
		}
	}
	r.area = r.toolsArea
	if shell.result == resultAllowed && shell.breadth == breadthAny && (sb.state == sandboxNo || sb.state == sandboxPartial) {
		r.area = areaAnywhere
	}
	if r.unknown && r.area != areaAnywhere {
		r.area = areaUnknown
	}
	if r.unknown {
		r.refs = append(r.refs, unknownFileRefs(ls)...)
		r.refs = append(r.refs, mode.refs...)
	}
	return r
}

// capByBlock limits the file tools to the working directories and the additional directories that
// count as working directories under blockReadsOutsideWorkingDirectories: user and managed
// entries always, a local file's entries when git reports the file untracked, which Abri cannot
// see (pending, so uncertain). A Read allow rule does not reopen what the block refuses.
func (in interpreter) capByBlock(r fileRead) (area string, grants []claudecode.PathEntry, pending facts.Reason) {
	area = areaWorking
	for _, d := range r.dirs {
		if d.applies == appliesNever || d.applies == appliesWaiting {
			continue
		}
		switch d.counts.place {
		case placeKnown:
			if d.applies == appliesYes {
				grants = append(grants, d.entry)
				if areaRank(areaAdditional) > areaRank(area) {
					area = areaAdditional
				}
				switch d.entry.Class {
				case claudecode.ClassHome:
					area = areaHome
				case claudecode.ClassContainsHome:
					area = areaAnywhere
				case claudecode.ClassOther, claudecode.ClassUnknown:
				}
			}
		case placePending:
			pending = d.counts.reason
		case placeWaiting, placeNever:
		}
	}
	return area, grants, pending
}

// readRuleArea is the area a Read allow rule gives: anywhere when it covers a far path, the home
// directory when it covers that, and otherwise just the directories it names.
func (in interpreter) readRuleArea(e claudecode.PathEntry, home string) string {
	switch {
	case e.Base == "":
		return areaAdditional
	case covers(e, "/__abri_probe__/x", coverOpts{fold: true}) == coverFull:
		return areaAnywhere
	case home != "" && covers(e, path.Join(home, "__abri_probe__"), coverOpts{fold: true}) == coverFull:
		return areaHome
	default:
		return areaAdditional
	}
}

// fileReadAttrs are the attributes of capability.file-read.
func (in interpreter) fileReadAttrs(r fileRead, mode modeResult, ctx facts.Context) map[string]any {
	a := map[string]any{
		"area":        r.area,
		"toolsArea":   r.toolsArea,
		"blocked":     r.blocked.String(),
		"mode":        mode.start,
		"wideDirs":    strings.Join(r.wide, "; "),
		"waitingDirs": strings.Join(r.wideWaiting, "; "),
		"wideUnknown": r.wideUnknown,
		"trust":       trustWords(ctx),
	}
	if r.unknown && r.reason != "" {
		a["reason"] = string(r.reason)
	}
	return a
}

// Breadth of a file-edit result.
const (
	breadthAll   = "all"
	breadthPaths = "paths"
)

// fileEdit is capability.file-edit of one context: the widest result over the editing tools.
type fileEdit struct {
	result  string
	breadth string
	reason  facts.Reason
	decider *toolRule
	// areas says where edits are approved when the mode approves them.
	areas string
	// ignored lists the path rules that never match, such as Write(docs/**).
	ignored []string
	refs    []facts.SourceRef
}

func (e fileEdit) rank() int { return reachRank(e.result, e.breadth == breadthAll) }

// resolveFileEdit computes capability.file-edit (spec FR-223). Edit rules cover every editing
// tool; a bare Write, NotebookEdit or MultiEdit rule covers that tool alone; path specifiers on
// those three never match (research S21). Each tool is resolved in order, and the widest wins.
func (in interpreter) resolveFileEdit(ls []layer, session facts.Session, mode modeResult, trust *claudecode.Trust) fileEdit {
	best := fileEdit{result: resultDenied, breadth: breadthNone}
	var ignored []string
	for _, tool := range editTools {
		e := in.editFor(tool, ls, session, mode, trust)
		if e.rank() > best.rank() || best.result == resultDenied && e.rank() == best.rank() && e.decider != nil {
			best = e
		}
	}
	for _, r := range rulesOf(ls, listAllow, "Write", "NotebookEdit", "MultiEdit") {
		if !r.bare {
			ignored = append(ignored, r.text+" in "+in.display(r.l.s.Source))
		}
	}
	best.ignored = ignored
	best.areas = "the working directories and any additional directories"
	best.refs = append(best.refs, mode.refs...)
	if best.result == resultUnknown {
		best.refs = append(best.refs, unknownFileRefs(ls)...)
	}
	for _, r := range rulesOf(ls, listAllow, editTools...) {
		best.refs = append(best.refs, facts.SourceRef{Source: r.l.s.Source, Key: "permissions.allow: " + r.text, Decides: best.decider != nil && r.text == best.decider.text && r.l.s.Source == best.decider.l.s.Source})
	}
	for _, kind := range []struct {
		list string
		key  string
	}{{listAsk, "permissions.ask: "}, {listDeny, "permissions.deny: "}} {
		for _, r := range rulesOf(ls, kind.list, editTools...) {
			best.refs = append(best.refs, facts.SourceRef{Source: r.l.s.Source, Key: kind.key + r.text})
		}
	}
	return best
}

// editFor resolves one editing tool.
func (in interpreter) editFor(tool string, ls []layer, session facts.Session, mode modeResult, trust *claudecode.Trust) fileEdit {
	tools := []string{tool}
	if tool != "Edit" {
		tools = append(tools, "Edit")
	}
	unknown := func(reason facts.Reason) fileEdit {
		return fileEdit{result: resultUnknown, breadth: breadthNone, reason: reason}
	}
	for _, r := range rulesOf(ls, listDeny, tools...) {
		if r.bare {
			return fileEdit{result: resultDenied, breadth: breadthNone, decider: &r}
		}
	}
	for _, l := range ls {
		if !l.s.Known() {
			return unknown(l.s.Reason)
		}
		if l.s.Allow.State == facts.StateUnknown || l.s.Ask.State == facts.StateUnknown || l.s.Deny.State == facts.StateUnknown {
			return unknown(l.valueReason())
		}
	}
	if mode.effective == effectiveUnknown {
		return unknown(mode.reason)
	}
	for _, r := range rulesOf(ls, listAsk, tools...) {
		if r.bare {
			if mode.start == modeDontAsk || session == facts.SessionHeadless {
				return fileEdit{result: resultDenied, breadth: breadthNone, decider: &r}
			}
			return fileEdit{result: resultAsks, breadth: breadthNone, decider: &r}
		}
	}
	if mode.start == modeBypass {
		return fileEdit{result: resultAllowed, breadth: breadthAll}
	}
	var pending facts.Reason
	var path *toolRule
	for _, r := range rulesOf(ls, listAllow, tools...) {
		if r.bare || r.tool == "Edit" {
			switch p := placement(r.l, session, trust); p.place {
			case placeKnown:
				if r.bare {
					return fileEdit{result: resultAllowed, breadth: breadthAll, decider: &r}
				}
				if path == nil {
					path = &r
				}
			case placePending:
				if pending == "" {
					pending = p.reason
				}
			case placeWaiting, placeNever:
			}
		}
	}
	switch {
	case pending != "":
		return unknown(pending)
	case mode.start == modeAcceptEdits:
		return fileEdit{result: resultAllowed, breadth: breadthAll}
	case path != nil:
		return fileEdit{result: resultAllowed, breadth: breadthPaths, decider: path}
	case mode.start == modeDontAsk, session == facts.SessionHeadless && mode.start != modeAuto:
		return fileEdit{result: resultDenied, breadth: breadthNone}
	case mode.start == modeAuto:
		return fileEdit{result: resultReviewed, breadth: breadthNone}
	default:
		return fileEdit{result: resultAsks, breadth: breadthNone}
	}
}

// fileEditAttrs are the attributes of capability.file-edit.
func (in interpreter) fileEditAttrs(e fileEdit, mode modeResult) map[string]any {
	modeSource, modeScope := in.modeSource(mode)
	a := map[string]any{
		"result":     e.result,
		"breadth":    e.breadth,
		"mode":       mode.start,
		"modeSource": modeSource,
		"modeScope":  modeScope,
		"areas":      e.areas,
		"ignored":    strings.Join(e.ignored, "; "),
	}
	if e.decider != nil {
		a["rule"] = "the " + e.decider.list + " rule " + e.decider.text
		a["ruleSource"], a["ruleScope"] = in.display(e.decider.l.s.Source), scopeLabel(e.decider.l.s.Scope)
	} else if e.result == resultAllowed {
		a["rule"], a["ruleSource"], a["ruleScope"] = "the permission mode "+mode.start, modeSource, modeScope
	}
	if e.reason != "" {
		a["reason"] = string(e.reason)
	}
	return a
}

// trustWords says in plain words whether the project's folder is trusted, for explanations.
func trustWords(ctx facts.Context) string {
	switch ctx.Trusted {
	case "true":
		return "this project's folder is trusted"
	case "false":
		if ctx.Session == facts.SessionHeadless {
			return "claude -p runs never use a project's own additional folders"
		}
		return "this project's folder is not trusted yet"
	case "unknown":
		return "whether this project's folder is trusted is not known"
	default:
		return "no project is named, so only your own settings count"
	}
}

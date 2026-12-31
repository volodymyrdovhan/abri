package interpret

import (
	"slices"

	"github.com/volodymyrdovhan/abri/internal/agents/claudecode"
	"github.com/volodymyrdovhan/abri/internal/facts"
)

// Update modes of an install (spec FR-211).
const (
	updateAutomatic = "automatic"
	updateDisabled  = "disabled"
	updateUnknown   = "unknown"
)

// Limitations of the version and update facts.
const (
	limitLayout      = "Abri maps the native, Homebrew cask and npm install layouts only, so the version of any other launcher is not read."
	limitNoLauncher  = "No claude program was found on the search path."
	limitUnparseable = "The version the install names is not a version number."
	limitUpdateScope = "Only the managed and user settings count toward the update mode; a project's settings and variables set outside settings files do not."
)

// versionLimits are the statements that go with each cause of an unknown version.
var versionLimits = map[facts.Reason]string{
	facts.ReasonNoLauncherFound:  limitNoLauncher,
	facts.ReasonLauncherUnmapped: limitLayout,
	facts.ReasonUnparseable:      limitUnparseable,
}

// update is how one launcher's install updates itself in one home.
type update struct {
	mode    string
	reason  facts.Reason
	channel string
	refs    []facts.SourceRef
}

// coverageFacts returns the facts that say what Abri checked and what it did not, for one home:
// the Claude Code version and how it updates, the projects the state file lists that were not
// named, and the homes that exist but were not assessed (spec FR-210 to FR-212). They belong to
// the home's user/interactive context, so a coverage rule reports once per home.
func (in interpreter) coverageFacts(c claudecode.Collected, h claudecode.Home, ctx facts.Context) []facts.Fact {
	out := []facts.Fact{in.versionFact(c, h, ctx)}
	out = append(out, in.unassessedProjectFacts(h, ctx)...)
	for _, home := range c.Listed {
		if home.Assessed {
			continue
		}
		ev := in.fileEvidence(facts.EvidenceConfigured, facts.MethodFileMetadata, []facts.SourceRef{{Source: facts.ShortID(facts.RoleHome, home.Path), Key: "the directory exists"}})
		attrs := map[string]any{"path": home.Path, "note": string(home.Note)}
		out = append(out, facts.NewFact(facts.KindConfigHomeUnassessed, ctx.ID, home.Path, attrs, ev))
	}
	return out
}

func (in interpreter) fileEvidence(state facts.EvidenceState, method string, refs []facts.SourceRef, limitations ...string) facts.Evidence {
	return facts.Evidence{State: state, Sources: refs, Method: method, CollectedAt: in.opt.Now, Limitations: append([]string{}, limitations...)}
}

// versionFact is the agent.version fact: the selected version and where it came from, and the
// update mode of every launcher found. The scan fills in how the version sits against the
// verified range.
func (in interpreter) versionFact(c claudecode.Collected, h claudecode.Home, ctx facts.Context) facts.Fact {
	v := c.Version
	version, state := "unknown", facts.EvidenceUnknown
	if v.Version != "" {
		version, state = v.Version, facts.EvidenceInferred
	}
	reason := v.Reason
	if v.Version == "" && reason == "" {
		reason = facts.ReasonNoLauncherFound
	}
	attrs := map[string]any{
		"version": version, "source": v.Source, "launcher": v.Launcher, "launchers": len(c.Launchers),
	}
	if reason != "" {
		attrs["reason"] = string(reason)
	}
	var refs []facts.SourceRef
	var limitations []string
	if limit, ok := versionLimits[reason]; ok {
		limitations = append(limitations, limit)
	}
	if v.Launcher != "" {
		refs = append(refs, facts.SourceRef{Source: facts.ShortID(facts.RoleLauncher, v.Launcher), Key: "the program on the search path", Decides: true})
	}
	var updates []any
	for i, l := range c.Launchers {
		u := in.updateOf(h, l)
		updates = append(updates, map[string]any{"path": l.Path, "kind": l.Kind, "mode": u.mode, "reason": string(u.reason), "channel": u.channel})
		if i == 0 {
			attrs["updateMode"], attrs["updateReason"], attrs["channel"] = u.mode, string(u.reason), u.channel
			refs = append(refs, u.refs...)
		} else if l.Path != v.Launcher {
			refs = append(refs, facts.SourceRef{Source: facts.ShortID(facts.RoleLauncher, l.Path), Key: "the program on the search path"})
		}
	}
	if len(c.Launchers) == 0 {
		attrs["updateMode"], attrs["updateReason"], attrs["channel"] = updateUnknown, string(facts.ReasonNoLauncherFound), ""
		refs = append(refs, facts.SourceRef{Source: facts.ShortID(facts.RoleLauncher, claudecode.SearchPathLabel), Key: "no claude program found", Decides: true})
	}
	attrs["updates"] = updates
	limitations = append(limitations, limitUpdateScope)
	return facts.NewFact(facts.KindAgentVersion, ctx.ID, claudecode.Agent, attrs, in.fileEvidence(state, facts.MethodFileMetadata, refs, limitations...))
}

// updateOf decides how one launcher's install updates, from the home's managed and user settings
// (spec FR-211, research S14). Only the native install's update mode is established; any other
// launcher is unknown. The managed tier outranks the user's settings.
func (in interpreter) updateOf(h claudecode.Home, l facts.Launcher) update {
	switch l.Kind {
	case facts.LauncherNative:
	case facts.LauncherUnmapped:
		return update{mode: updateUnknown, reason: facts.ReasonLauncherUnmapped}
	default:
		return update{mode: updateUnknown, reason: facts.ReasonUpdateModeUnmapped}
	}
	u := update{mode: updateAutomatic}
	managed := h.Managed
	managedSet := managed.State == facts.StatePresent && managed.Supplier != claudecode.SupplierNone
	switch {
	case managed.State == facts.StateUnknown:
		return update{mode: updateUnknown, reason: managed.Reason}
	case managedSet && len(managed.Settings.UpdateFlags) > 0:
		u.mode = updateDisabled
		for _, id := range managed.Sources {
			if !slices.Contains(managed.Lower, id) {
				u.refs = append(u.refs, flagRefs(id, managed.Settings.UpdateFlags)...)
			}
		}
	case managedSet && managed.Settings.EnvState == facts.StateUnknown:
		// An env block that could not be read may hold a disabling variable.
		return update{mode: updateUnknown, reason: envReason(managed.EnvReason)}
	case !h.Settings.Known():
		return update{mode: updateUnknown, reason: h.Settings.Reason}
	case len(h.Settings.UpdateFlags) > 0:
		u.mode = updateDisabled
		u.refs = flagRefs(h.Settings.Source, h.Settings.UpdateFlags)
	case h.Settings.EnvState == facts.StateUnknown:
		return update{mode: updateUnknown, reason: facts.ReasonMalformed}
	}
	switch {
	case managedSet && managed.Settings.ChannelKey.State == facts.StatePresent:
		u.channel = managed.Settings.ChannelKey.Text
	case h.Settings.ChannelKey.State == facts.StatePresent:
		u.channel = h.Settings.ChannelKey.Text
	}
	return u
}

// envReason is why an env block is unknown; a block of the wrong type is malformed.
func envReason(r facts.Reason) facts.Reason {
	if r == "" {
		return facts.ReasonMalformed
	}
	return r
}

func flagRefs(source string, names []string) []facts.SourceRef {
	refs := make([]facts.SourceRef, len(names))
	for i, name := range names {
		refs[i] = facts.SourceRef{Source: source, Key: "env." + name}
	}
	return refs
}

// unassessedProjectFacts lists the projects in the state file that were not named, one fact each.
// A state file that cannot be read gives one unknown entry, never an empty list (spec FR-212).
func (in interpreter) unassessedProjectFacts(h claudecode.Home, ctx facts.Context) []facts.Fact {
	st := h.State
	var out []facts.Fact
	if st.State != facts.StatePresent {
		reason := st.Reason
		if st.State == facts.StateNotFound {
			reason = facts.ReasonStateFileNotFound
		}
		ev := in.fileEvidence(facts.EvidenceUnknown, facts.MethodFileParse, []facts.SourceRef{{Source: st.Source, Key: keyWholeFile}})
		attrs := map[string]any{"path": "", "state": updateUnknown, "reason": string(reason)}
		out = append(out, facts.NewFact(facts.KindProjectUnassessed, ctx.ID, "state-file", attrs, ev))
	}
	for _, path := range st.Unassessed {
		ev := in.fileEvidence(facts.EvidenceConfigured, facts.MethodFileParse, []facts.SourceRef{{Source: st.Source, Key: "projects"}})
		out = append(out, facts.NewFact(facts.KindProjectUnassessed, ctx.ID, path, map[string]any{"path": path, "state": "unassessed"}, ev))
	}
	// A project an install record names is listed once, from the state file when it also names it.
	for _, path := range h.Plugins.Unassessed {
		if slices.Contains(st.Unassessed, path) {
			continue
		}
		ev := in.fileEvidence(facts.EvidenceConfigured, facts.MethodFileParse, []facts.SourceRef{{Source: h.Plugins.Installed.Source, Key: "projectPath"}})
		out = append(out, facts.NewFact(facts.KindProjectUnassessed, ctx.ID, path, map[string]any{"path": path, "state": "unassessed"}, ev))
	}
	return out
}

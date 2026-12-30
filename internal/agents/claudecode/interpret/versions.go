package interpret

import (
	"fmt"
	"slices"

	"github.com/volodymyrdovhan/abri/internal/agents/claudecode"
	"github.com/volodymyrdovhan/abri/internal/agents/mcpversion"
	"github.com/volodymyrdovhan/abri/internal/facts"
)

// Version states (spec FR-3B06). Withheld and not-computed are reported as unknown evidence: the
// value is known to exist but is never shown, or has not been computed.
const (
	versionConfigured  = "configured"
	versionInferred    = "inferred"
	versionUnknown     = "unknown"
	versionWithheld    = "withheld"
	versionNotComputed = "not-computed"
)

// versionEvidence is one source's version of a plugin.
type versionEvidence struct {
	kind, state, version string
	withheld             bool
	ref                  facts.SourceRef
}

// versionRecord is the outcome of reconciling a plugin's version sources.
type versionRecord struct {
	state, version, source string
	reason                 facts.Reason
	conflict               bool
	// comparable is false when a source is withheld, so whether the sources agree is unknown.
	comparable bool
	sources    []versionEvidence
	refs       []facts.SourceRef
}

// reconcileVersion reconciles the manifest, marketplace-entry and install-record versions. The
// manifest comes first, then the marketplace entry (the documented order); the install record is
// kept as inferred evidence of what was installed. A hash-shaped value is withheld, never
// compared, and a commit that would stand in for a missing version is not computed (the interim
// identity boundary). Every source is cited, including those that disagree.
func reconcileVersion(rec claudecode.PluginRecord, market claudecode.MarketplaceRecord, haveMarket bool) versionRecord {
	var out versionRecord
	add := func(e versionEvidence) {
		out.sources = append(out.sources, e)
		out.refs = append(out.refs, e.ref)
	}
	if rec.Manifest.State == facts.StatePresent && rec.Manifest.Version != "" {
		add(versionEvidence{"manifest", versionConfigured, rec.Manifest.Version, rec.Manifest.VersionWithheld, facts.SourceRef{Source: rec.Manifest.Source, Key: "version"}})
	}
	// Labels that held a hash-shaped value are all the same token, so they never join a record to
	// its marketplace entry: whether the entry is this plugin's is unknown.
	joinWithheld := claudecode.Withheld(rec.Name) || claudecode.Withheld(rec.Marketplace)
	var entryMalformed bool
	if haveMarket && !joinWithheld {
		for _, e := range market.Entries {
			if e.Name == rec.Name && e.VersionMalformed {
				entryMalformed = true
			}
			if e.Name == rec.Name && e.Version != "" {
				add(versionEvidence{"marketplace entry", versionConfigured, e.Version, e.VersionWithheld, facts.SourceRef{Source: market.EntriesSource, Key: e.Key + ".version"}})
			}
		}
	}
	if rec.Version != "" {
		add(versionEvidence{"installation record", versionInferred, rec.Version, rec.VersionWithheld, facts.SourceRef{Source: rec.Source, Key: rec.Key}})
	}
	var distinct []string
	for _, e := range out.sources {
		if !e.withheld && !slices.Contains(distinct, e.version) {
			distinct = append(distinct, e.version)
		}
	}
	out.conflict = len(distinct) > 1
	out.comparable = (!slices.ContainsFunc(out.sources, func(e versionEvidence) bool { return e.withheld }) || len(out.sources) < 2) &&
		!joinWithheld && !rec.VersionMalformed
	// A source that outranks the evidence below it but could not be read leaves the version
	// undecided: the lower value is not presented as the result.
	if rec.Manifest.VersionMalformed {
		out.state, out.reason, out.source = versionUnknown, facts.ReasonMalformed, "manifest"
		out.refs = append(out.refs, facts.SourceRef{Source: rec.Manifest.Source, Key: "version"})
		return out
	}
	if entryMalformed && rec.Manifest.Version == "" {
		out.state, out.reason, out.source = versionUnknown, facts.ReasonMalformed, "marketplace entry"
		out.refs = append(out.refs, facts.SourceRef{Source: market.EntriesSource, Key: "plugins"})
		return out
	}
	if rec.VersionMalformed && rec.Manifest.Version == "" && !hasEntryVersion(out.sources) {
		out.state, out.reason, out.source = versionUnknown, facts.ReasonMalformed, "installation record"
		out.refs = append(out.refs, facts.SourceRef{Source: rec.Source, Key: rec.Key})
		return out
	}
	if rec.Manifest.State == facts.StateUnknown {
		out.state, out.reason, out.source = versionUnknown, rec.Manifest.Reason, "manifest"
		out.refs = append(out.refs, facts.SourceRef{Source: rec.Manifest.Source, Key: rec.Manifest.Key})
		return out
	}
	if haveMarket && market.EntriesState == facts.StateUnknown && rec.Manifest.Version == "" {
		out.state, out.reason, out.source = versionUnknown, market.EntriesReason, "marketplace entry"
		out.refs = append(out.refs, facts.SourceRef{Source: market.EntriesSource, Key: "plugins"})
		return out
	}
	if len(out.sources) > 0 {
		chosen := out.sources[0]
		out.source = chosen.kind
		switch {
		case chosen.withheld:
			out.state, out.reason = versionWithheld, facts.ReasonIdentityWithheld
		default:
			out.state, out.version = chosen.state, chosen.version
		}
		return out
	}
	switch {
	case rec.SHARecorded:
		// The commit is what the record would report as the version, and it is withheld.
		out.state, out.reason, out.source = versionWithheld, facts.ReasonIdentityWithheld, "installation record"
		out.refs = append(out.refs, facts.SourceRef{Source: rec.Source, Key: rec.Key})
	case haveMarket && slices.Contains([]string{"github", "git", "url", "git-subdir"}, market.Kind):
		// Git and archive sources fall back to a commit or digest, which is not computed until the
		// protected snapshots exist.
		out.state, out.reason, out.source = versionNotComputed, facts.ReasonIdentityWithheld, "marketplace source"
		out.refs = append(out.refs, facts.SourceRef{Source: market.Source, Key: market.Key})
	default:
		out.state, out.reason = versionUnknown, facts.ReasonVersionNotRecorded
		out.refs = append(out.refs, facts.SourceRef{Source: rec.Source, Key: rec.Key})
	}
	return out
}

func versionEvidenceState(state string) facts.EvidenceState {
	switch state {
	case versionConfigured:
		return facts.EvidenceConfigured
	case versionInferred:
		return facts.EvidenceInferred
	default:
		return facts.EvidenceUnknown
	}
}

// componentVersion builds one version fact. subject must be unique in the context.
func (in interpreter) componentVersion(ctx facts.Context, subject string, attrs map[string]any, state string, refs []facts.SourceRef) facts.Fact {
	attrs["state"], attrs["installed"] = state, versionUnknown
	attrs["session"] = string(ctx.Session)
	if _, set := attrs["contentIdentity"]; !set {
		attrs["contentIdentity"] = string(facts.ContentIdentityNone)
	}
	ev := in.evidence(versionEvidenceState(state), refs, nil)
	ev.Method = facts.MethodFileParse
	return facts.NewFact(facts.KindComponentVersion, ctx.ID, subject, attrs, ev)
}

// pluginVersionFacts are the version records of one plugin: the plugin itself and each declared
// component. A skill, agent or command carries no version of its own that Abri reads (its file is
// not opened), and a language server or monitor is not assessed for its launcher, so each is
// unknown, with a reason, never omitted (spec FR-3B06, FR-3B09).
func (in interpreter) pluginVersionFacts(ctx facts.Context, inv claudecode.PluginInventory, st pluginState) []facts.Fact {
	rec := st.rec
	market, haveMarket := claudecode.MarketplaceRecord{}, false
	for _, m := range inv.Marketplaces {
		if m.Name == rec.Marketplace && m.State == facts.StatePresent && !claudecode.Withheld(rec.Marketplace) {
			market, haveMarket = m, true
		}
	}
	v := reconcileVersion(rec, market, haveMarket)
	attrs := map[string]any{"component": "plugin", "name": rec.Name, "plugin": rec.ID, "version": v.version, "source": v.source, "conflict": v.conflict, "comparable": v.comparable, "position": rec.Position, "sources": versionSources(v)}
	if v.reason != "" {
		attrs["reason"] = string(v.reason)
	}
	// A plugin has a content identity: a record whose installation was never reached has an unknown one.
	id, haveID := in.identityFor(rec.Identity)
	if !haveID {
		id, haveID = facts.NewIdentity(facts.ContentIdentityUnknown, facts.IdentityReasonUnread, "", ""), true
	}
	setIdentity(attrs, id, haveID)
	plugin := in.componentVersion(ctx, fmt.Sprintf("version:plugin:%d:%s", rec.Position, rec.ID), attrs, v.state, v.refs)
	in.keepIdentity(plugin, id, haveID)
	out := []facts.Fact{plugin}
	for i, c := range rec.Components {
		reason := facts.ReasonVersionNotRecorded
		if c.State == facts.StateUnknown {
			reason = c.Reason
		}
		ca := map[string]any{"component": c.Kind, "name": c.Name, "plugin": rec.ID, "version": "", "source": "", "conflict": false, "reason": string(reason), "position": rec.Position}
		out = append(out, in.componentVersion(ctx, fmt.Sprintf("version:%s:%d:%d", c.Kind, rec.Position, i), ca, versionUnknown, []facts.SourceRef{{Source: c.Source, Key: c.Key}}))
	}
	return out
}

func versionSources(v versionRecord) []any {
	out := make([]any, 0, len(v.sources))
	for _, e := range v.sources {
		state, version := e.state, e.version
		if e.withheld {
			state, version = versionWithheld, ""
		}
		out = append(out, map[string]any{"source": e.kind, "state": state, "version": version})
	}
	return out
}

// marketplaceVersionFacts are the version records of the recorded marketplaces. A marketplace has
// no version of its own; what Abri can say is whether its source pins a commit, which is withheld.
func (in interpreter) marketplaceVersionFacts(ctx facts.Context, inv claudecode.PluginInventory) []facts.Fact {
	var out []facts.Fact
	for _, m := range inv.Marketplaces {
		state, reason := versionUnknown, facts.ReasonVersionNotRecorded
		if m.IdentityRecorded {
			state, reason = versionWithheld, facts.ReasonIdentityWithheld
		}
		attrs := map[string]any{"component": "marketplace", "name": m.Name, "plugin": "", "version": "", "source": "marketplace record", "conflict": false, "reason": string(reason), "position": m.Position}
		out = append(out, in.componentVersion(ctx, fmt.Sprintf("version:marketplace:%d:%s", m.Position, m.Name), attrs, state, []facts.SourceRef{{Source: m.Source, Key: m.Key}}))
	}
	return out
}

// serverVersionFacts are the version records of MCP servers, plugin or not. An exact package
// reference in the launch command is configured evidence; the installed version of an npx, uvx or
// pipx package is unknown because their stores are not opened (spec FR-3B08). A file that could not
// be read names no server, so it has no record.
func serverVersionFacts(ctx facts.Context, servers []facts.Fact) []facts.Fact {
	out := make([]facts.Fact, 0, len(servers))
	for _, s := range servers {
		if s.Attrs["name"] == nil {
			continue
		}
		var launch mcpversion.Launch
		launch.Launcher, _ = s.Attrs["launcher"].(string)
		launch.Result, _ = s.Attrs["runnerResult"].(string)
		launch.Package, _ = s.Attrs["package"].(string)
		if invalid, _ := s.Attrs["invalid"].(string); invalid != "" {
			launch.Unreadable = facts.Reason(invalid)
		}
		plugin, _ := s.Attrs["plugin"].(string)
		scope, _ := s.Attrs["scope"].(string)
		out = append(out, mcpversion.Record(ctx, s, plugin, launch).Distinguished(scope))
	}
	return out
}

// hasEntryVersion reports whether a marketplace entry supplied a version.
func hasEntryVersion(sources []versionEvidence) bool {
	return slices.ContainsFunc(sources, func(e versionEvidence) bool { return e.kind == "marketplace entry" })
}

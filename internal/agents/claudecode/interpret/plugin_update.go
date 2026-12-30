package interpret

import (
	"fmt"
	"slices"
	"strings"

	"github.com/volodymyrdovhan/abri/internal/agents/claudecode"
	"github.com/volodymyrdovhan/abri/internal/facts"
)

// officialMarketplaceRepo is the repository the official marketplace is recorded from. The name
// alone proves nothing: an official marketplace is one whose recorded source is this repository.
const officialMarketplaceRepo = "anthropics/claude-plugins-official"

// Plugin update inputs the verified range does not establish (spec update applicability table).
const forceUpdateVariable = "FORCE_AUTOUPDATE_PLUGINS"

var disableUpdateVariables = []string{"DISABLE_UPDATES", "DISABLE_AUTOUPDATER", "CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC"}

// pluginUpdateFact is one plugin's effective automatic update mode: result yes when the plugin
// applies and its marketplace updates, no when it does not apply or the marketplace does not
// update, unknown when an input is uncertain. Only the accepted baseline decides: a recorded
// autoUpdate value, the official-on and third-party-off defaults, and the plugin's own
// applicability. A settings override of the record, an update variable that could change the
// outcome, a command, headers-helper or seed exception, an unknown client version or an unknown
// origin each make it unknown (spec FR-3B07). Variables set in project settings or the shell are
// not read: that is stated, not an unknown.
func (in interpreter) pluginUpdateFact(ctx facts.Context, inv claudecode.PluginInventory, ls []layer, trust *claudecode.Trust, st pluginState) facts.Fact {
	rec := st.rec
	market, found := claudecode.MarketplaceRecord{}, false
	for _, m := range inv.Marketplaces {
		if m.Name == rec.Marketplace {
			market, found = m, true
		}
	}
	refs := slices.Clone(st.refs)
	result, mode, reason, basis := "unknown", "unknown", facts.Reason(""), ""
	decide := func(r, m string, why facts.Reason, b string) { result, mode, reason, basis = r, m, why, b }

	known, since := versionAtLeast(in.opt.Version, "2.1.257")
	_, past := versionAtLeast(in.opt.Version, "2.1.320")
	switch {
	case st.applies == "no":
		decide("no", "not applicable", "", "plugin not enabled")
	case st.applies == "unknown":
		decide("unknown", "unknown", st.reason, "plugin applicability")
	case !known:
		decide("unknown", "unknown", facts.ReasonVersionUnknown, "client version")
	case !since || past:
		decide("unknown", "unknown", facts.ReasonVersionOutsideRange, "client version")
	case strings.Contains(rec.Marketplace, claudecode.IdentityPlaceholder):
		decide("unknown", "unknown", facts.ReasonIdentityWithheld, "marketplace name withheld")
	case !found || market.State != facts.StatePresent || market.Kind == "":
		decide("unknown", "unknown", facts.ReasonOriginUnknown, "marketplace record")
		if found {
			refs = append(refs, facts.SourceRef{Source: market.Source, Key: market.Key, Decides: true})
		}
	default:
		refs = append(refs, facts.SourceRef{Source: market.Source, Key: market.Key, Decides: true})
		in.baseUpdate(market, decide)
		in.adjustUpdate(ls, trust, ctx, market, &result, &mode, &reason, &basis, &refs)
	}
	official := found && market.Kind == "github" && market.Repo == officialMarketplaceRepo
	attrs := map[string]any{
		"result": result, "mode": mode, "plugin": rec.Name, "marketplace": rec.Marketplace, "basis": basis,
		"official": official, "origin": originOf(inv, rec.Marketplace), "session": string(ctx.Session),
	}
	state := facts.EvidenceConfigured
	if result == "unknown" {
		attrs["reason"] = string(reason)
		state = facts.EvidenceUnknown
	}
	ev := in.evidence(state, refs, []string{
		"The configuration shows what may update, not that an update was or will be fetched.",
		"Update variables set in a project's settings or the shell are not read.",
	})
	ev.Method = facts.MethodFileParse
	return facts.NewFact(facts.KindPluginUpdate, ctx.ID, fmt.Sprintf("update:%s:%d", rec.ID, rec.Position), attrs, ev)
}

// baseUpdate applies the recorded autoUpdate value, else the default for the marketplace's origin:
// on for the official marketplace, off for another known origin.
func (in interpreter) baseUpdate(m claudecode.MarketplaceRecord, decide func(string, string, facts.Reason, string)) {
	official := m.Kind == "github" && m.Repo == officialMarketplaceRepo
	switch {
	case m.AutoUpdate.State == facts.StateUnknown:
		decide("unknown", "unknown", facts.ReasonMalformed, "marketplace record autoUpdate")
	case m.AutoUpdate.State == facts.StatePresent && m.AutoUpdate.Bool:
		decide("yes", "on", "", "marketplace record autoUpdate")
	case m.AutoUpdate.State == facts.StatePresent:
		decide("no", "off", "", "marketplace record autoUpdate")
	case official:
		decide("yes", "on", "", "official marketplace default")
	default:
		decide("no", "off", "", "third-party marketplace default")
	}
}

// adjustUpdate turns the base result unknown for the inputs whose effect is not established in the
// verified range: an exception, a settings override of the record, a force flag, and a disable
// flag that could turn an update off.
func (in interpreter) adjustUpdate(ls []layer, trust *claudecode.Trust, ctx facts.Context, m claudecode.MarketplaceRecord, result, mode *string, reason *facts.Reason, basis *string, refs *[]facts.SourceRef) {
	unknown := func(why string) {
		*result, *mode, *reason, *basis = "unknown", "unknown", facts.ReasonUpdateUnproven, why
	}
	if m.Exception != "" {
		unknown(m.Exception + " exception")
		return
	}
	for _, l := range ls {
		if l.s.State == facts.StateUnknown {
			continue
		}
		if plc := placement(l, ctx.Session, trust); plc.place == placeNever || plc.place == placeWaiting {
			continue
		}
		for _, decl := range l.s.Plugins.Marketplaces {
			if decl.Name == m.Name && decl.AutoUpdate.State != facts.StateNotFound {
				*refs = append(*refs, facts.SourceRef{Source: l.s.Source, Key: decl.Key, Decides: true})
				unknown("settings override of the marketplace record")
				return
			}
		}
		if l.project {
			continue
		}
		for _, name := range l.s.PluginUpdateFlags {
			force := name == forceUpdateVariable
			if force || slices.Contains(disableUpdateVariables, name) && *result == "yes" {
				*refs = append(*refs, facts.SourceRef{Source: l.s.Source, Key: "env." + name, Decides: true})
				unknown("update variable " + name)
				return
			}
		}
	}
}

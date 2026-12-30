package report

import (
	"slices"
	"strings"

	"github.com/volodymyrdovhan/abri/internal/agents/mcpversion"
	"github.com/volodymyrdovhan/abri/internal/facts"
)

// subjectGroup is every fact of one plugin or marketplace subject, in the order the contexts give
// them: the same record is one line however many contexts it appears in.
type subjectGroup struct {
	subject string
	facts   []facts.Fact
}

func groupBySubject(s facts.Scan, kind string) []subjectGroup {
	var groups []subjectGroup
	index := map[string]int{}
	for _, f := range s.Facts {
		if f.Kind != kind {
			continue
		}
		i, ok := index[f.Subject]
		if !ok {
			i = len(groups)
			index[f.Subject] = i
			groups = append(groups, subjectGroup{subject: f.Subject})
		}
		groups[i].facts = append(groups[i].facts, f)
	}
	return groups
}

// pluginInventory lists each plugin and marketplace once, with the state in each context where the
// states differ (spec FR-3B10).
func pluginInventory(p func(string, ...any), s facts.Scan, contexts map[string]facts.Context, versions map[versionKey]facts.Fact, detail bool) {
	plugins, markets := groupBySubject(s, facts.KindPlugin), groupBySubject(s, facts.KindMarketplace)
	if len(plugins) == 0 && len(markets) == 0 {
		return
	}
	paths := map[string]string{}
	for _, src := range s.Sources {
		paths[src.ID] = src.Path
	}
	p("")
	p("Plugins and marketplaces")
	for _, g := range plugins {
		first := g.facts[0]
		scope := attr(first, "scope")
		if scope == "" {
			scope = "declared in settings"
		}
		p("  plugin %s from %s (%s): %s%s", Escape(attr(first, "name")), Escape(marketplaceName(first)), Escape(scope), stateText(g, contexts, pluginState), versionSuffix(versions, g, "version:"+g.subject))
		from(p, first, paths)
		if detail {
			componentDetail(p, versions, first)
		}
	}
	for _, g := range markets {
		first := g.facts[0]
		if attr(first, "name") == "" {
			p("  marketplace records: %s", stateText(g, contexts, marketplaceState))
			from(p, first, paths)
			continue
		}
		p("  marketplace %s (%s): %s%s", Escape(attr(first, "name")), Escape(originText(first)), stateText(g, contexts, marketplaceState), versionSuffix(versions, g, "version:"+g.subject))
		from(p, first, paths)
	}
}

func marketplaceName(f facts.Fact) string {
	if m := attr(f, "marketplace"); m != "" {
		return m
	}
	return "unknown marketplace"
}

func originText(f facts.Fact) string {
	switch {
	case attr(f, "repo") != "":
		return attr(f, "kind") + " " + attr(f, "repo")
	case attr(f, "kind") != "":
		return attr(f, "kind")
	case attr(f, "origin") == "settings":
		return "declared in settings"
	default:
		return "source unknown"
	}
}

func from(p func(string, ...any), f facts.Fact, paths map[string]string) {
	for _, ref := range f.Evidence.Sources {
		if path := paths[ref.Source]; path != "" {
			p("    From: %s, %s", Escape(path), Escape(ref.Key))
			return
		}
	}
}

// stateText says what a group's facts report: one text when every context agrees, otherwise each
// distinct text with the contexts it holds in.
func stateText(g subjectGroup, contexts map[string]facts.Context, text func(facts.Fact) string) string {
	var order []string
	where := map[string][]string{}
	for _, f := range g.facts {
		t := text(f)
		if _, ok := where[t]; !ok {
			order = append(order, t)
		}
		where[t] = append(where[t], Escape(describe(contexts, f.Context)))
	}
	if len(order) == 1 {
		return order[0]
	}
	parts := make([]string, len(order))
	for i, t := range order {
		parts[i] = t + " in " + strings.Join(slices.Compact(where[t]), ", ")
	}
	return "varies by context: " + strings.Join(parts, "; ")
}

func pluginState(f facts.Fact) string {
	var text string
	switch attr(f, "applies") {
	case "yes":
		text = "enabled"
	case "no":
		text = "not enabled"
		if attr(f, "enabled") == "no" {
			text = "disabled"
		}
	default:
		text = "unknown"
		if r := attr(f, "reason"); r != "" {
			text += " (" + reason(facts.Reason(r)) + ")"
		}
	}
	switch attr(f, "installed") {
	case "missing":
		text += "; installation not found"
	case "not-recorded":
		text += "; no installation recorded"
	}
	return text
}

func marketplaceState(f facts.Fact) string {
	if attr(f, "state") == "unknown" {
		return "unknown (" + reason(facts.Reason(attr(f, "reason"))) + ")"
	}
	switch attr(f, "autoUpdate") {
	case "on":
		return "automatic updates on"
	case "off":
		return "automatic updates off"
	case "unknown":
		return "automatic updates unknown"
	default:
		return "automatic updates not set"
	}
}

// versionKey finds a version fact by its context and subject. A server's record also needs its
// sources, because one file can hold servers of one name at two scopes.
type versionKey struct{ context, subject, sources string }

func serverVersionKey(context, subject string, server facts.Fact) versionKey {
	var b strings.Builder
	for _, ref := range server.Evidence.Sources {
		b.WriteString(ref.Source + "\x00" + ref.Key + "\x00")
	}
	return versionKey{context, subject, b.String()}
}

func versionIndex(s facts.Scan) map[versionKey]facts.Fact {
	out := map[versionKey]facts.Fact{}
	for _, f := range s.Facts {
		if f.Kind == facts.KindComponentVersion {
			key := versionKey{context: f.Context, subject: f.Subject}
			if attr(f, "component") == mcpversion.Component {
				key = serverVersionKey(f.Context, f.Subject, f)
			}
			out[key] = f
		}
	}
	return out
}

// versionSuffix is the version text of a group: one when every context agrees, else each
// distinct text with its contexts is not needed, because the version comes from the same record
// in every context.
func versionSuffix(versions map[versionKey]facts.Fact, g subjectGroup, subject string) string {
	seen := map[string]bool{}
	var texts []string
	for _, f := range g.facts {
		v, ok := versions[versionKey{context: f.Context, subject: subject}]
		if !ok {
			continue
		}
		if t := versionText(v); !seen[t] {
			seen[t] = true
			texts = append(texts, t)
		}
	}
	if len(texts) == 0 {
		return ""
	}
	return "; " + strings.Join(texts, "; ")
}

// versionText says one version fact in plain words: the state, the source and, when sources
// disagree, every source. A withheld or not-computed value is named as such and never shown.
func versionText(f facts.Fact) string {
	source := Escape(attr(f, "source"))
	var text string
	switch attr(f, "state") {
	case "configured":
		text = "version " + Escape(attr(f, "version")) + " (configured"
		if source != "" {
			text += ", " + source
		}
		text += ")"
	case "inferred":
		text = "version " + Escape(attr(f, "version")) + " (inferred, " + source + ")"
	case "withheld":
		text = "version withheld (identity)"
	case "not-computed":
		text = "version not computed"
	default:
		if attr(f, "reason") == string(facts.ReasonVersionNotFixed) {
			text = "version not fixed (launch command)"
			break
		}
		text = "version unknown"
		if r := attr(f, "reason"); r != "" {
			text += " (" + reason(facts.Reason(r)) + ")"
		}
	}
	if f.Attrs["conflict"] == true {
		var parts []string
		sources, _ := f.Attrs["sources"].([]any)
		for _, item := range sources {
			rec, _ := item.(map[string]any)
			src, _ := rec["source"].(string)
			ver, _ := rec["version"].(string)
			if ver == "" {
				ver = "withheld"
			}
			parts = append(parts, Escape(src)+" "+Escape(ver))
		}
		text += "; sources disagree: " + strings.Join(parts, ", ")
	}
	if f.Attrs["comparable"] == false {
		text += "; whether the sources agree is unknown (a value is withheld)"
	}
	return text
}

// componentDetail lists a plugin's declared components with their version states, behind
// --versions. Only names and states appear; no body and no identity.
func componentDetail(p func(string, ...any), versions map[versionKey]facts.Fact, plugin facts.Fact) {
	// Only a plugin with version records has components to list.
	if attr(plugin, "plugin") == "" {
		return
	}
	var rows []facts.Fact
	for _, v := range versions {
		if v.Context == plugin.Context && attr(v, "plugin") == attr(plugin, "plugin") && v.Attrs["position"] == plugin.Attrs["position"] && attr(v, "component") != "plugin" {
			rows = append(rows, v)
		}
	}
	slices.SortFunc(rows, func(a, b facts.Fact) int { return strings.Compare(a.Subject, b.Subject) })
	for _, v := range rows {
		p("    %s %s: %s", Escape(attr(v, "component")), Escape(attr(v, "name")), versionText(v))
	}
}

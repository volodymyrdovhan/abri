package interpret

import (
	"slices"

	"github.com/volodymyrdovhan/abri/internal/agents/claudecode"
	"github.com/volodymyrdovhan/abri/internal/facts"
	"github.com/volodymyrdovhan/abri/internal/rules"
)

// Permission modes.
const (
	modeDefault     = "default"
	modeAcceptEdits = "acceptEdits"
	modePlan        = "plan"
	modeAuto        = "auto"
	modeDontAsk     = "dontAsk"
	modeBypass      = "bypassPermissions"
)

// Effective values of the mode fact.
const (
	effectiveYes     = "yes"
	effectiveDepends = "depends-on-auto-availability"
	effectiveUnknown = "unknown"
)

// Version thresholds from the source check (spec S2, S4).
const (
	projectBypassIgnoredFrom = "2.1.257"
	headlessManualFrom       = "2.1.302"
)

// Limitation of a pre-2.1.302 headless default (spec FR-104 step 3).
const limitHeadlessFlags = "Before Claude Code 2.1.302, a claude -p run that skips feature-flag fetching (a third-party provider, a gateway, DISABLE_TELEMETRY and similar variables, or a first run) starts in auto mode, where a classifier reviews commands."

type modeResult struct {
	start          string
	configured     string
	effect         string
	source         string
	effective      string
	reason         facts.Reason
	couldBeBypass  bool
	bypassDisabled bool
	autoDisabled   bool
	// couldBeAuto is true when a source that is undecided, or that sets auto, could make auto
	// mode the start mode (spec FR-204); it lets CC-MODE-002 report unknown instead of nothing.
	couldBeAuto bool
	// promptsRefused and planReview are the two keys that decide what an unanswered prompt becomes
	// and whether plan mode uses the reviewer (spec FR-6B02).
	promptsRefused, planReview tri
	// promptReason is why promptsRefused is unknown, when it is.
	promptReason facts.Reason
	winner       *layer
	acceptance   string
	refs         []facts.SourceRef
	limitations  []string
	evidence     facts.EvidenceState
}

// resolveMode resolves the starting permission mode as spec FR-104 says.
func (in interpreter) resolveMode(ls []layer, session facts.Session) modeResult {
	m := modeResult{
		effective: effectiveYes, source: "configured", limitations: []string{}, acceptance: "not recorded",
		promptsRefused: promptsRefused(ls), planReview: planReview(ls),
	}
	m.refs = promptPolicyRefs(ls)
	m.promptReason = refusedReason(ls)
	if m.promptReason != "" {
		// The files that decide the key are the user's and the managed ones, never a project's.
		own := slices.DeleteFunc(slices.Clone(ls), func(l layer) bool { return l.project })
		m.refs = append(m.refs, unknownFileRefs(own)...)
	}
	for _, l := range ls {
		if !l.project && l.s.SkipDangerous.State == facts.StatePresent && l.s.SkipDangerous.Bool {
			m.acceptance = "recorded"
		}
	}
	var bypassUnknown bool
	m.bypassDisabled, bypassUnknown = disabled(ls, func(s claudecode.Settings) claudecode.Value { return s.DisableBypass })
	var autoUnknown bool
	m.autoDisabled, autoUnknown = disabled(ls, func(s claudecode.Settings) claudecode.Value { return s.DisableAuto })

	// The highest scope that sets defaultMode wins; an unknown file above the winner could have
	// set it, so the mode is unknown (step 6).
	for i := range ls {
		l := &ls[i]
		if !l.s.Known() {
			return m.unknown(l.s.Reason, ls)
		}
		if l.s.DefaultMode.State == facts.StateUnknown {
			return m.unknown(l.valueReason(), ls)
		}
		if l.s.DefaultMode.State == facts.StatePresent {
			m.winner = l
			break
		}
	}
	for _, l := range ls {
		if l.s.DefaultMode.State == facts.StatePresent {
			m.refs = append(m.refs, facts.SourceRef{Source: l.s.Source, Key: "permissions.defaultMode", Decides: m.winner != nil && l.s.Source == m.winner.s.Source})
		}
		if l.s.DisableBypass.State == facts.StatePresent {
			m.refs = append(m.refs, facts.SourceRef{Source: l.s.Source, Key: "permissions.disableBypassPermissionsMode"})
		}
		if l.s.DisableAuto.State == facts.StatePresent {
			m.refs = append(m.refs, facts.SourceRef{Source: l.s.Source, Key: l.s.DisableAutoKey})
		}
	}

	if m.winner != nil {
		v, ok := normaliseMode(m.winner.s.DefaultMode.Text)
		if !ok {
			return m.unknown(facts.ReasonMalformed, ls)
		}
		m.configured, m.effect = v, "applies"
		switch {
		case m.winner.project && v == modeBypass:
			known, from := versionAtLeast(in.opt.Version, projectBypassIgnoredFrom)
			if !known {
				return m.unknown(facts.ReasonVersionUnknown, ls)
			}
			if from {
				m.start, m.effect = modeDefault, "ignored-by-scope"
			} else {
				m.start = modeBypass
			}
		case m.winner.project && v == modeAuto:
			m.effect = "ignored-by-scope"
		default:
			m.start = v
		}
	}
	if m.start == "" {
		m.source = "built-in-default"
		m.start = in.builtIn(ls, session, &m)
	}
	if m.start == modeAuto {
		switch {
		case m.autoDisabled:
			m.start = modeDefault
		case autoUnknown:
			// A disableAutoMode of the wrong type could switch auto mode off.
			return m.unknown(facts.ReasonMalformed, ls)
		default:
			m.effective = effectiveDepends
		}
	}
	if m.start == modeBypass {
		switch {
		case m.bypassDisabled:
			m.start = modeDefault
		case bypassUnknown:
			return m.unknown(facts.ReasonMalformed, ls)
		}
	}
	m.evidence = facts.EvidenceConfigured
	if m.source != "configured" || len(m.limitations) > 0 {
		m.evidence = facts.EvidenceInferred
	}
	return m
}

// builtIn is the built-in starting mode for a session type (spec FR-104 step 3).
func (in interpreter) builtIn(ls []layer, session facts.Session, m *modeResult) string {
	if m.autoDisabled {
		return modeDefault
	}
	if session == facts.SessionInteractive {
		return modeAuto
	}
	known, from := versionAtLeast(in.opt.Version, headlessManualFrom)
	if !known || from {
		return modeDefault
	}
	m.limitations = append(m.limitations, limitHeadlessFlags)
	for _, l := range ls {
		for _, e := range l.s.Env {
			if slices.Contains(in.opt.FeatureFlagVariables, e.Name) {
				m.refs = append(m.refs, facts.SourceRef{Source: l.s.Source, Key: "env." + e.Name})
				return modeAuto
			}
		}
	}
	return modeDefault
}

func (m modeResult) unknown(reason facts.Reason, ls []layer) modeResult {
	m.effective, m.reason, m.couldBeBypass, m.evidence = effectiveUnknown, reason, true, facts.EvidenceUnknown
	m.couldBeAuto = couldBeAuto(ls)
	m.start = ""
	m.refs = append(m.refs, unknownFileRefs(ls)...)
	return m
}

func (in interpreter) modeAttrs(m modeResult) map[string]any {
	source, scope := in.modeSource(m)
	a := map[string]any{
		"modeSource":     source,
		"modeScope":      scope,
		"mode":           m.start,
		"configured":     m.configured,
		"configEffect":   m.effect,
		"source":         m.source,
		"effective":      m.effective,
		"couldBeBypass":  m.couldBeBypass,
		"bypassDisabled": m.bypassDisabled,
		"autoDisabled":   m.autoDisabled,
		"couldBeAuto":    m.couldBeAuto,
		"acceptance":     m.acceptance,
		"promptsRefused": m.promptsRefused.String(),
		"planReview":     m.planReview.String(),
		"agentPresent":   in.agentPresent,
	}
	if m.reason != "" {
		a["reason"] = string(m.reason)
	}
	if m.promptReason != "" {
		a["promptReason"] = string(m.promptReason)
	}
	return a
}

// modeSource describes where the mode comes from, for explanations: the file and its scope.
func (in interpreter) modeSource(m modeResult) (string, string) {
	if m.winner != nil && m.effect == "applies" {
		return in.display(m.winner.s.Source), scopeLabel(m.winner.s.Scope)
	}
	return "Claude Code's built-in default", "the built-in default"
}

// couldBeAuto reports whether a source other than a project's could make auto the start mode:
// an undecided one, or one that sets it. A project's own auto is ignored (research R3).
func couldBeAuto(ls []layer) bool {
	for _, l := range ls {
		if l.project {
			continue
		}
		switch v := l.s.DefaultMode; {
		case !l.s.Known(), v.State == facts.StateUnknown:
			return true
		case v.State == facts.StatePresent && v.Text == modeAuto:
			return true
		}
	}
	return false
}

// disabled reports whether any file sets the key to "disable", and whether any file that could
// set it is unknown.
func disabled(ls []layer, key func(claudecode.Settings) claudecode.Value) (bool, bool) {
	on, unknown := false, false
	for _, l := range ls {
		v := key(l.s)
		switch {
		case !l.s.Known() || v.State == facts.StateUnknown:
			unknown = true
		case v.State == facts.StatePresent && v.Text == "disable":
			on = true
		}
	}
	return on, unknown
}

func normaliseMode(v string) (string, bool) {
	if v == "manual" {
		return modeDefault, true
	}
	return v, slices.Contains([]string{modeDefault, modeAcceptEdits, modePlan, modeAuto, modeDontAsk, modeBypass}, v)
}

// versionAtLeast compares dotted-numeric versions; known is false for an unknown version.
func versionAtLeast(version, minimum string) (known, atLeast bool) {
	v, ok := rules.ParseVersion(version)
	if !ok {
		return false, false
	}
	floor, _ := rules.ParseVersion(minimum)
	return true, rules.CompareVersions(v, floor) >= 0
}

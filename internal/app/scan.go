package app

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"log/slog"
	"maps"
	"slices"
	"time"

	"github.com/volodymyrdovhan/abri/internal/facts"
	"github.com/volodymyrdovhan/abri/internal/rules"
)

// ErrRulePack marks a rule pack that failed to load or compile: the scan cannot run.
var ErrRulePack = errors.New("the rule pack could not be loaded")

// Request is what the user asked for.
type Request struct {
	ConfigDirs []string
	Projects   []string
	// Env holds the environment variables the agents may read: the configuration home and the
	// search path.
	Env map[string]string
	// PluginCacheOverride records presence only, without exposing its value.
	PluginCacheOverride bool
}

// Scanner runs a scan through its ports.
type Scanner struct {
	Rules    RuleSource
	Platform Platform
	Agents   []Agent
	Version  string
	Now      func() time.Time
	Log      *slog.Logger
	// Compile replaces rules.Compile when set. Only tests set it, to compile the shipped pack once
	// for their many scans; a scan by the binary compiles its own.
	Compile func(rules.PackDefinition) (*rules.Engine, error)
}

// Outcome is a scan with the protected content identities computed beside it. The identities are
// never part of the scan: they go to the owner-only snapshot and to the comparison (spec FR-510).
type Outcome struct {
	Scan       facts.Scan
	Identities facts.Identities
	// Scheme and NameList stamp how the identities were computed. Identities of an agent computed
	// under another scheme or list than the first agent's are left out, so one snapshot holds one.
	Scheme   int
	NameList string
	// Packages and Sensitive serve the latest version check alone: the launch commands that name a
	// package runner, and the credential locations its configuration reader must not open.
	Packages  []facts.PackageUse
	Sensitive []facts.SensitiveLocation
	Selection
}

// Selection is what a scope key and a comparison need: the canonical homes and named projects the
// agents assess, which the snapshot's scope key is made of (spec FR-502), and the rule pack's table
// of what a change means. The paths are empty when an agent could not name them.
type Selection struct {
	Homes, Projects []string
	Directions      facts.ChangeDirections
	// RulePack is the installed pack's version and rule count.
	RulePack facts.RulePack
}

// Scan loads the rules (fail closed), collects every agent and evaluates every context. It is Run
// without the identities.
func (s Scanner) Scan(ctx context.Context, req Request) (facts.Scan, error) {
	out, err := s.Run(ctx, req)
	return out.Scan, err
}

// Run is Scan with the protected identities the agents computed.
func (s Scanner) Run(ctx context.Context, req Request) (Outcome, error) {
	pack, err := s.Rules.Load()
	if err != nil {
		return Outcome{}, fmt.Errorf("%w: %w", ErrRulePack, err)
	}
	compile := s.Compile
	if compile == nil {
		compile = rules.Compile
	}
	engine, err := compile(pack)
	if err != nil {
		return Outcome{}, fmt.Errorf("%w: %w", ErrRulePack, err)
	}
	now := s.Now().UTC().Truncate(time.Second)
	platform, err := s.Platform.Info(ctx)
	if err != nil {
		s.Log.Warn("operating system version could not be read")
		platform.Version = "unknown"
	}
	scan := facts.Scan{
		Schema:      facts.ScanSchema,
		Tool:        facts.Tool{Name: "abri", Version: s.Version},
		RulePack:    facts.RulePack{Version: engine.Version, RuleCount: engine.RuleCount()},
		ScannedAt:   now,
		Platform:    platform,
		Agents:      []facts.Agent{},
		Scope:       facts.Scope{ConfigHomes: []facts.Home{}, Projects: []string{}},
		Limitations: []string{},
		Sources:     []facts.Source{},
		Contexts:    []facts.Context{},
		Facts:       []facts.Fact{},
		Findings:    []facts.Finding{},
		Notices:     facts.Notices{Assessment: facts.NoticeAssessment, Sensitive: facts.NoticeSensitive},
		Rules:       engine.Catalogue(),
		// Until a tracker has looked for a baseline, the scan was not compared.
		Changes: facts.NewChangeReport(facts.ComparableNotCompared, facts.ComparisonNoSnapshot, ""),
	}
	agentReq := facts.ScanRequest{
		ConfigDirs: req.ConfigDirs, Projects: req.Projects, Env: req.Env, PluginCacheOverride: req.PluginCacheOverride, Data: pack.Data, Now: now,
	}
	versions := map[string]string{}
	out := Outcome{Identities: facts.Identities{}, Selection: Selection{Directions: pack.Data.ChangeDirections, RulePack: facts.RulePack{Version: engine.Version, RuleCount: engine.RuleCount()}}, Sensitive: pack.Data.SensitiveLocations}
	for _, a := range s.Agents {
		res, err := a.Scan(ctx, agentReq)
		if err != nil {
			// The error text may name inspected paths; diagnostics carry the agent name only.
			s.Log.Warn("agent could not be assessed", "agent", a.Name())
			scan.Agents = append(scan.Agents, facts.Agent{Name: a.Name(), Version: "unknown", Verified: "unknown", State: facts.StateUnknown, Reason: facts.ReasonAgentFailed, ContentIdentity: facts.ContentIdentityNone})
			scan.Partial = true
			continue
		}
		version := res.Version
		if version == "" {
			version = "unknown"
		}
		placed := verified(engine, a.Name(), res.Version)
		scan.Agents = append(scan.Agents, facts.Agent{
			Name: a.Name(), Version: version, Verified: placed, State: cmp.Or(res.State, facts.StatePresent),
			VersionSource: res.VersionSource, VersionReason: res.VersionReason, Launchers: res.Launchers,
			ContentIdentity: facts.ContentIdentityNone,
		})
		markVerified(res.Facts, placed)
		scan.Sources = append(scan.Sources, res.Sources...)
		scan.Contexts = append(scan.Contexts, res.Contexts...)
		scan.Facts = append(scan.Facts, res.Facts...)
		out.Packages = append(out.Packages, res.Packages...)
		scan.Scope.ConfigHomes = append(scan.Scope.ConfigHomes, res.Homes...)
		for _, p := range res.Projects {
			if !slices.Contains(scan.Scope.Projects, p) {
				scan.Scope.Projects = append(scan.Scope.Projects, p)
			}
		}
		scan.Limitations = append(scan.Limitations, res.Limitations...)
		scan.Configured = scan.Configured || res.Configured
		out.merge(res)
		// The scope comes from the resolution the scan itself used, so it is resolved once; a scan
		// whose resolution failed has already returned an error and made the scan partial.
		out.Homes = append(out.Homes, res.Scope.Homes...)
		out.Projects = append(out.Projects, res.Scope.Projects...)
		for _, c := range res.Contexts {
			versions[c.ID] = res.Version
		}
	}

	sources := map[string]facts.Source{}
	for _, src := range scan.Sources {
		sources[src.ID] = src
	}
	byContext := map[string][]facts.Fact{}
	for _, f := range scan.Facts {
		byContext[f.Context] = append(byContext[f.Context], f)
	}
	for _, c := range scan.Contexts {
		found, errs := engine.Evaluate(rules.Input{
			Context: c, Facts: byContext[c.ID], Sources: sources,
			Platform: platform.OS, Version: versions[c.ID],
		})
		for _, e := range errs {
			s.Log.Warn("rule could not be evaluated", "rule", e.Rule, "context", e.Context)
			scan.Partial = true
		}
		scan.Findings = append(scan.Findings, found...)
	}
	facts.SortFindings(scan.Findings)
	out.Scan = scan
	return out, nil
}

// addScope adds the canonical homes and projects of an agent that can name them, for `diff`, which
// does not scan. An agent that has no resolver adds nothing; one whose resolver fails returns the
// error.
func (o *Selection) addScope(a Agent, req facts.ScanRequest) error {
	r, ok := a.(ScopeResolver)
	if !ok {
		return nil
	}
	homes, projects, err := r.Scope(req)
	if err != nil {
		return err
	}
	o.Homes = append(o.Homes, homes...)
	for _, p := range projects {
		if !slices.Contains(o.Projects, p) {
			o.Projects = append(o.Projects, p)
		}
	}
	return nil
}

// Scope names the canonical homes and projects a scan with this request would assess, without
// scanning: what `diff` needs to find the scope's snapshots.
func (s Scanner) Scope(req Request) (Selection, error) {
	pack, err := s.Rules.Load()
	if err != nil {
		return Selection{}, fmt.Errorf("%w: %w", ErrRulePack, err)
	}
	sel := Selection{Directions: pack.Data.ChangeDirections, RulePack: facts.RulePack{Version: pack.Version, RuleCount: len(pack.Rules)}}
	agentReq := facts.ScanRequest{ConfigDirs: req.ConfigDirs, Projects: req.Projects, Env: req.Env, PluginCacheOverride: req.PluginCacheOverride, Data: pack.Data}
	for _, a := range s.Agents {
		if err := sel.addScope(a, agentReq); err != nil {
			return Selection{}, fmt.Errorf("resolving the scope of %s: %w", a.Name(), err)
		}
	}
	return sel, nil
}

// merge adds an agent's identities when they were computed under the scheme and credential-name
// list of the identities already held.
func (o *Outcome) merge(res facts.AgentResult) {
	if res.IdentityScheme == 0 {
		return
	}
	if o.Scheme == 0 {
		o.Scheme, o.NameList = res.IdentityScheme, res.NameList
	}
	if res.IdentityScheme != o.Scheme || res.NameList != o.NameList {
		return
	}
	maps.Copy(o.Identities, res.Identities)
}

// markVerified records on every agent.version fact how the version sits against the verified
// range, which only the rule engine knows (spec FR-210).
func markVerified(fs []facts.Fact, placed string) {
	for _, f := range fs {
		if f.Kind == facts.KindAgentVersion {
			f.Attrs["verified"] = placed
		}
	}
}

// verified places an agent's version against the verified range of its rules: in-range, older,
// newer or unknown.
func verified(e *rules.Engine, agent, version string) string {
	if version == "" {
		return "unknown"
	}
	v, ok := rules.ParseVersion(version)
	if !ok {
		return "unknown"
	}
	pos, ok := e.Locate(agent, v)
	if !ok {
		return "unknown"
	}
	switch pos {
	case rules.Older:
		return "older"
	case rules.Newer:
		return "newer"
	case rules.InRange:
		return "in-range"
	default:
		return "unknown"
	}
}

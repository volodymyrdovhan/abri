package interpret

import (
	"slices"
	"strconv"

	"github.com/volodymyrdovhan/abri/internal/agents/codex"
	"github.com/volodymyrdovhan/abri/internal/facts"
)

// Values of the resolved settings.
const (
	approvalUntrusted = "untrusted"
	approvalOnRequest = "on-request"
	approvalNever     = "never"
	approvalGranular  = "granular"

	modeReadOnly  = "read-only"
	modeWorkspace = "workspace-write"
	modeFull      = "danger-full-access"
	modeProfile   = "custom-profile"

	unknown = "unknown"

	unpromptedNone      = "none"
	unpromptedSandboxed = "sandboxed"
	unpromptedAny       = "any"

	resultAllowed = "allowed"
	resultDenied  = "denied"
)

// effective is what Codex may do in one context.
type effective struct {
	approval, mode, reviewer, webSearch value
	// network and unprompted are the resolved results; roots the extra writable folders.
	network, unprompted string
	roots               []string
	rootsRef            facts.SourceRef
	// rootsMaybe says the roots come from a file that applies only if the project is trusted.
	rootsMaybe bool
	// named says a permission profile was chosen, which ignores [sandbox_workspace_write].
	named bool
	// unverified says the files configure workspace-write and only the sandbox's start is unknown,
	// so the configured writable roots are still reported.
	unverified bool
	// reason explains the first unknown of approval or mode.
	reason facts.Reason
}

// resolve applies the layers, the trust defaults and the constraints (research X10 to X18, X28).
func resolve(c codex.Collected, layers []layer, trust codex.Trust, project, hostSandbox bool) effective {
	var e effective
	e.approval = lookup(layers, "approval_policy", word(func(s codex.Settings) *string { return s.Approval }))
	e.reviewer = lookup(layers, "approvals_reviewer", word(func(s codex.Settings) *string { return s.Reviewer }))
	e.webSearch = lookup(layers, "web_search", word(func(s codex.Settings) *string { return s.WebSearch }))

	e.approval = defaultApproval(e.approval, trust, project)
	e.mode, e.named = sandboxMode(layers, trust, project)
	if !e.reviewer.set && !e.reviewer.unknown() {
		e.reviewer.v = "user"
	}
	constrain(&e.approval, c.Requirements, c.Requirements.Approvals, c.Profile, "allowed_approval_policies")
	constrain(&e.mode, c.Requirements, c.Requirements.Sandboxes, c.Profile, "allowed_sandbox_modes")
	// The managed file's sandbox_mode is a requirement too, which a profile named beside it must meet
	// (research X35). Read-only is always allowed.
	if m := c.Managed.Settings.SandboxMode; m != nil && !e.mode.unknown() && e.mode.v != *m && e.mode.v != modeReadOnly {
		e.mode = value{reason: facts.ReasonUnsupported, ref: facts.SourceRef{Source: c.Managed.Source.ID, Key: "sandbox_mode", Decides: true}}
	}
	constrain(&e.reviewer, c.Requirements, c.Requirements.Reviewers, c.Profile, "allowed_approvals_reviewers")
	if c.Requirements.Profiles && !e.mode.unknown() {
		e.mode = value{v: unknown, reason: facts.ReasonUnsupported, ref: facts.SourceRef{Source: c.Requirements.Source.ID, Key: "allowed_permission_profiles", Decides: true}}
	}
	// A mode that confines commands confines them only if the sandbox works.
	if hostSandbox && !e.mode.unknown() && (e.mode.v == modeReadOnly || e.mode.v == modeWorkspace) {
		e.unverified = e.mode.v == modeWorkspace
		e.mode = value{v: unknown, reason: facts.ReasonSandboxUnverified, ref: e.mode.ref}
	}
	for _, v := range []*value{&e.approval, &e.mode, &e.reviewer} {
		if v.unknown() {
			v.v = unknown
		}
	}
	for _, r := range []facts.Reason{e.approval.reason, e.mode.reason} {
		if e.reason == "" {
			e.reason = r
		}
	}

	e.unprompted = unprompted(e.approval.v, e.mode.v)
	e.network = network(layers, e)
	if !e.named {
		e.roots, e.rootsRef, e.rootsMaybe = roots(layers)
	}
	return e
}

// defaultApproval is the policy a file sets, else the default of the project's trust.
func defaultApproval(v value, trust codex.Trust, project bool) value {
	switch {
	case v.unknown():
		return v
	case v.set:
		switch v.v {
		case approvalOnRequest, approvalNever, approvalGranular:
		case "on-failure":
			v.v = approvalOnRequest
		default:
			// "untrusted" can no longer be written: Codex refuses such a file (research X11).
			v.reason = facts.ReasonUnsupported
		}
		return v
	case project && trust == codex.TrustUntrusted:
		return value{v: approvalUntrusted}
	case project && trust == codex.TrustUnknown:
		return value{reason: facts.ReasonTrustNotPersisted}
	default:
		return value{v: approvalOnRequest}
	}
}

// sandboxMode is what the highest layer that sets sandbox_mode or default_permissions chooses, the
// second when one file sets both, else the default of the project's trust (research X14). named says
// a permission profile was chosen.
func sandboxMode(layers []layer, trust codex.Trust, project bool) (mode value, named bool) {
	mode = lookup(layers, "sandbox_mode", func(s codex.Settings) (string, bool) {
		named = s.DefaultPermissions != nil
		if named {
			return *s.DefaultPermissions, true
		}
		return word(func(s codex.Settings) *string { return s.SandboxMode })(s)
	})
	if named {
		mode.ref.Key = "default_permissions"
	}
	switch {
	case mode.unknown():
		return mode, named
	case named:
		switch mode.v {
		case ":read-only":
			mode.v = modeReadOnly
		case ":workspace":
			mode.v = modeWorkspace
		case ":danger-full-access":
			mode.v = modeFull
		default:
			mode.v, mode.reason = modeProfile, facts.ReasonUnsupported
		}
		return mode, true
	case mode.set:
		if mode.v != modeReadOnly && mode.v != modeWorkspace && mode.v != modeFull {
			mode.reason = facts.ReasonUnsupported
		}
		return mode, false
	}
	for _, l := range layers {
		if l.doc.Settings.Permissions {
			return value{reason: facts.ReasonUnsupported, ref: facts.SourceRef{Source: l.doc.Source.ID, Key: "permissions", Decides: true}}, false
		}
	}
	switch {
	case project && (trust == codex.TrustTrusted || trust == codex.TrustUntrusted):
		return value{v: modeWorkspace}, false
	case project && trust == codex.TrustUnknown:
		return value{reason: facts.ReasonTrustNotPersisted}, false
	default:
		return value{v: modeReadOnly}, false
	}
}

// constrain applies a requirements allowlist. What Codex falls back to for a disallowed value is
// not established, so it is unknown (research X28), as is anything a managed preference or an
// unreadable requirements file may change.
func constrain(v *value, r codex.Requirements, allowed []string, profile facts.State, key string) {
	ref := facts.SourceRef{Source: r.Source.ID, Key: key, Decides: true}
	switch {
	case v.unknown():
	case profile != facts.StateNotFound:
		*v = value{reason: facts.ReasonManagedProfile, ref: v.ref}
	case r.Source.State == facts.StateUnknown:
		*v = value{reason: r.Source.Reason, ref: ref}
	case allowed != nil && !slices.Contains(allowed, v.v):
		*v = value{reason: facts.ReasonUnsupported, ref: ref}
	}
}

// unprompted says which commands run without a person being asked (research X15, X17). Under the
// untrusted policy only a built-in list of read commands runs unasked.
func unprompted(approval, mode string) string {
	switch {
	case approval == unknown:
		return unknown
	case approval == approvalUntrusted:
		return unpromptedNone
	case mode == modeReadOnly || mode == modeWorkspace:
		return unpromptedSandboxed
	case mode == modeFull && approval != approvalGranular:
		return unpromptedAny
	default:
		return unknown
	}
}

// network says whether a command that runs unasked can reach the network.
func network(layers []layer, e effective) string {
	switch {
	case e.unprompted == unpromptedNone || e.mode.v == modeReadOnly || e.named && e.mode.v == modeWorkspace:
		return resultDenied
	case e.unprompted == unpromptedAny:
		return resultAllowed
	case e.unprompted == unknown || e.mode.v != modeWorkspace:
		return unknown
	}
	v := lookup(layers, "sandbox_workspace_write.network_access", func(s codex.Settings) (string, bool) {
		if s.NetworkAccess == nil {
			return "", false
		}
		return strconv.FormatBool(*s.NetworkAccess), true
	})
	switch {
	case v.unknown():
		return unknown
	case v.v == "true":
		return resultAllowed
	default:
		return resultDenied
	}
}

// roots are the extra writable folders of the highest layer that sets them: an array replaces the
// one below it (research X3).
func roots(layers []layer) ([]string, facts.SourceRef, bool) {
	for _, l := range layers {
		if l.doc.Readable() && l.doc.Settings.WritableRoots != nil {
			return l.doc.Settings.WritableRoots, facts.SourceRef{Source: l.doc.Source.ID, Key: "sandbox_workspace_write.writable_roots", Decides: true}, l.maybe
		}
	}
	return nil, facts.SourceRef{}, false
}

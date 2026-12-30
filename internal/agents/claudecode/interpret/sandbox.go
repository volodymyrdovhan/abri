package interpret

import (
	"path"
	"reflect"
	"slices"

	"github.com/volodymyrdovhan/abri/internal/agents/claudecode"
	"github.com/volodymyrdovhan/abri/internal/facts"
)

// tri is a three-valued answer: unknown is never read as no (ADR 0001).
type tri int

const (
	triNo tri = iota
	triYes
	triUnknown
)

func (t tri) String() string {
	switch t {
	case triYes:
		return "yes"
	case triUnknown:
		return "unknown"
	case triNo:
		return "no"
	}
	return "unknown"
}

// orTri is yes when either is yes, unknown when either is unknown, else no.
func orTri(a, b tri) tri {
	switch {
	case a == triYes || b == triYes:
		return triYes
	case a == triUnknown || b == triUnknown:
		return triUnknown
	default:
		return triNo
	}
}

func fromBool(b bool) tri {
	if b {
		return triYes
	}
	return triNo
}

// lockTri reads a managed lock value: a true is yes, an unreadable value is unknown, anything
// else is no.
func lockTri(v claudecode.Value) tri {
	switch v.State {
	case facts.StatePresent:
		return fromBool(v.Bool)
	case facts.StateUnknown:
		return triUnknown
	case facts.StateNotFound:
		return triNo
	}
	return triNo
}

// resolved is one scalar key resolved over the layers, highest first.
type resolved struct {
	v      tri
	set    bool
	from   int
	reason facts.Reason
}

// resolveBool takes the value of a boolean key from the highest layer that sets it. skip lets a
// caller ignore a present value for a documented exception. A layer that was not read, or holds a
// value of the wrong type, makes the answer unknown: it could have set the key.
func resolveBool(ls []layer, get func(claudecode.Settings) claudecode.Value, skip func(layer, bool) bool, def bool) resolved {
	for i, l := range ls {
		if !l.s.Known() {
			return resolved{v: triUnknown, reason: l.s.Reason}
		}
		switch v := get(l.s); v.State {
		case facts.StateUnknown:
			return resolved{v: triUnknown, reason: l.valueReason()}
		case facts.StatePresent:
			if skip != nil && skip(l, v.Bool) {
				continue
			}
			return resolved{v: fromBool(v.Bool), set: true, from: i}
		case facts.StateNotFound:
		}
	}
	return resolved{v: fromBool(def), from: -1}
}

// stickyTrue is yes when any layer sets the key to true (a true from any scope applies), unknown
// when none does and some layer could, and no otherwise.
func stickyTrue(ls []layer, get func(claudecode.Settings) claudecode.Value, keep func(layer) bool) (tri, facts.Reason) {
	out, reason := triNo, facts.Reason("")
	for _, l := range ls {
		if !keep(l) {
			continue
		}
		switch v := get(l.s); {
		case !l.s.Known():
			out, reason = triUnknown, l.s.Reason
		case v.State == facts.StateUnknown:
			out, reason = triUnknown, l.valueReason()
		case v.State == facts.StatePresent && v.Bool:
			return triYes, ""
		}
	}
	return out, reason
}

func filterLayers(ls []layer, keep func(layer) bool) []layer {
	var out []layer
	for _, l := range ls {
		if keep(l) {
			out = append(out, l)
		}
	}
	return out
}

// isSet reports whether a key is present in a file or could not be read: a key that is neither is
// not set. The zero state counts as not set.
func isSet(s facts.State) bool { return s == facts.StatePresent || s == facts.StateUnknown }

func isManaged(l layer) bool { return l.managed }
func isUser(l layer) bool    { return !l.managed && !l.project }
func managedOrUser(l layer) bool {
	return !l.project
}

// Sandbox states (spec FR-221).
type sandboxState string

const (
	sandboxNo          sandboxState = "no"
	sandboxPartial     sandboxState = "partial"
	sandboxNetworkOnly sandboxState = "network-only"
	sandboxYes         sandboxState = "yes"
	sandboxUnknown     sandboxState = "unknown"
)

// Claude Code versions that change what a repository's settings may do (research S30, S31), and
// the version from which an unset sandbox.autoAllowBashIfSandboxed means false (research P120).
const (
	versionExcludedIgnored = "2.1.282"
	versionRepoLocks       = "2.1.285"
	versionAutoAllowOff    = "2.1.324"
)

// sandboxInput is what one context's sandbox depends on.
type sandboxInput struct {
	ls      []layer
	managed claudecode.Managed
	session facts.Session
	trust   *claudecode.Trust
	mode    modeResult
}

// sandboxCore is the sandbox settings of one context after the scope limits and locks of spec
// FR-220, for one era of Claude Code (0: before 2.1.282, 1: 2.1.282 to 2.1.284, 2: 2.1.285 to
// 2.1.323, 3: 2.1.324 on). It holds plain values so two eras can be compared.
type sandboxCore struct {
	enabled, failIfUnavailable, autoAllow, retry, fsDisabled, strict, domainsOnly, readPathsOnly, admin, excluded, blockReads tri
	// reason is the first cause of an unknown value other than autoAllow; autoAllowReason is the
	// cause of an unknown autoAllow, kept apart because only the approval depends on it (phase 6c
	// FR-6C01).
	reason          facts.Reason
	autoAllowReason facts.Reason
	// domains is the proxy allowlist after the locks and the denied entries; open says an entry
	// reaches every host; denied lists the denied entries; domainsUnknown says the list could not
	// be decided.
	domains        []string
	denied         []string
	open           bool
	domainsUnknown bool
	// denyRead are the entries that block reads inside the sandbox; allowRead the honoured
	// entries that re-open them; readUnknown says an allowRead list could not be read.
	denyRead    []claudecode.PathEntry
	allowRead   []claudecode.PathEntry
	readUnknown bool
	// blockUnknown says a list that could block reads (denyRead, credentials.files, Read deny
	// rules) could not be read, so a location that looks reachable may be blocked.
	blockUnknown bool
}

// eras are the eras of sandbox behaviour the version allows: one for a known version, including
// one newer than the verified range, which takes the latest era (phase 6c FR-6C01), and all four
// for an unknown one.
func (in interpreter) eras() []int {
	known, from282 := versionAtLeast(in.opt.Version, versionExcludedIgnored)
	_, from285 := versionAtLeast(in.opt.Version, versionRepoLocks)
	_, from324 := versionAtLeast(in.opt.Version, versionAutoAllowOff)
	switch {
	case !known:
		return []int{0, 1, 2, 3}
	case from324:
		return []int{3}
	case from285:
		return []int{2}
	case from282:
		return []int{1}
	default:
		return []int{0}
	}
}

// coreFor computes the core for one era.
func (in interpreter) coreFor(x sandboxInput, era int) sandboxCore {
	var c sandboxCore
	note := func(r facts.Reason) {
		if c.reason == "" {
			c.reason = r
		}
	}
	ls := x.ls
	locks := x.managed.Locks

	// Admin-required: managed allowUnsandboxedCommands false, or the domain lock (research S31).
	retryManaged := resolveBool(filterLayers(ls, isManaged), func(s claudecode.Settings) claudecode.Value { return s.Sandbox.Retry }, nil, true)
	adminRetry := fromBool(retryManaged.set && retryManaged.v == triNo)
	if retryManaged.v == triUnknown {
		adminRetry = triUnknown
		note(retryManaged.reason)
	}
	domainsOnly := lockTri(locks.DomainsOnly)
	if domainsOnly == triUnknown {
		note(locks.Reason)
	}
	c.admin = orTri(adminRetry, domainsOnly)
	c.domainsOnly = domainsOnly
	c.readPathsOnly = lockTri(locks.ReadPathsOnly)

	// A repository's false for enabled or failIfUnavailable is ignored while the sandbox is
	// admin-required and user settings say true, from 2.1.285 (research S31).
	enabledGet := func(s claudecode.Settings) claudecode.Value { return s.Sandbox.Enabled }
	failGet := func(s claudecode.Settings) claudecode.Value { return s.Sandbox.FailIfUnavailable }
	repoFalse := func(get func(claudecode.Settings) claudecode.Value, def bool) (resolved, bool) {
		user := resolveBool(filterLayers(ls, isUser), get, nil, false)
		ambiguous := false
		r := resolveBool(ls, get, func(l layer, b bool) bool {
			if !l.project || b || era < 2 || c.admin == triNo || user.v == triNo {
				return false
			}
			if c.admin == triUnknown || user.v == triUnknown {
				ambiguous = true
				return false
			}
			return true
		}, def)
		return r, ambiguous
	}
	enabled, ambiguous := repoFalse(enabledGet, false)
	c.enabled = enabled.v
	if enabled.v == triUnknown {
		note(enabled.reason)
	}
	if ambiguous {
		c.enabled = triUnknown
		note(facts.ReasonManagedProfile)
	}
	fail, failAmbiguous := repoFalse(failGet, false)
	c.failIfUnavailable = fail.v
	if failAmbiguous {
		c.failIfUnavailable = triUnknown
	}
	// Claude Code runs commands unsandboxed when the sandbox cannot start, unless
	// failIfUnavailable makes it exit instead.
	if in.opt.HostSandbox && c.enabled == triYes && c.failIfUnavailable != triYes {
		c.enabled = triUnknown
		note(facts.ReasonSandboxUnverified)
	}
	if c.enabled == triNo {
		return c
	}

	// An unset autoAllowBashIfSandboxed is true before 2.1.324 and false from it (research P120).
	autoAllow := resolveBool(ls, func(s claudecode.Settings) claudecode.Value { return s.Sandbox.AutoAllow }, nil, era < 3)
	c.autoAllow = autoAllow.v
	if autoAllow.v == triUnknown {
		c.autoAllowReason = autoAllow.reason
	}

	base := resolveBool(filterLayers(ls, managedOrUser), func(s claudecode.Settings) claudecode.Value { return s.Sandbox.Retry }, nil, true)
	retryAmbiguous := false
	retry := resolveBool(ls, func(s claudecode.Settings) claudecode.Value { return s.Sandbox.Retry }, func(l layer, b bool) bool {
		if era < 2 || !l.project || !b {
			return false
		}
		if base.v == triUnknown {
			retryAmbiguous = true
			return false
		}
		return base.set && base.v == triNo
	}, true)
	c.retry = retry.v
	if retry.v == triUnknown {
		note(retry.reason)
	}
	if retryAmbiguous {
		c.retry = triUnknown
		note(base.reason)
	}

	c.excluded = in.excludedCommands(ls, c.admin, era, note)

	c.fsDisabled = in.filesystemDisabled(ls, x.managed, note)
	strictUser, strictReason := stickyTrue(ls, func(s claudecode.Settings) claudecode.Value { return s.Sandbox.StrictAllowlist }, isUser)
	c.strict = orTri(lockTri(locks.StrictAllowlist), strictUser)
	if c.strict == triUnknown {
		note(strictReason)
		note(locks.Reason)
	}
	c.blockReads, _ = stickyTrue(ls, func(s claudecode.Settings) claudecode.Value { return s.BlockReads }, func(layer) bool { return true })

	in.domainsOf(&c, x, era, domainsOnly)
	in.readBlocksOf(&c, x, era)
	// The reason of a read block that sandboxBlocks cannot confirm.
	if in.opt.HostSandbox {
		note(facts.ReasonSandboxUnverified)
	}
	return c
}

// excludedCommands says whether any commands are excluded from the sandbox. A repository's
// excludedCommands are ignored under an admin-required sandbox from 2.1.282 (research S31).
func (in interpreter) excludedCommands(ls []layer, admin tri, era int, note func(facts.Reason)) tri {
	out := triNo
	for _, l := range ls {
		switch {
		case !l.s.Known():
			note(l.s.Reason)
			out = orTri(out, triUnknown)
			continue
		case l.s.Sandbox.Excluded.State == facts.StateUnknown:
			note(l.valueReason())
			out = orTri(out, triUnknown)
			continue
		case len(l.s.Sandbox.Excluded.Items) == 0:
			continue
		}
		switch {
		case l.project && era >= 1 && admin == triYes:
		case l.project && era >= 1 && admin == triUnknown:
			out = orTri(out, triUnknown)
		default:
			out = orTri(out, triYes)
		}
	}
	return out
}

// filesystemDisabled applies sandbox.filesystem.disabled: honoured from managed settings (read
// from every admin source) and user settings, never from a repository, and from managed settings
// alone when managed settings configure sandbox.filesystem at all or hold a credentials deny entry.
func (in interpreter) filesystemDisabled(ls []layer, managed claudecode.Managed, note func(facts.Reason)) tri {
	lock := lockTri(managed.Locks.FilesystemDisabled)
	if lock == triYes {
		return triYes
	}
	user, reason := stickyTrue(ls, func(s claudecode.Settings) claudecode.Value { return s.Sandbox.FilesystemDisabled }, isUser)
	out := lock
	if lock == triUnknown {
		note(managed.Locks.Reason)
	}
	if user == triNo {
		return out
	}
	if user == triUnknown {
		note(reason)
		return orTri(out, triUnknown)
	}
	// A user true counts unless managed settings configure the filesystem layer.
	switch configures := managedConfiguresFilesystem(ls); configures {
	case triYes:
		return out
	case triUnknown:
		return orTri(out, triUnknown)
	case triNo:
		return orTri(out, triYes)
	}
	return out
}

// managedConfiguresFilesystem says whether a managed document sets anything under
// sandbox.filesystem or lists a credentials.files entry with mode deny.
func managedConfiguresFilesystem(ls []layer) tri {
	out := triNo
	for _, l := range filterLayers(ls, isManaged) {
		if !l.s.Known() {
			out = orTri(out, triUnknown)
			continue
		}
		sb := l.s.Sandbox
		if isSet(sb.FilesystemDisabled.State) || isSet(sb.ManagedReadPathsOnly.State) ||
			isSet(sb.DenyRead.State) || isSet(sb.AllowRead.State) ||
			slices.ContainsFunc(sb.Credentials.Items, func(e claudecode.PathEntry) bool { return e.Mode == "deny" }) {
			return triYes
		}
	}
	return out
}

// domainsOf computes the proxy allowlist and the denied entries (spec FR-220, FR-222).
func (in interpreter) domainsOf(c *sandboxCore, x sandboxInput, era int, domainsOnly tri) {
	locks := x.managed.Locks
	var allowed, denied []string
	switch domainsOnly {
	case triYes:
		allowed, c.domainsUnknown = slices.Clone(locks.Domains), locks.DomainsUnknown
	case triUnknown, triNo:
		if domainsOnly == triUnknown {
			c.domainsUnknown = true
		}
		for _, l := range x.ls {
			if !l.s.Known() {
				c.domainsUnknown = true
				continue
			}
			if l.project && era >= 2 {
				switch orTri(c.admin, c.strict) {
				case triYes:
					continue
				case triUnknown:
					c.domainsUnknown = true
				case triNo:
				}
			}
			allowed = append(allowed, l.s.Sandbox.AllowedDomains.Items...)
			c.domainsUnknown = c.domainsUnknown || l.s.Sandbox.AllowedDomains.State == facts.StateUnknown || l.s.Allow.State == facts.StateUnknown
			for _, r := range rulesOf([]layer{l}, listAllow, "WebFetch") {
				host := r.webFetchHost()
				if host == "" {
					continue
				}
				switch placement(l, x.session, x.trust).place {
				case placeKnown:
					allowed = append(allowed, host)
				case placePending:
					c.domainsUnknown = true
				case placeWaiting, placeNever:
				}
			}
		}
	}
	for _, l := range x.ls {
		c.domainsUnknown = c.domainsUnknown || l.s.Sandbox.DeniedDomains.State == facts.StateUnknown
		denied = append(denied, l.s.Sandbox.DeniedDomains.Items...)
		for _, r := range rulesOf([]layer{l}, listDeny, "WebFetch") {
			if host := r.webFetchHost(); host != "" {
				denied = append(denied, host)
			}
		}
	}
	c.denied = denied
	c.domains, c.open = effectiveDomains(allowed, denied)
}

// readBlocksOf computes the entries that block and re-open reads inside the sandbox (spec FR-225).
func (in interpreter) readBlocksOf(c *sandboxCore, x sandboxInput, era int) {
	var managedDeny []claudecode.PathEntry
	for _, l := range x.ls {
		if !l.s.Known() {
			c.blockUnknown = true
			continue
		}
		sb := l.s.Sandbox
		c.blockUnknown = c.blockUnknown || sb.DenyRead.State == facts.StateUnknown || sb.Credentials.State == facts.StateUnknown || l.s.Deny.State == facts.StateUnknown
		var entries []claudecode.PathEntry
		entries = append(entries, sb.DenyRead.Items...)
		for _, e := range sb.Credentials.Items {
			if !l.project || e.Mode == "deny" {
				entries = append(entries, e)
			}
		}
		for _, r := range rulesOf([]layer{l}, listDeny, "Read") {
			if r.bare {
				entries = append(entries, claudecode.PathEntry{Text: r.text, Anchor: claudecode.AnchorAbsolute, Base: "/"})
			} else {
				entries = append(entries, r.pathEntry())
			}
		}
		c.denyRead = append(c.denyRead, entries...)
		if l.managed || (isUser(l) && c.admin == triYes) {
			managedDeny = append(managedDeny, entries...)
		}
	}
	if c.readPathsOnly == triYes {
		c.allowRead, c.readUnknown = slices.Clone(x.managed.Locks.ReadPaths), x.managed.Locks.ReadPathsUnknown
		return
	}
	c.readUnknown = c.readPathsOnly == triUnknown
	for _, l := range x.ls {
		if !l.s.Known() || l.s.Sandbox.AllowRead.State == facts.StateUnknown {
			c.readUnknown = true
			continue
		}
		for _, e := range l.s.Sandbox.AllowRead.Items {
			if l.project && (c.blockReads == triYes || (era >= 2 && underDenied(e, managedDeny))) {
				continue
			}
			c.allowRead = append(c.allowRead, e)
		}
	}
}

// underDenied reports whether an allowRead entry lies certainly at or under a path the given
// entries deny reading. An uncertain comparison keeps the entry: dropping a re-opening entry can
// only make a result look safer.
func underDenied(e claudecode.PathEntry, denied []claudecode.PathEntry) bool {
	if e.Base == "" {
		return false
	}
	abs := path.Join(e.Base, e.Pattern)
	return slices.ContainsFunc(denied, func(d claudecode.PathEntry) bool {
		return covers(d, abs, coverOpts{restrict: true}) == coverFull
	})
}

// sandboxResult is the sandbox of one context: its state and what decides it.
type sandboxResult struct {
	core   sandboxCore
	state  sandboxState
	reason facts.Reason
	refs   []facts.SourceRef
	// decider is the layer that turns the sandbox on.
	decider *layer
}

// resolveSandbox computes the sandbox state of a context (spec FR-220, FR-221). When the version
// is unknown it computes every era and reports unknown (version-unknown) if they disagree on
// anything but the automatic approval; when they disagree only on that, the approval alone is
// unknown (phase 6c FR-6C01).
func (in interpreter) resolveSandbox(x sandboxInput) sandboxResult {
	eras := in.eras()
	cores := make([]sandboxCore, len(eras))
	for i, era := range eras {
		cores[i] = in.coreFor(x, era)
	}
	core := cores[0]
	for _, c := range cores[1:] {
		if !reflect.DeepEqual(withoutApproval(c), withoutApproval(core)) {
			return sandboxResult{core: core, state: sandboxUnknown, reason: facts.ReasonVersionUnknown, refs: in.sandboxRefs(x.ls, x.managed.Locks)}
		}
		if c.autoAllow != core.autoAllow {
			core.autoAllow, core.autoAllowReason = triUnknown, facts.ReasonVersionUnknown
		}
	}
	r := sandboxResult{core: core, refs: in.sandboxRefs(x.ls, x.managed.Locks)}
	r.state, r.reason = in.sandboxStateOf(r.core, x)
	enabled := resolveBool(x.ls, func(s claudecode.Settings) claudecode.Value { return s.Sandbox.Enabled }, nil, false)
	if enabled.set {
		r.decider = &x.ls[enabled.from]
	}
	return r
}

// sandboxStateOf derives the state from the core and the context's Bash allow rules and mode:
// a retry outside the sandbox needs no prompt when an applying allow rule of breadth any
// approves it or the mode is bypassPermissions (research S34).
func (in interpreter) sandboxStateOf(c sandboxCore, x sandboxInput) (sandboxState, facts.Reason) {
	switch c.enabled {
	case triNo:
		return sandboxNo, ""
	case triUnknown:
		return sandboxUnknown, c.reason
	case triYes:
	}
	known, pending, pendingReason := in.anyAllowRules(x.ls, x.session, x.trust)
	approves := (known && x.mode.start != modeAuto) || x.mode.start == modeBypass
	switch {
	case c.retry == triYes && approves, c.excluded == triYes && known:
		return sandboxPartial, ""
	case c.retry == triUnknown || c.excluded == triUnknown:
		return sandboxUnknown, c.reason
	}
	modeUnknown := x.mode.effective == effectiveUnknown
	if (c.retry == triYes || c.excluded == triYes) && (pending || modeUnknown) {
		if pending {
			return sandboxUnknown, pendingReason
		}
		return sandboxUnknown, x.mode.reason
	}
	if c.fsDisabled == triUnknown {
		return sandboxUnknown, c.reason
	}
	if c.fsDisabled == triYes {
		return sandboxNetworkOnly, ""
	}
	return sandboxYes, ""
}

// sandboxWords says in plain words what the sandbox does, for the explanation texts.
func sandboxWords(r sandboxResult) string {
	switch r.state {
	case sandboxYes:
		return "the sandbox is on"
	case sandboxPartial:
		return "the sandbox is on, but a blocked command can be retried outside it without asking"
	case sandboxNetworkOnly:
		return "the sandbox is on for the network only (filesystem isolation is off)"
	case sandboxNo:
		return "the sandbox is off"
	case sandboxUnknown:
		return "the sandbox state could not be decided"
	}
	return "the sandbox state could not be decided"
}

// approval says whether the sandbox lets commands run without a prompt: it is on with filesystem
// isolation or network-only, automatic approval is on, and the mode is neither plan nor auto (spec
// FR-221). It is unknown when the automatic approval could not be decided (phase 6c FR-6C01).
func (r sandboxResult) approval(m modeResult) tri {
	if (r.state != sandboxYes && r.state != sandboxNetworkOnly) || m.start == modePlan || m.start == modeAuto {
		return triNo
	}
	return r.core.autoAllow
}

// mayAutoApprove reports whether a sandbox that could not be verified on this system would, if it
// works, let commands run without a prompt. Plan mode and a certain auto mode do not.
func (in interpreter) mayAutoApprove(r sandboxResult, m modeResult) bool {
	return in.opt.HostSandbox && r.state == sandboxUnknown && r.core.enabled == triUnknown && r.core.autoAllow != triNo &&
		m.start != modePlan && (m.start != modeAuto || m.effective == effectiveDepends)
}

// autoApproves reports whether the sandbox certainly lets commands run without a prompt.
func (r sandboxResult) autoApproves(m modeResult) bool { return r.approval(m) == triYes }

// withApproval is the sandbox with its automatic approval decided as v, for one branch of an
// undecided approval (phase 6c FR-6C01).
func (r sandboxResult) withApproval(v tri) sandboxResult {
	r.core.autoAllow, r.core.autoAllowReason = v, ""
	return r
}

// withoutApproval is the core with the automatic approval cleared, to compare two eras on
// everything else.
func withoutApproval(c sandboxCore) sandboxCore {
	c.autoAllow, c.autoAllowReason = triNo, ""
	return c
}

// sandboxSource says which file turns the sandbox on, for explanations.
func (in interpreter) sandboxSource(r sandboxResult) (string, string) {
	if r.decider == nil {
		return "Claude Code's settings", "the settings"
	}
	return in.display(r.decider.s.Source), scopeLabel(r.decider.s.Scope)
}

// anyAllowRules says whether an applying Bash allow rule of breadth any exists, and whether such
// a rule is pending (its trust or tracking is undecided), with the reason.
func (in interpreter) anyAllowRules(ls []layer, session facts.Session, trust *claudecode.Trust) (known, pending bool, reason facts.Reason) {
	for _, l := range ls {
		for _, text := range l.s.Allow.Items {
			if breadth, ok := classify(text, in.opt.Launchers); !ok || breadth != breadthAny {
				continue
			}
			switch p := placement(l, session, trust); p.place {
			case placeKnown:
				known = true
			case placePending:
				pending = true
				if reason == "" {
					reason = p.reason
				}
			case placeWaiting, placeNever:
			}
		}
	}
	return known, pending, reason
}

// sandboxKeys are the settings the sandbox fact cites as its sources.
var sandboxKeys = []struct {
	key     string
	present func(claudecode.Settings) bool
}{
	{"sandbox.enabled", func(s claudecode.Settings) bool { return isSet(s.Sandbox.Enabled.State) }},
	{"sandbox.autoAllowBashIfSandboxed", func(s claudecode.Settings) bool { return isSet(s.Sandbox.AutoAllow.State) }},
	{"sandbox.allowUnsandboxedCommands", func(s claudecode.Settings) bool { return isSet(s.Sandbox.Retry.State) }},
	{"sandbox.excludedCommands", func(s claudecode.Settings) bool { return isSet(s.Sandbox.Excluded.State) }},
	{"sandbox.filesystem.disabled", func(s claudecode.Settings) bool { return isSet(s.Sandbox.FilesystemDisabled.State) }},
	{"sandbox.filesystem.denyRead", func(s claudecode.Settings) bool { return isSet(s.Sandbox.DenyRead.State) }},
	{"sandbox.filesystem.allowRead", func(s claudecode.Settings) bool { return isSet(s.Sandbox.AllowRead.State) }},
	{"sandbox.credentials.files", func(s claudecode.Settings) bool { return isSet(s.Sandbox.Credentials.State) }},
	{"sandbox.network.allowedDomains", func(s claudecode.Settings) bool { return isSet(s.Sandbox.AllowedDomains.State) }},
	{"sandbox.network.deniedDomains", func(s claudecode.Settings) bool { return isSet(s.Sandbox.DeniedDomains.State) }},
	{"sandbox.network.strictAllowlist", func(s claudecode.Settings) bool { return isSet(s.Sandbox.StrictAllowlist.State) }},
	{"sandbox.network.allowManagedDomainsOnly", func(s claudecode.Settings) bool { return isSet(s.Sandbox.ManagedDomainsOnly.State) }},
	{"sandbox.filesystem.allowManagedReadPathsOnly", func(s claudecode.Settings) bool { return isSet(s.Sandbox.ManagedReadPathsOnly.State) }},
	{"permissions.blockReadsOutsideWorkingDirectories", func(s claudecode.Settings) bool { return isSet(s.BlockReads.State) }},
}

// keyManagedLocks names the lock keys that Claude Code reads from every managed source.
const keyManagedLocks = "sandbox lock keys (read from every managed source)"

// sandboxRefs names every sandbox key that any applying file sets, and the managed sources that
// set a lock, so a finding lists the files that contribute (spec FR-226b).
func (in interpreter) sandboxRefs(ls []layer, locks claudecode.ManagedLocks) []facts.SourceRef {
	var refs []facts.SourceRef
	for _, l := range ls {
		if !l.s.Known() {
			refs = append(refs, facts.SourceRef{Source: l.s.Source, Key: keyWholeFile})
			continue
		}
		for _, k := range sandboxKeys {
			if k.present(l.s) {
				refs = append(refs, facts.SourceRef{Source: l.s.Source, Key: k.key})
			}
		}
		// It decides the result only where the sandbox cannot be seen to start.
		if in.opt.HostSandbox && isSet(l.s.Sandbox.FailIfUnavailable.State) {
			refs = append(refs, facts.SourceRef{Source: l.s.Source, Key: "sandbox.failIfUnavailable"})
		}
	}
	for _, id := range locks.Sources {
		refs = append(refs, facts.SourceRef{Source: id, Key: keyManagedLocks})
	}
	return refs
}

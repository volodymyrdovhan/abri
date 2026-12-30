package facts

import "log/slog"

// IdentityReason says why an identity could not be computed safely. It is a report value: the
// reports show it beside the `unknown` state (spec FR-511).
type IdentityReason string

// Identity reasons.
const (
	IdentityReasonFrontmatter   IdentityReason = "frontmatter-not-reducible"
	IdentityReasonConfiguration IdentityReason = "configuration-not-reducible"
	IdentityReasonMember        IdentityReason = "member-unknown"
	IdentityReasonUnread        IdentityReason = "file-not-read"
)

// IdentityReasons lists every identity reason, for the schema's enum and its test.
func IdentityReasons() []string {
	return []string{
		string(IdentityReasonFrontmatter), string(IdentityReasonConfiguration), string(IdentityReasonMember),
		string(IdentityReasonUnread),
	}
}

// identityText is what every textual form of an identity shows.
const identityText = "identity"

// Identity is the protected identity of one inventoried component: a content hash and an
// install commit. It lives in memory beside the scan and in the owner-only snapshot, and nowhere
// else (spec FR-510). Its fields are unexported and every textual form is constant, so a stray
// `%v`, `slog` call or `json.Marshal` cannot print a digest. Only internal/snapshot persists one,
// through its own record type, and only internal/drift compares them.
type Identity struct {
	state         ContentIdentity
	reason        IdentityReason
	contentHash   string
	installCommit string
}

// NewIdentity makes an identity. A state other than observed holds no digest.
func NewIdentity(state ContentIdentity, reason IdentityReason, contentHash, installCommit string) Identity {
	if state != ContentIdentityObserved {
		return Identity{state: state, reason: reason}
	}
	return Identity{state: state, contentHash: contentHash, installCommit: installCommit}
}

// State is the identity's report-visible state.
func (i Identity) State() ContentIdentity { return i.state }

// Reason says why the state is unknown, and is empty otherwise.
func (i Identity) Reason() IdentityReason { return i.reason }

// ContentHash is the hex content hash, empty when the kind has none.
func (i Identity) ContentHash() string { return i.contentHash }

// InstallCommit is the install-record commit, empty when there is none.
func (i Identity) InstallCommit() string { return i.installCommit }

// String shows a constant.
func (Identity) String() string { return identityText }

// GoString shows a constant, for `%#v`.
func (Identity) GoString() string { return identityText }

// LogValue shows a constant to `slog`.
func (Identity) LogValue() slog.Value { return slog.StringValue(identityText) }

// MarshalJSON shows a constant, so no encoder writes a digest by accident.
func (Identity) MarshalJSON() ([]byte, error) { return []byte(`"` + identityText + `"`), nil }

// MarshalText shows a constant, for encoders that use text.
func (Identity) MarshalText() ([]byte, error) { return []byte(identityText), nil }

// Identities are the identities of one scan, keyed by the identifier of the fact or agent each
// belongs to. They are never a field of Scan or of any type a renderer receives.
type Identities map[string]Identity

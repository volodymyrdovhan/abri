package snapshot

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"path/filepath"
	"regexp"
	"slices"
	"strings"

	"github.com/volodymyrdovhan/abri/internal/facts"
	"github.com/volodymyrdovhan/abri/internal/reportfile"
)

// maxBytes bounds one snapshot file (epic NFR-004). A variable so a test can lower it.
var maxBytes int64 = 16 << 20

var (
	hexKey    = regexp.MustCompile(`^[0-9a-f]{16}$`)
	hexSHA256 = regexp.MustCompile(`^[0-9a-f]{64}$`)
	hexCommit = regexp.MustCompile(`^[0-9a-f]{7,64}$`)
)

// Read reads one snapshot file of a scope and checks it, without changing it. It returns the
// reason the snapshot cannot be used, in the order of spec FR-506: a link or another kind of file,
// a file the user does not own, a file over the size limit, one that cannot be read, one that is
// not valid JSON, one of another schema major version, one without `complete`, one that does not
// fit the schema, and one that belongs to another scope. The file is left as it is.
func Read(dir *reportfile.Dir, name, key string) (Snapshot, Observed, facts.ComparisonReason) {
	data, info, err := dir.ReadFile(name, maxBytes)
	if err != nil {
		return Snapshot{}, Observed{}, readReason(err)
	}
	observed := Observed{info: info}
	if !dir.OwnedByUser(info) {
		return Snapshot{}, observed, facts.ComparisonNotOwned
	}
	snap, reason := decode(data, key)
	return snap, observed, reason
}

// readReason maps a failure to read a file to the reason a snapshot is not used.
func readReason(err error) facts.ComparisonReason {
	switch reasonOf(err) { //nolint:exhaustive // the file layer has more reasons; any other is unreadable
	case reportfile.ReasonSymlink, reportfile.ReasonNotRegular:
		return facts.ComparisonNotRegular
	case reportfile.ReasonOversized:
		return facts.ComparisonOversized
	default:
		return facts.ComparisonUnreadable
	}
}

// decode checks the bytes of a snapshot and returns what they hold. The schema member is read first,
// from the start of the document, so that a snapshot of another major version is named as such
// before its shape is judged; the whole document is then decoded once, strictly.
func decode(data []byte, key string) (Snapshot, facts.ComparisonReason) {
	schema, ok := peekSchema(data)
	switch {
	case !ok:
		return Snapshot{}, facts.ComparisonCorrupt
	case strings.HasPrefix(schema, schemaFamily) && schema != Schema:
		return Snapshot{}, facts.ComparisonIncompatibleSchema
	case schema != Schema:
		return Snapshot{}, facts.ComparisonCorrupt
	}
	var doc Document
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	if dec.Decode(&doc) != nil {
		return Snapshot{}, facts.ComparisonCorrupt
	}
	// Nothing but white space may follow the document.
	if _, err := dec.Token(); !errors.Is(err, io.EOF) {
		return Snapshot{}, facts.ComparisonCorrupt
	}
	if !doc.Complete {
		return Snapshot{}, facts.ComparisonPartial
	}
	if !doc.valid() {
		return Snapshot{}, facts.ComparisonCorrupt
	}
	if doc.ScopeKey != key {
		return Snapshot{}, facts.ComparisonDifferentScope
	}
	snap := Snapshot{Scan: doc.Scan, Identities: make(facts.Identities, len(doc.Identities)), Scheme: doc.IdentityScheme, NameList: doc.CredentialNames}
	for id, rec := range doc.Identities {
		snap.Identities[id] = facts.NewIdentity(facts.ContentIdentity(rec.State), facts.IdentityReason(rec.Reason), rec.ContentHash, rec.InstallCommit)
	}
	return snap, ""
}

// peekSchema reads the value of the top-level `schema` member without decoding what comes before
// it, which for a snapshot Abri wrote is nothing: it is the first member. It reports false when the
// document is not an object or has no string `schema`.
func peekSchema(data []byte) (string, bool) {
	dec := json.NewDecoder(bytes.NewReader(data))
	if tok, err := dec.Token(); err != nil || tok != json.Delim('{') {
		return "", false
	}
	for dec.More() {
		tok, err := dec.Token()
		name, isName := tok.(string)
		if err != nil || !isName {
			return "", false
		}
		if name == "schema" {
			var schema string
			if dec.Decode(&schema) != nil {
				return "", false
			}
			return schema, true
		}
		var skip json.RawMessage
		if dec.Decode(&skip) != nil {
			return "", false
		}
	}
	return "", false
}

// valid applies the rules of the published snapshot schema that the decoder cannot: the scan is a
// scan document, the key and the stamps have their shapes, and every identity record is one.
func (d Document) valid() bool {
	if d.Schema != Schema || !d.Complete || !hexKey.MatchString(d.ScopeKey) || d.IdentityScheme < 1 ||
		!hexSHA256.MatchString(d.CredentialNames) || !validScan(d.Scan) || d.Identities == nil {
		return false
	}
	for id, rec := range d.Identities {
		if id == "" || !rec.valid() {
			return false
		}
	}
	return true
}

// valid checks one identity record: a known state, a reason exactly when unknown, and digests only
// on an observed identity.
func (r identityRecord) valid() bool {
	switch facts.ContentIdentity(r.State) {
	case facts.ContentIdentityObserved:
		return r.Reason == "" && hexSHA256.MatchString(r.ContentHash) && (r.InstallCommit == "" || hexCommit.MatchString(r.InstallCommit))
	case facts.ContentIdentityUnknown:
		return r.Reason != "" && r.ContentHash == "" && r.InstallCommit == "" && validReason(r.Reason)
	case facts.ContentIdentityNone:
		return r.Reason == "" && r.ContentHash == "" && r.InstallCommit == ""
	}
	return false
}

func validReason(reason string) bool {
	for _, known := range facts.IdentityReasons() {
		if reason == known {
			return true
		}
	}
	return false
}

// Entry is one snapshot file of a scope, read and checked: the snapshot when it passed, or the
// reason it did not.
type Entry struct {
	Name string
	// Path is the absolute path of the file, for diagnostics.
	Path     string
	Snapshot Snapshot
	// Reason is empty when the file passed every check.
	Reason facts.ComparisonReason
}

// Newest reads the newest n files of the scope that have a final snapshot name, newest first, each
// checked on its own as FR-506 says. A damaged file is returned with its reason and is never
// replaced by an older one (spec FR-506). A scope that does not exist has none.
func (s *Store) Newest(n int) ([]Entry, error) {
	listed, err := s.List()
	if err != nil {
		return nil, err
	}
	dir := s.ScopeDir()
	var out []Entry
	for i := len(listed.Final) - 1; i >= 0 && len(out) < n; i-- {
		name := listed.Final[i]
		snap, _, reason := Read(dir, name, s.key)
		out = append(out, Entry{Name: name, Path: filepath.Join(dir.Display, name), Snapshot: snap, Reason: reason})
	}
	return out, nil
}

// validScan applies the rules of the scan schema that a comparison depends on: every required
// member is present (an absent list decodes as nil, and a snapshot always writes an empty one),
// and every enumerated value is one the schema names. A scan that fails would otherwise compare as
// though facts or findings had vanished.
func validScan(s facts.Scan) bool {
	if s.Schema != facts.ScanSchema || s.Tool.Name != "abri" || s.ScannedAt.IsZero() ||
		!slices.Contains([]string{"macos", "linux", "windows"}, s.Platform.OS) ||
		s.Agents == nil || s.Scope.ConfigHomes == nil || s.Scope.Projects == nil || s.Limitations == nil ||
		s.Sources == nil || s.Contexts == nil || s.Facts == nil || s.Findings == nil || s.Rules == nil ||
		s.Notices.Assessment == "" || s.Notices.Sensitive == "" {
		return false
	}
	for _, f := range s.Facts {
		if f.ID == "" || f.Attrs == nil || !slices.Contains(facts.Kinds(), f.Kind) || !validEvidence(f.Evidence.State) {
			return false
		}
	}
	for _, f := range s.Findings {
		if f.ID == "" || !validEvidence(f.Evidence) ||
			(f.Outcome != facts.OutcomeFinding && f.Outcome != facts.OutcomeUnknown) ||
			!slices.Contains([]facts.Severity{facts.SeverityInfo, facts.SeverityLow, facts.SeverityMedium, facts.SeverityHigh, facts.SeverityCritical}, f.Severity) {
			return false
		}
	}
	c := s.Changes
	return slices.Contains(facts.ComparableStates(), string(c.Comparable)) && c.Changes != nil && c.NotCompared != nil &&
		c.Findings.New != nil && c.Findings.Resolved != nil && c.Findings.Changed != nil && c.Limitations != nil
}

func validEvidence(s facts.EvidenceState) bool {
	return slices.Contains([]facts.EvidenceState{
		facts.EvidenceObserved, facts.EvidenceTested, facts.EvidenceConfigured, facts.EvidenceInferred, facts.EvidenceUnknown,
	}, s)
}

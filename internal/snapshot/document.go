package snapshot

import (
	"encoding/json"
	"fmt"

	"github.com/volodymyrdovhan/abri/internal/facts"
)

// Schema identifies the snapshot document (spec FR-503).
const Schema = "urn:abri:schema:snapshot:2"

// schemaFamily is the start of every snapshot schema name; another major version is a snapshot
// that cannot be compared, not a corrupt one.
const schemaFamily = "urn:abri:schema:snapshot:"

// Snapshot is a saved scan and what was kept beside it: the protected identities and how they
// were computed. Name and Observed say which file it came from, once it has been read.
type Snapshot struct {
	Scan       facts.Scan
	Identities facts.Identities
	// Scheme and NameList stamp the identities (spec FR-510).
	Scheme   int
	NameList string
}

// Document is the JSON form of a snapshot. Complete is its last member: a file that ends without
// it was not finished (spec FR-506). The identity records are this package's own: facts.Identity
// prints a constant everywhere, so nothing else can write a digest.
type Document struct {
	Schema          string                    `json:"schema"`
	ScopeKey        string                    `json:"scopeKey"`
	IdentityScheme  int                       `json:"identityScheme"`
	CredentialNames string                    `json:"credentialNames"`
	Scan            facts.Scan                `json:"scan"`
	Identities      map[string]identityRecord `json:"identities"`
	Complete        bool                      `json:"complete"`
}

// identityRecord is one stored identity.
type identityRecord struct {
	State         string `json:"state"`
	Reason        string `json:"reason,omitempty"`
	ContentHash   string `json:"contentHash,omitempty"`
	InstallCommit string `json:"installCommit,omitempty"`
}

// Marshal makes the bytes of a snapshot for a scope key. escape, when given, is applied to the
// encoded JSON so that no hidden character is written raw (the report's pass, ADR 0016). The
// document ends in one newline.
func Marshal(s Snapshot, key string, escape func([]byte) []byte) ([]byte, error) {
	doc := Document{
		Schema: Schema, ScopeKey: key, IdentityScheme: s.Scheme, CredentialNames: s.NameList,
		Scan: s.Scan, Identities: make(map[string]identityRecord, len(s.Identities)), Complete: true,
	}
	for id, identity := range s.Identities {
		doc.Identities[id] = identityRecord{
			State: string(identity.State()), Reason: string(identity.Reason()),
			ContentHash: identity.ContentHash(), InstallCommit: identity.InstallCommit(),
		}
	}
	data, err := json.MarshalIndent(doc, "", "  ")
	if err != nil {
		return nil, fmt.Errorf("encoding the snapshot: %w", err)
	}
	data = append(data, '\n')
	if escape != nil {
		data = escape(data)
	}
	return data, nil
}

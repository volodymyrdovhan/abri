package collect

import (
	"cmp"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"slices"

	"github.com/volodymyrdovhan/abri/internal/agents/claudecode"
	"github.com/volodymyrdovhan/abri/internal/facts"
)

// identityPrefix starts every hash input, so the scheme is part of what is hashed.
const identityPrefix = "abri-identity-1\x00"

// fileIdentity computes the protected identity of an instruction, rule, skill, agent or command
// file while its bytes are held: SHA-256 over the canonical reduced front matter followed by the
// unchanged body, or over the body alone when there is no front matter. A front matter block that
// cannot be reduced safely gives an unknown identity and never a raw hash of the file (spec
// FR-510). The result is sensitive: it goes only to the collector's table.
func fileIdentity(data []byte, names []string) facts.Identity {
	block, bodyStart, found, reason := splitFrontmatter(data)
	var reduced []byte
	if found {
		if reason != "" {
			return facts.NewIdentity(facts.ContentIdentityUnknown, facts.IdentityReasonFrontmatter, "", "")
		}
		var ok bool
		if reduced, ok = encodeFrontmatterBlock(block, names); !ok {
			return facts.NewIdentity(facts.ContentIdentityUnknown, facts.IdentityReasonFrontmatter, "", "")
		}
	}
	body := data
	if found {
		body = data[bodyStart:]
	}
	h := sha256.New()
	h.Write([]byte(identityPrefix))
	h.Write(binary.AppendUvarint(nil, uint64(len(reduced))))
	h.Write(reduced)
	h.Write(body)
	return facts.NewIdentity(facts.ContentIdentityObserved, "", hex.EncodeToString(h.Sum(nil)), "")
}

// keep adds an identity to the collector's table and returns its handle.
func (c *collector) keep(id facts.Identity) claudecode.IdentityRef {
	c.identities = append(c.identities, id)
	return claudecode.IdentityRef(len(c.identities))
}

// keepFile adds the identity of a file that was read once, or an unknown one when it was not read.
func (c *collector) keepFile(res bodyResult) claudecode.IdentityRef {
	if res.State != facts.StatePresent {
		return c.keep(facts.NewIdentity(facts.ContentIdentityUnknown, facts.IdentityReasonUnread, "", ""))
	}
	return c.keep(res.identity)
}

// aggregatePrefix starts every plugin aggregate hash input.
const aggregatePrefix = "abri-plugin-1\x00"

// pluginFile is a JSON file read in a plugin installation: its path below the installation and
// its bytes, held only until the aggregate is computed.
type pluginFile struct {
	rel  string
	data []byte
}

// pluginMember is one file the aggregate covers: a JSON file reduced with the plugin's credential
// names, or an instruction file with the identity already computed when it was read.
type pluginMember struct {
	rel  string
	file []byte
	id   facts.Identity
}

// identityAt returns the table entry a handle stands for, or an unknown one for the zero handle.
func (c *collector) identityAt(ref claudecode.IdentityRef) facts.Identity {
	if ref < 1 || int(ref) > len(c.identities) {
		return facts.NewIdentity(facts.ContentIdentityUnknown, facts.IdentityReasonMember, "", "")
	}
	return c.identities[ref-1]
}

// aggregate computes the plugin's identity from the files already read in its installation: the
// manifest and the hook and server definition files, reduced with the plugin's credential names
// (a declared sensitive option counts), and the skills, agents and commands, by their file
// identities. Members are sorted by path below the installation, so an installation that moves
// between versions keeps its identity when its files do not change. A member that cannot be
// reduced, or a stand-in for a place that could not be listed, makes the aggregate unknown
// (spec FR-510); other files in the installation are not covered, which the ADR states.
func (in *installation) aggregate() facts.Identity {
	names := in.credentialNames()
	members := make([]pluginMember, 0, len(in.files)+len(in.rec.Instructions))
	for _, f := range in.files {
		members = append(members, pluginMember{rel: f.rel, file: f.data})
	}
	for _, ins := range in.rec.Instructions {
		members = append(members, pluginMember{rel: ins.Key, id: in.r.c.identityAt(ins.Identity)})
	}
	slices.SortStableFunc(members, func(a, b pluginMember) int { return cmp.Compare(a.rel, b.rel) })

	h := sha256.New()
	h.Write([]byte(aggregatePrefix))
	for _, m := range members {
		part := ""
		if m.file != nil {
			enc, ok := encodeJSON(m.file, names)
			if !ok {
				return facts.NewIdentity(facts.ContentIdentityUnknown, facts.IdentityReasonConfiguration, "", "")
			}
			sum := sha256.Sum256(append([]byte(identityPrefix), enc...))
			part = hex.EncodeToString(sum[:])
		} else {
			if m.id.State() != facts.ContentIdentityObserved {
				return facts.NewIdentity(facts.ContentIdentityUnknown, facts.IdentityReasonMember, "", "")
			}
			part = m.id.ContentHash()
		}
		h.Write(binary.AppendUvarint(nil, uint64(len(m.rel))))
		h.Write([]byte(m.rel))
		h.Write(binary.AppendUvarint(nil, uint64(len(part))))
		h.Write([]byte(part))
	}
	return facts.NewIdentity(facts.ContentIdentityObserved, "", hex.EncodeToString(h.Sum(nil)), "")
}

// setAggregate records the aggregate identity of an installation.
func (r *pluginReader) setAggregate(rel string, id facts.Identity) {
	if r.aggregates == nil {
		r.aggregates = map[string]facts.Identity{}
	}
	r.aggregates[rel] = id
}

// identity combines an installation's aggregate with the install commit of one record. An
// installation that was never reached has no aggregate, so the identity is unknown.
func (r *pluginReader) identity(rel, commit string) facts.Identity {
	agg, ok := r.aggregates[rel]
	if !ok {
		return facts.NewIdentity(facts.ContentIdentityUnknown, facts.IdentityReasonUnread, "", "")
	}
	if agg.State() != facts.ContentIdentityObserved {
		return agg
	}
	return facts.NewIdentity(facts.ContentIdentityObserved, "", agg.ContentHash(), commit)
}

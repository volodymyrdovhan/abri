package collect

import "github.com/volodymyrdovhan/abri/internal/agents/reduce"

// The reductions are shared with the other agents (internal/agents/reduce); these are the names
// this package uses for them.
var (
	credentialNamed        = reduce.CredentialNamed
	normalise              = reduce.Normalise
	valueForm              = reduce.ValueForm
	hasCredentialReference = reduce.HasCredentialReference
	shellReference         = reduce.ShellReference
	forEachSegment         = reduce.ForEachSegment
	nameListFingerprint    = reduce.NameListFingerprint
)

type segment = reduce.Segment

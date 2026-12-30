package claudecode

import (
	"strings"

	"github.com/volodymyrdovhan/abri/internal/agents/reduce"
)

// ProtectIdentity is reduce.ProtectIdentity.
func ProtectIdentity(value string) string { return reduce.ProtectIdentity(value) }

// IdentityPlaceholder is reduce.IdentityPlaceholder.
const IdentityPlaceholder = reduce.IdentityPlaceholder

// Withheld reports whether a protected label held a hash-shaped value. Two such labels are equal
// whatever they replaced, so they are never used to join records: the join is unknown.
func Withheld(label string) bool { return strings.Contains(label, IdentityPlaceholder) }

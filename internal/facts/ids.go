package facts

import (
	"crypto/sha256"
	"encoding/hex"
)

// ShortID is a stable identifier for the given identity fields: the first 16 hex characters of
// the SHA-256 of the fields joined by NUL.
func ShortID(parts ...string) string {
	h := sha256.New()
	for i, p := range parts {
		if i > 0 {
			h.Write([]byte{0})
		}
		h.Write([]byte(p))
	}
	return hex.EncodeToString(h.Sum(nil))[:16]
}

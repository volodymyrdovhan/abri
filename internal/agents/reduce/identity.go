package reduce

import "regexp"

var hashShaped = regexp.MustCompile(`(?i)[0-9a-f]{7,}`)

// IdentityPlaceholder replaces every hash-shaped run in a plugin version, path or source
// descriptor before it reaches a fact, identifier or report (spec interim identity boundary).
// It carries neither the length nor the equality of what it replaced, so a comparison that needs
// the original is not decidable and its result is unknown.
const IdentityPlaceholder = "<identity>"

// ProtectIdentity replaces every run of at least seven hexadecimal characters with the constant
// placeholder. It is applied to a plugin value before it enters a fact, key, identifier or report.
func ProtectIdentity(value string) string {
	return hashShaped.ReplaceAllString(value, IdentityPlaceholder)
}

package safefs

// Limits bound what one read may cost (NFR-004).
type Limits struct {
	MaxFileBytes int64
	MaxHops      int
	// MaxEntries is the most entries one directory listing may hold.
	MaxEntries int
	// MaxDepth bounds directory levels below a verified root; zero leaves it unrestricted.
	MaxDepth int
}

// DefaultLimits are the NFR-004 defaults: 16 MiB per file, 8 symlink hops and 10,000 entries per
// directory.
var DefaultLimits = Limits{MaxFileBytes: 16 << 20, MaxHops: 8, MaxEntries: 10_000}

// withDefaults fills every unset field from DefaultLimits.
func (l Limits) withDefaults() Limits {
	if l.MaxFileBytes == 0 {
		l.MaxFileBytes = DefaultLimits.MaxFileBytes
	}
	if l.MaxHops == 0 {
		l.MaxHops = DefaultLimits.MaxHops
	}
	if l.MaxEntries == 0 {
		l.MaxEntries = DefaultLimits.MaxEntries
	}
	return l
}

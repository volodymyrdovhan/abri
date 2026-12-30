package snapshot

import (
	"errors"
	"fmt"
	"regexp"
	"slices"
	"strconv"
	"time"
)

// A final snapshot name is snapshot-<time>-<n>.json: the scan time in UTC with nanoseconds, in a
// fixed width, then a three-digit counter. Names compare by plain bytes in time order, then
// counter order, so the newest is the one that sorts last (spec FR-521). A temporary name is the
// one reportfile gives its temporary files. Every other entry in a scope directory is foreign.
var (
	finalName = regexp.MustCompile(`^snapshot-(\d{8}T\d{6}\.\d{9}Z)-(\d{3})\.json$`)
	tempName  = regexp.MustCompile(`^\.abri-[0-9a-f]{16}\.tmp$`)
)

// stampLayout is the time part of a final name, without its closing Z.
const stampLayout = "20060102T150405.000000000"

// maxCounter is the highest counter a final name carries.
const maxCounter = 999

// ErrNamesExhausted means the newest time in the scope already has the highest counter.
var ErrNamesExhausted = errors.New("snapshot names exhausted")

// IsFinal says whether a name is a final snapshot name.
func IsFinal(name string) bool { return finalName.MatchString(name) }

// IsTemp says whether a name is one of reportfile's temporary names.
func IsTemp(name string) bool { return tempName.MatchString(name) }

// Classified is the entries of a scope directory sorted by what they are.
type Classified struct {
	// Final holds the final snapshot names, oldest first.
	Final []string
	// Temp and Foreign count the temporary and the other entries, which are never read, never
	// removed and never a baseline.
	Temp, Foreign int
}

// Classify sorts the names found in a scope directory.
func Classify(names []string) Classified {
	var c Classified
	for _, name := range names {
		switch {
		case IsFinal(name):
			c.Final = append(c.Final, name)
		case IsTemp(name):
			c.Temp++
		default:
			c.Foreign++
		}
	}
	slices.Sort(c.Final)
	return c
}

// NextName gives the name for a new snapshot of a scan made at `at`, among the final names that
// exist. It orders after every existing name: when the scan time does not order after the newest
// name (the clock moved back, or two scans share a nanosecond), it uses the newest name's time
// with the next counter.
func NextName(at time.Time, existing []string) (string, error) {
	stamp := at.UTC().Format(stampLayout) + "Z"
	counter := 0
	if len(existing) > 0 {
		newest := slices.Max(existing)
		m := finalName.FindStringSubmatch(newest)
		if m == nil {
			return "", fmt.Errorf("%q is not a snapshot name", newest)
		}
		if stamp <= m[1] {
			n, _ := strconv.Atoi(m[2])
			if n >= maxCounter {
				return "", ErrNamesExhausted
			}
			stamp, counter = m[1], n+1
		}
	}
	return fmt.Sprintf("snapshot-%s-%03d.json", stamp, counter), nil
}

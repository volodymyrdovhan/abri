package interpret

import (
	"net/netip"
	"regexp"
	"strings"
)

// hostPattern is a parsed sandbox or WebFetch domain entry (spec FR-222). The forms are the
// documented ones: a host name, `*.suffix` for subdomains at any depth, a bare `*`, an IPv4
// literal or a bracketed IPv6 literal, each with an optional `:port`. Anything else is unparsed:
// it is kept as a destination as written and never removes or is removed by another entry.
type hostPattern struct {
	text string
	// host is lower case without a trailing dot; for a wildcard it is the suffix.
	host string
	port string
	// wild: `*.host`; all: a bare `*`.
	wild, all bool
	unparsed  bool
}

// parseDomain parses one entry. It compares text only: no address is resolved and nothing is
// looked up.
func parseDomain(entry string) hostPattern {
	p := hostPattern{text: entry}
	s := strings.TrimSpace(entry)
	if s == "*" {
		p.all = true
		return p
	}
	host, port := s, ""
	switch {
	case strings.HasPrefix(s, "["):
		end := strings.Index(s, "]")
		if end < 0 {
			p.unparsed = true
			return p
		}
		host, port = s[:end+1], strings.TrimPrefix(s[end+1:], ":")
		if _, err := netip.ParseAddr(strings.Trim(host, "[]")); err != nil || (s[end+1:] != "" && !strings.HasPrefix(s[end+1:], ":")) {
			p.unparsed = true
			return p
		}
	case strings.Count(s, ":") == 1:
		host, port, _ = strings.Cut(s, ":")
	case strings.Contains(s, ":"):
		p.unparsed = true
		return p
	}
	if port != "" && !allDigits(port) {
		p.unparsed = true
		return p
	}
	if suffix, ok := strings.CutPrefix(host, "*."); ok {
		p.wild, host = true, suffix
	}
	host = strings.TrimSuffix(strings.ToLower(host), ".")
	if host == "" || strings.Contains(host, "..") || (!strings.HasPrefix(host, "[") && !hostName.MatchString(host)) {
		p.unparsed = true
		return p
	}
	p.host, p.port = host, port
	return p
}

// hostName is the characters a host name or IPv4 literal may hold; anything else is unparsed.
var hostName = regexp.MustCompile(`^[a-z0-9_.-]+$`)

func allDigits(s string) bool {
	for _, r := range s {
		if r < '0' || r > '9' {
			return false
		}
	}
	return s != ""
}

// denyIndex finds the denied entries that cover an allowed entry without comparing every pair: a
// denied host name, a denied wildcard suffix or a denied star, each with the ports it covers ("" for
// any port).
type denyIndex struct {
	exact, wild map[string]map[string]bool
	all         map[string]bool
}

func newDenyIndex(denied []string) denyIndex {
	d := denyIndex{exact: map[string]map[string]bool{}, wild: map[string]map[string]bool{}, all: map[string]bool{}}
	add := func(m map[string]map[string]bool, host, port string) {
		if m[host] == nil {
			m[host] = map[string]bool{}
		}
		m[host][port] = true
	}
	for _, entry := range denied {
		switch p := parseDomain(entry); {
		case p.unparsed:
		case p.all:
			d.all[p.port] = true
		case p.wild:
			add(d.wild, p.host, p.port)
		default:
			add(d.exact, p.host, p.port)
		}
	}
	return d
}

// covers reports whether a denied entry covers all of the allowed entry. A deny that covers only
// part of it (an exact host under a wildcard, anything under `*`) does not, and an unparsed entry
// on either side never covers.
func (d denyIndex) covers(a hostPattern) bool {
	if a.unparsed {
		return false
	}
	hit := func(ports map[string]bool) bool { return ports[""] || ports[a.port] }
	if hit(d.all) {
		return true
	}
	if a.all {
		return false
	}
	if !a.wild && hit(d.exact[a.host]) {
		return true
	}
	// A wildcard covers the suffix itself only for a wildcard allow, and every proper subdomain.
	if a.wild && hit(d.wild[a.host]) {
		return true
	}
	for rest := a.host; ; {
		_, after, ok := strings.Cut(rest, ".")
		if !ok {
			return false
		}
		if hit(d.wild[after]) {
			return true
		}
		rest = after
	}
}

// effectiveDomains removes from the allowed entries those wholly covered by a denied entry, and
// reports whether an allowed entry still reaches every host. The remaining entries are returned
// as written, in order.
func effectiveDomains(allowed, denied []string) (remaining []string, unrestricted bool) {
	index := newDenyIndex(denied)
	for _, a := range allowed {
		pa := parseDomain(a)
		if index.covers(pa) {
			continue
		}
		remaining = append(remaining, a)
		unrestricted = unrestricted || (pa.all && pa.port == "")
	}
	return remaining, unrestricted
}

package interpret

import (
	"slices"
	"strconv"
	"testing"
)

func TestParseDomain(t *testing.T) {
	tests := []struct {
		in   string
		want hostPattern
	}{
		{"github.com", hostPattern{host: "github.com"}},
		{"GitHub.COM.", hostPattern{host: "github.com"}},
		{"*.npmjs.org", hostPattern{host: "npmjs.org", wild: true}},
		{"api.example.com:443", hostPattern{host: "api.example.com", port: "443"}},
		{"*.example.com:8080", hostPattern{host: "example.com", port: "8080", wild: true}},
		{"*", hostPattern{all: true}},
		{"10.0.0.1", hostPattern{host: "10.0.0.1"}},
		{"10.0.0.1:80", hostPattern{host: "10.0.0.1", port: "80"}},
		{"[::1]", hostPattern{host: "[::1]"}},
		{"[::1]:443", hostPattern{host: "[::1]", port: "443"}},
		{"::1", hostPattern{unparsed: true}},
		{"[::1", hostPattern{unparsed: true}},
		{"[::1]x", hostPattern{unparsed: true}},
		{"[not-an-address]", hostPattern{unparsed: true}},
		{"example.*", hostPattern{unparsed: true}},
		{"ex*mple.com", hostPattern{unparsed: true}},
		{"host:port", hostPattern{unparsed: true}},
		{"https://user@host.example", hostPattern{unparsed: true}},
		{"", hostPattern{unparsed: true}},
		{"a..b", hostPattern{unparsed: true}},
		{"\x1b[31mred.example", hostPattern{unparsed: true}},
	}
	for _, tt := range tests {
		t.Run(tt.in, func(t *testing.T) {
			got := parseDomain(tt.in)
			got.text = ""
			if got != tt.want {
				t.Errorf("parseDomain(%q) = %+v, want %+v", tt.in, got, tt.want)
			}
		})
	}
}

func TestDenyIndex(t *testing.T) {
	tests := []struct {
		name        string
		deny, allow string
		want        bool
	}{
		{"same host", "a.example", "a.example", true},
		{"other host", "b.example", "a.example", false},
		{"wildcard deny covers a subdomain", "*.example", "a.example", true},
		{"wildcard deny does not cover the apex", "*.example", "example", false},
		{"wildcard deny covers a deeper wildcard", "*.example", "*.a.example", true},
		{"wildcard deny covers the same wildcard", "*.example", "*.example", true},
		{"exact deny does not cover a wildcard allow", "a.example", "*.example", false},
		{"everything denied", "*", "*.example", true},
		{"a narrow deny under star leaves the route", "a.example", "*", false},
		{"a wildcard deny under star leaves the route", "*.example", "*", false},
		{"port-specific deny does not cover any port", "a.example:443", "a.example", false},
		{"port-specific deny covers that port", "a.example:443", "a.example:443", true},
		{"deny without a port covers a port", "a.example", "a.example:443", true},
		{"deny of another port", "a.example:80", "a.example:443", false},
		{"ipv6", "[::1]", "[::1]", true},
		{"ipv6 port", "[::1]:443", "[::1]", false},
		{"unparsed deny covers nothing", "ex*mple.com", "example.com", false},
		{"unparsed allow is never removed", "example.com", "example.*", false},
		{"case and trailing dot", "A.Example.", "a.example", true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := newDenyIndex([]string{tt.deny}).covers(parseDomain(tt.allow)); got != tt.want {
				t.Errorf("deny %q covers %q = %v, want %v", tt.deny, tt.allow, got, tt.want)
			}
		})
	}
}

func TestEffectiveDomains(t *testing.T) {
	t.Run("star with a narrow deny stays unrestricted", func(t *testing.T) {
		rem, open := effectiveDomains([]string{"*"}, []string{"bad.example"})
		if !open || !slices.Equal(rem, []string{"*"}) {
			t.Errorf("remaining %v, unrestricted %v", rem, open)
		}
	})
	t.Run("an allowed host that is also denied is removed", func(t *testing.T) {
		rem, open := effectiveDomains([]string{"a.example", "b.example"}, []string{"a.example"})
		if open || !slices.Equal(rem, []string{"b.example"}) {
			t.Errorf("remaining %v, unrestricted %v", rem, open)
		}
	})
	t.Run("star denied entirely", func(t *testing.T) {
		rem, open := effectiveDomains([]string{"*"}, []string{"*"})
		if open || len(rem) != 0 {
			t.Errorf("remaining %v, unrestricted %v", rem, open)
		}
	})
	t.Run("a star with a port is not unrestricted", func(t *testing.T) {
		_, open := effectiveDomains([]string{"*:443"}, nil)
		if open {
			t.Error("*:443 is not a bare star")
		}
	})
	t.Run("an unparsed allowed entry stays a destination", func(t *testing.T) {
		rem, _ := effectiveDomains([]string{"example.*"}, []string{"example.com"})
		if !slices.Equal(rem, []string{"example.*"}) {
			t.Errorf("remaining %v", rem)
		}
	})
}

func TestEffectiveDomainsIsLinear(t *testing.T) {
	allowed := make([]string, 50_000)
	denied := make([]string, 50_000)
	for i := range allowed {
		allowed[i] = "h" + strconv.Itoa(i) + ".example"
		denied[i] = "*.d" + strconv.Itoa(i) + ".example"
	}
	if rem, _ := effectiveDomains(allowed, denied); len(rem) != len(allowed) {
		t.Fatalf("remaining = %d", len(rem))
	}
	rem, _ := effectiveDomains([]string{"a.b.example", "b.example"}, []string{"*.example"})
	if len(rem) != 0 {
		t.Errorf("a wildcard deny covers subdomains at any depth: %v", rem)
	}
}

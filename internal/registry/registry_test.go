package registry

import (
	"compress/gzip"
	"context"
	"crypto/x509"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/volodymyrdovhan/abri/internal/facts"
	"github.com/volodymyrdovhan/abri/internal/latest"
)

// No test here reaches a real registry: the transport dials the in-process server whatever host a
// request names.

type fake struct {
	server   *httptest.Server
	mu       sync.Mutex
	requests []string
	headers  []http.Header
	now      int
	peak     int
}

func newFake(t *testing.T, handle http.HandlerFunc) *fake {
	t.Helper()
	f := &fake{}
	f.server = httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		f.mu.Lock()
		f.requests = append(f.requests, r.Method+" "+r.Host+r.URL.RequestURI())
		f.headers = append(f.headers, r.Header.Clone())
		f.now++
		f.peak = max(f.peak, f.now)
		f.mu.Unlock()
		defer func() { f.mu.Lock(); f.now--; f.mu.Unlock() }()
		handle(w, r)
	}))
	t.Cleanup(f.server.Close)
	return f
}

func (f *fake) client() *Client {
	transport := Transport()
	address := f.server.Listener.Addr().String()
	transport.DialContext = func(ctx context.Context, network, _ string) (net.Conn, error) {
		var d net.Dialer
		return d.DialContext(ctx, network, address)
	}
	roots := x509.NewCertPool()
	roots.AddCert(f.server.Certificate())
	// The test certificate names example.com.
	transport.TLSClientConfig.RootCAs, transport.TLSClientConfig.ServerName = roots, "example.com"
	return NewWithTransport(transport)
}

func npm(name string) latest.Package { return latest.Package{Registry: facts.RegistryNPM, Name: name} }

func pypi(name string) latest.Package {
	return latest.Package{Registry: facts.RegistryPyPI, Name: name}
}

// TestFR009Requests checks the exact requests and headers, with proxy variables set.
func TestFR009Requests(t *testing.T) {
	for _, name := range []string{"HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY", "http_proxy", "https_proxy"} {
		t.Setenv(name, "http://user:secret@127.0.0.1:1")
	}
	f := newFake(t, func(w http.ResponseWriter, r *http.Request) {
		http.SetCookie(w, &http.Cookie{Name: "c", Value: "v"})
		if r.Host == latest.PyPIHost {
			_, _ = fmt.Fprint(w, `{"info":{"name":"Some_Tool","version":"2.0","yanked":false},"releases":{}}`)
			return
		}
		_, _ = fmt.Fprint(w, `{"name":"@scope/a","version":"1.2.3","scripts":{"x":"y"}}`)
	})
	c := f.client()
	got := c.Fetch(t.Context(), []latest.Package{npm("@scope/a"), pypi("some-tool")})
	got2 := c.Fetch(t.Context(), []latest.Package{npm("@scope/a")})
	if got[npm("@scope/a")] != (latest.Answer{Version: "1.2.3"}) || got[pypi("some-tool")] != (latest.Answer{Version: "2.0"}) || got2[npm("@scope/a")].Version != "1.2.3" {
		t.Fatalf("%v %v", got, got2)
	}
	slices.Sort(f.requests)
	want := []string{"GET pypi.org/pypi/some-tool/json", "GET registry.npmjs.org/@scope/a/latest", "GET registry.npmjs.org/@scope/a/latest"}
	if !slices.Equal(f.requests, want) {
		t.Fatalf("requests %v, want %v", f.requests, want)
	}
	for _, h := range f.headers {
		delete(h, "Connection")
		if len(h) != 1 || h.Get("User-Agent") != "abri" {
			t.Fatalf("headers %v: only the fixed User-Agent may be sent", h)
		}
	}
}

// TestFR011Failures checks that every failure is unknown with its reason and no version.
func TestFR011Failures(t *testing.T) {
	ok := `{"name":"a","version":"1.0.0"}`
	pad := func(n int) string { return ok + strings.Repeat(" ", n-len(ok)) }
	tests := []struct {
		name   string
		pkg    latest.Package
		handle http.HandlerFunc
		want   latest.Answer
	}{
		{"redirect", npm("a"), func(w http.ResponseWriter, r *http.Request) {
			http.Redirect(w, r, "https://evil.example/", http.StatusMovedPermanently)
		}, latest.Answer{Reason: facts.FailRedirect}},
		{"404", npm("a"), func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusNotFound) }, latest.Answer{Reason: facts.FailNotFound}},
		{"429", npm("a"), func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusTooManyRequests) }, latest.Answer{Reason: facts.FailStatus}},
		{"500", npm("a"), func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusInternalServerError) }, latest.Answer{Reason: facts.FailStatus}},
		{"slow", npm("a"), func(_ http.ResponseWriter, r *http.Request) { <-r.Context().Done() }, latest.Answer{Reason: facts.FailTimeout}},
		{"truncated", npm("a"), func(w http.ResponseWriter, _ *http.Request) {
			w.Header().Set("Content-Length", "100")
			_, _ = w.Write([]byte(ok))
		}, latest.Answer{Reason: facts.FailNetwork}},
		{"not JSON", npm("a"), func(w http.ResponseWriter, _ *http.Request) { _, _ = w.Write([]byte("<html>")) }, latest.Answer{Reason: facts.FailMalformed}},
		{"no version", npm("a"), func(w http.ResponseWriter, _ *http.Request) { _, _ = w.Write([]byte(`{"name":"a"}`)) }, latest.Answer{Reason: facts.FailMalformed}},
		{"gzip", npm("a"), func(w http.ResponseWriter, _ *http.Request) {
			w.Header().Set("Content-Encoding", "gzip")
			z := gzip.NewWriter(w)
			_, _ = z.Write([]byte(pad(maxNPMBytes / 2)))
			_ = z.Close()
		}, latest.Answer{Reason: facts.FailMalformed}},
		{"wrong name", npm("a"), func(w http.ResponseWriter, _ *http.Request) { _, _ = w.Write([]byte(`{"name":"b","version":"1.0.0"}`)) }, latest.Answer{Reason: facts.FailWrongName}},
		{"yanked", pypi("a"), func(w http.ResponseWriter, _ *http.Request) {
			_, _ = w.Write([]byte(`{"info":{"name":"a","version":"1.0","yanked":true}}`))
		}, latest.Answer{Reason: facts.FailYanked}},
		{"npm at the limit", npm("a"), func(w http.ResponseWriter, _ *http.Request) { _, _ = w.Write([]byte(pad(maxNPMBytes))) }, latest.Answer{Version: "1.0.0"}},
		{"npm over the limit", npm("a"), func(w http.ResponseWriter, _ *http.Request) { _, _ = w.Write([]byte(pad(maxNPMBytes + 1))) }, latest.Answer{Reason: facts.FailTooLarge}},
		{"pypi over the limit", pypi("a"), func(w http.ResponseWriter, _ *http.Request) { _, _ = w.Write([]byte(pad(maxPyPIBytes + 1))) }, latest.Answer{Reason: facts.FailTooLarge}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			f := newFake(t, tt.handle)
			c := f.client()
			c.requestTimeout = 2 * time.Second
			if got := c.Fetch(t.Context(), []latest.Package{tt.pkg})[tt.pkg]; got != tt.want {
				t.Fatalf("got %+v, want %+v", got, tt.want)
			}
			f.mu.Lock()
			defer f.mu.Unlock()
			if len(f.requests) != 1 {
				t.Fatalf("no retry and no redirect: %v", f.requests)
			}
		})
	}
}

func TestFR011TLSFailure(t *testing.T) {
	f := newFake(t, func(http.ResponseWriter, *http.Request) { t.Error("the request reached an untrusted server") })
	transport := Transport()
	address := f.server.Listener.Addr().String()
	transport.DialContext = func(ctx context.Context, network, _ string) (net.Conn, error) {
		var d net.Dialer
		return d.DialContext(ctx, network, address)
	}
	got := NewWithTransport(transport).Fetch(t.Context(), []latest.Package{npm("a")})
	if got[npm("a")] != (latest.Answer{Reason: facts.FailTLS}) {
		t.Fatalf("%+v", got)
	}
}

// TestFR010Bounds checks the peak of four requests and the total deadline.
func TestFR010Bounds(t *testing.T) {
	f := newFake(t, func(_ http.ResponseWriter, r *http.Request) { <-r.Context().Done() })
	c := f.client()
	c.totalTimeout = time.Second
	var packages []latest.Package
	for i := range 20 {
		packages = append(packages, npm(fmt.Sprintf("p%d", i)))
	}
	got := c.Fetch(t.Context(), packages)
	if len(got) != len(packages) {
		t.Fatalf("%d answers", len(got))
	}
	for p, a := range got {
		if a != (latest.Answer{Reason: facts.FailDeadline}) {
			t.Fatalf("%v: %+v", p, a)
		}
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.peak != parallel || len(f.requests) != parallel {
		t.Fatalf("peak %d, %d requests: nothing is started after the deadline", f.peak, len(f.requests))
	}
}

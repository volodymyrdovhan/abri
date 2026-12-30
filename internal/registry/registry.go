// Package registry asks the public npm registry and PyPI for the latest version of a package. It
// is the only package of this module that imports networking code, and only cmd/abri imports it
// (spec v0.1-12 FR-016, ADR 0021). It sends a package name and nothing else.
package registry

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"net/url"
	"sync"
	"time"

	"github.com/volodymyrdovhan/abri/internal/facts"
	"github.com/volodymyrdovhan/abri/internal/latest"
)

// Bounds of one run (FR-010).
const (
	parallel       = 4
	requestTimeout = 10 * time.Second
	totalTimeout   = 60 * time.Second
	maxNPMBytes    = 1 << 20
	maxPyPIBytes   = 8 << 20
)

// userAgent is all a registry is told about the client.
const userAgent = "abri"

// Client asks the two registries.
type Client struct {
	transport      http.RoundTripper
	requestTimeout time.Duration
	totalTimeout   time.Duration
}

// New returns a client that honours no proxy variable, keeps no connection, sends no cookie,
// credential or client certificate, asks for no compression and follows no redirect.
func New() *Client {
	return NewWithTransport(Transport())
}

// Transport is the transport New uses.
func Transport() *http.Transport {
	return &http.Transport{
		Proxy:              nil,
		DisableKeepAlives:  true,
		DisableCompression: true,
		TLSClientConfig:    &tls.Config{MinVersion: tls.VersionTLS12},
	}
}

// NewWithTransport is New over another transport, so that tests can send the requests to a server
// of their own. The addresses asked stay the same.
func NewWithTransport(t http.RoundTripper) *Client {
	return &Client{transport: t, requestTimeout: requestTimeout, totalTimeout: totalTimeout}
}

// Fetch asks once for each package, at most four at a time, and returns what each registry said.
// A package that was not finished, or not started, before the total deadline is unknown with that
// reason.
func (c *Client) Fetch(ctx context.Context, packages []latest.Package) map[latest.Package]latest.Answer {
	ctx, cancel := context.WithTimeout(ctx, c.totalTimeout)
	defer cancel()
	out := make(map[latest.Package]latest.Answer, len(packages))
	var mu sync.Mutex
	var wg sync.WaitGroup
	slots := make(chan struct{}, parallel)
	for _, p := range packages {
		select {
		case slots <- struct{}{}:
		case <-ctx.Done():
		}
		if ctx.Err() != nil {
			mu.Lock()
			out[p] = latest.Answer{Reason: facts.FailDeadline}
			mu.Unlock()
			continue
		}
		wg.Add(1)
		go func() {
			defer func() { <-slots; wg.Done() }()
			a := c.one(ctx, p)
			mu.Lock()
			out[p] = a
			mu.Unlock()
		}()
	}
	wg.Wait()
	return out
}

// address is the one URL asked for a package. A name has passed the registry's grammar, so it
// holds no "..", query or fragment.
func address(p latest.Package) (*url.URL, int64, bool) {
	switch p.Registry {
	case facts.RegistryNPM:
		return &url.URL{Scheme: "https", Host: latest.NPMHost, Path: "/" + p.Name + "/latest"}, maxNPMBytes, true
	case facts.RegistryPyPI:
		return &url.URL{Scheme: "https", Host: latest.PyPIHost, Path: "/pypi/" + p.Name + "/json"}, maxPyPIBytes, true
	}
	return nil, 0, false
}

func (c *Client) one(total context.Context, p latest.Package) latest.Answer {
	target, limit, ok := address(p)
	if !ok {
		return latest.Answer{Reason: facts.FailMalformed}
	}
	ctx, cancel := context.WithTimeout(total, c.requestTimeout)
	defer cancel()
	failed := func(err error) latest.Answer { return latest.Answer{Reason: reason(total, ctx, err)} }
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, target.String(), nil)
	if err != nil {
		return latest.Answer{Reason: facts.FailMalformed}
	}
	req.Header.Set("User-Agent", userAgent)
	// The transport is called directly: it follows no redirect and keeps no cookie.
	resp, err := c.transport.RoundTrip(req)
	if err != nil {
		return failed(err)
	}
	defer func() { _ = resp.Body.Close() }()
	switch {
	case resp.StatusCode == http.StatusNotFound:
		return latest.Answer{Reason: facts.FailNotFound}
	case resp.StatusCode >= 300 && resp.StatusCode < 400:
		return latest.Answer{Reason: facts.FailRedirect}
	case resp.StatusCode != http.StatusOK:
		return latest.Answer{Reason: facts.FailStatus}
	}
	data, err := io.ReadAll(io.LimitReader(resp.Body, limit+1))
	if err != nil {
		return failed(err)
	}
	if int64(len(data)) > limit {
		return latest.Answer{Reason: facts.FailTooLarge}
	}
	return decode(p, data)
}

// decode takes the two or three members that matter from an answer.
func decode(p latest.Package, data []byte) latest.Answer {
	type release struct {
		Name    string `json:"name"`
		Version string `json:"version"`
		Yanked  bool   `json:"yanked"`
	}
	var got release
	switch p.Registry {
	case facts.RegistryPyPI:
		var doc struct {
			Info release `json:"info"`
		}
		if json.Unmarshal(data, &doc) != nil {
			return latest.Answer{Reason: facts.FailMalformed}
		}
		got = doc.Info
	default:
		if json.Unmarshal(data, &got) != nil {
			return latest.Answer{Reason: facts.FailMalformed}
		}
	}
	switch {
	case got.Name == "" || got.Version == "":
		return latest.Answer{Reason: facts.FailMalformed}
	case !sameName(p, got.Name):
		return latest.Answer{Reason: facts.FailWrongName}
	case p.Registry == facts.RegistryPyPI && got.Yanked:
		return latest.Answer{Reason: facts.FailYanked}
	}
	return latest.Answer{Version: got.Version}
}

func sameName(p latest.Package, name string) bool {
	if p.Registry == facts.RegistryPyPI {
		normalised, ok := latest.NormalisePyPI(name)
		return ok && p.Name == normalised
	}
	return p.Name == name
}

// reason classes a transport error. Its text, which may quote what a server sent, is dropped.
func reason(total, request context.Context, err error) facts.LatestReason {
	var certificate *tls.CertificateVerificationError
	var record tls.RecordHeaderError
	var alert tls.AlertError
	var timeout net.Error
	switch {
	case total.Err() != nil:
		return facts.FailDeadline
	case request.Err() != nil, errors.As(err, &timeout) && timeout.Timeout():
		return facts.FailTimeout
	case errors.As(err, &certificate), errors.As(err, &record), errors.As(err, &alert):
		return facts.FailTLS
	}
	return facts.FailNetwork
}

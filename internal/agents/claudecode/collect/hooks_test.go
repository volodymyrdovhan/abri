package collect

import (
	"encoding/json"
	"fmt"
	"strings"
	"testing"

	"github.com/volodymyrdovhan/abri/internal/agents/claudecode"
	"github.com/volodymyrdovhan/abri/internal/facts"
)

func TestHookPositionalCredentialReduction(t *testing.T) {
	const secret = "hookBareSecret6tV5"
	raw := `{"type":"command","command":"npx ${API_TOKEN:-` + secret + `}","args":["${API_TOKEN:-` + secret + `}"]}`
	got := decodeHook(json.RawMessage(raw), []string{"*TOKEN*"})
	if text := fmt.Sprintf("%+v", got); strings.Contains(text, secret) {
		t.Fatalf("credential retained in reduced hook: %s", text)
	}
	if len(got.Credentials) != 2 {
		t.Fatalf("credential metadata: %+v", got.Credentials)
	}
}

func TestHookReductionAndLimits(t *testing.T) {
	s := decode(facts.ScopeUser, `{"hooks":{"PreToolUse":[{"matcher":"Read","hooks":[{"type":"http","url":"https://example.test/private-path?token=private-query","headers":{"Authorization":"Bearer $API_TOKEN"}}]}]},"allowedHttpHookUrls":["https://example.test/private-pattern"]}`)
	if s.Hooks.State != facts.StatePresent || len(s.Hooks.Items) != 1 || s.Hooks.Items[0].Matcher != "Read" || s.Hooks.Items[0].Endpoint.Host != "example.test" {
		t.Fatalf("hook: %+v", s.Hooks)
	}
	if got := s.Hooks.Items[0].Headers; len(got) != 1 || got[0].Form != claudecode.FormTemplatedReference || !got[0].CredentialNamed {
		t.Fatalf("header form: %+v", got)
	}
	if len(s.HTTPHookURLs.Items) != 1 || s.HTTPHookURLs.Items[0].PathClass != "specific" {
		t.Fatalf("policy: %+v", s.HTTPHookURLs)
	}
	if got := safeHookMatcher("Read|" + strings.Repeat("secret", 5)); got != "unknown" {
		t.Fatalf("unsafe matcher retained: %q", got)
	}
	bad := decode(facts.ScopeUser, `{"hooks":[],"allowedHttpHookUrls":3}`)
	if bad.Hooks.State != facts.StateUnknown || bad.HTTPHookURLs.State != facts.StateUnknown {
		t.Fatalf("malformed settings: %+v %+v", bad.Hooks, bad.HTTPHookURLs)
	}
}

func TestHookBoundaries(t *testing.T) {
	for _, tc := range []struct {
		count int
		state facts.State
	}{{10_000, facts.StatePresent}, {10_001, facts.StateUnknown}} {
		groups := strings.TrimSuffix(strings.Repeat(`{"hooks":[{"type":"command","command":"true"}]},`, tc.count), ",")
		raw := `{"PreToolUse":[` + groups + `]}`
		got := decodeHooks([]byte(raw), "source", facts.ScopeUser, nil)
		if got.State != tc.state || tc.state == facts.StateUnknown && got.Reason != facts.ReasonOverLimit {
			t.Errorf("%d groups: %s (%s)", tc.count, got.State, got.Reason)
		}
	}
	for _, tc := range []struct {
		levels int
		state  facts.State
	}{{32, facts.StatePresent}, {33, facts.StateUnknown}} {
		got := decode(facts.ScopeUser, nestedState(tc.levels))
		if got.State != tc.state || tc.state == facts.StateUnknown && got.Reason != facts.ReasonOverLimit {
			t.Errorf("%d levels: %s (%s)", tc.levels, got.State, got.Reason)
		}
	}
}

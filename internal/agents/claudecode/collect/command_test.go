package collect

import (
	"fmt"
	"strings"
	"testing"

	"github.com/volodymyrdovhan/abri/internal/agents/claudecode"
)

func TestCredentialMetadataDropsValues(t *testing.T) {
	patterns := []string{"*TOKEN*", "*PASSWORD*"}
	entries := commandCredentials([]string{"run", "--token", "private-sentinel", "OTHER=${API_TOKEN:-fallback-secret}"}, patterns)
	entries = append(entries, urlCredentials("https://user:private-sentinel@example.test/path?token=${API_TOKEN:-fallback-secret}", patterns)...)
	if len(entries) != 4 || entries[0].Form != claudecode.FormLiteral || entries[1].Form != claudecode.FormReferenceDefault || entries[2].Name != "url-userinfo" || entries[3].Form != claudecode.FormReferenceDefault {
		t.Fatalf("forms = %+v", entries)
	}
	if got := fmt.Sprintf("%+v", entries); strings.Contains(got, "private-sentinel") || strings.Contains(got, "fallback-secret") {
		t.Fatalf("value retained: %s", got)
	}
}

func TestCommandAndQueryLimitsRemainUnknown(t *testing.T) {
	got := textCommandCredentials(strings.Repeat("x ", maxExtensionEntries+1), nil)
	if len(got) != 1 || got[0].Form != claudecode.FormUnknown {
		t.Fatalf("over-limit command: %+v", got)
	}
	got = urlCredentials("https://example.invalid/?"+strings.Repeat("x=1&", maxExtensionEntries+1), nil)
	if len(got) != 1 || got[0].Form != claudecode.FormUnknown {
		t.Fatalf("over-limit query: %+v", got)
	}
}

func TestReduceRule(t *testing.T) {
	names := []string{"*TOKEN*", "*PASSWORD*", "*API_KEY*", "*AUTH*", "COOKIE"}
	const secret = "s3cr3tSentinel"
	tests := []struct {
		name, in, want string
	}{
		{"assignment", "Bash(API_TOKEN=" + secret + " curl *)", "Bash(API_TOKEN=<literal> curl *)"},
		{"flag equals", "Bash(deploy --api-key=" + secret + " *)", "Bash(deploy --api-key=<literal> *)"},
		{"flag then value", "Bash(deploy --password " + secret + " now)", "Bash(deploy --password <literal> now)"},
		{"flag then dash value", "Bash(deploy --token -" + secret + " now)", "Bash(deploy --token <literal> now)"},
		{"quoted header", `Bash(curl -H "Authorization: Bearer ` + secret + `" *)`, `Bash(curl -H "Authorization: <literal>" *)`},
		{"cookie header", `Bash(curl -H 'Cookie: sid=` + secret + `' *)`, `Bash(curl -H 'Cookie: <literal>' *)`},
		{"url password", "Bash(git clone https://user:" + secret + "@example.invalid/r.git)", "Bash(git clone https://<literal>@example.invalid/r.git)"},
		{"multiple at signs", "Bash(curl https://user:other@" + secret + "@example.invalid/)", "Bash(curl https://<literal>@example.invalid/)"},
		{"url user only", "Bash(git clone ssh://git@example.invalid/r.git)", "Bash(git clone ssh://<literal>@example.invalid/r.git)"},
		{"query parameter", "WebFetch(https://example.invalid/x?api_key=" + secret + "&page=2)", "WebFetch(https://example.invalid/x?api_key=<literal>&page=2)"},
		{"quoted value with blanks", `Bash(run --token "a b ` + secret + `" x)`, "Bash(run --token <literal> x)"},
		{"reference", "Bash(deploy --token $DEPLOY_TOKEN)", "Bash(deploy --token <reference>)"},
		{"reference default", "Bash(deploy --token ${DEPLOY_TOKEN:-" + secret + "})", "Bash(deploy --token <reference-with-default>)"},
		{"nested reference", "Bash(deploy --token ${DEPLOY_TOKEN:-${OTHER}})", "Bash(deploy --token <unknown>)"},
		{"credential reference in ordinary assignment", "Bash(run OTHER=${API_TOKEN:-" + secret + "})", "Bash(run OTHER=<reference-with-default>)"},
		{"credential reference in ordinary query", "WebFetch(https://example.invalid/?key=${API_TOKEN:-" + secret + "})", "WebFetch(https://example.invalid/?key=<reference-with-default>)"},
		{"bare credential default", "Bash(run ${API_TOKEN:-" + secret + "})", "Bash(run <reference-with-default>)"},
		{"encoded query name", "WebFetch(https://example.invalid/?api%5Fkey=" + secret + ")", "WebFetch(https://example.invalid/?api%5Fkey=<literal>)"},
		{"malformed query name", "WebFetch(https://example.invalid/?api%ZZkey=" + secret + ")", "WebFetch(https://example.invalid/?api%ZZkey=<unknown>)"},
		{"bearer reference", `Bash(curl -H "Authorization: Bearer ${API_TOKEN}" *)`, `Bash(curl -H "Authorization: <templated-reference>" *)`},
		{"empty", `Bash(deploy --token= x)`, "Bash(deploy --token=<empty> x)"},
		{"wildcard kept", "Bash(deploy --token * now)", "Bash(deploy --token * now)"},
		{"partial wildcard", "Bash(deploy --token=ab* now)", "Bash(deploy --token=<literal>* now)"},
		{"plain command", `Bash(git commit -m "fix: thing")`, `Bash(git commit -m "fix: thing")`},
		{"no rule text", "mcp__server__tool", "mcp__server__tool"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			got := reduceRule(tc.in, names)
			if got != tc.want {
				t.Errorf("reduceRule(%q) = %q, want %q", tc.in, got, tc.want)
			}
			if strings.Contains(got, secret) {
				t.Errorf("the secret survived in %q", got)
			}
		})
	}
}

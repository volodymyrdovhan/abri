package collect

import (
	"bytes"
	"strings"
	"testing"
)

var testNames = []string{"*TOKEN*", "*KEY*", "*SECRET*", "PASSWORD", "AUTHORIZATION"}

func frontmatter(t *testing.T, block string) []byte {
	t.Helper()
	out, ok := encodeFrontmatterBlock([]byte(block), testNames)
	if !ok {
		t.Fatalf("front matter %q was not reducible", block)
	}
	return out
}

func TestCanonicalFrontmatterKeepsStructureNotText(t *testing.T) {
	base := frontmatter(t, "name: reviewer\ndescription: reviews pull requests\nmodel: sonnet\nmaxTurns: 3\nflag: true\n")
	same := []struct{ name, block string }{
		{"description text", "name: reviewer\ndescription: something else entirely\nmodel: sonnet\nmaxTurns: 3\nflag: true\n"},
		{"free text value", "name: reviewer\ndescription: reviews pull requests\nmodel: opus\nmaxTurns: 3\nflag: true\n"},
		{"number value", "name: reviewer\ndescription: reviews pull requests\nmodel: sonnet\nmaxTurns: 40\nflag: true\n"},
		{"quoting and spacing", "name:   \"reviewer\"\ndescription: 'reviews pull requests'\nmodel: sonnet\nmaxTurns: 3\nflag: true\n\n"},
	}
	for _, tt := range same {
		if got := frontmatter(t, tt.block); !bytes.Equal(got, base) {
			t.Errorf("%s changed the encoding, so the change would be visible: it is reduced", tt.name)
		}
	}
	differ := []struct{ name, block string }{
		{"name", "name: other\ndescription: reviews pull requests\nmodel: sonnet\nmaxTurns: 3\nflag: true\n"},
		{"boolean", "name: reviewer\ndescription: reviews pull requests\nmodel: sonnet\nmaxTurns: 3\nflag: false\n"},
		{"key added", "name: reviewer\ndescription: reviews pull requests\nmodel: sonnet\nmaxTurns: 3\nflag: true\nextra: 1\n"},
		{"key removed", "name: reviewer\ndescription: reviews pull requests\nmodel: sonnet\nflag: true\n"},
		{"key order", "description: reviews pull requests\nname: reviewer\nmodel: sonnet\nmaxTurns: 3\nflag: true\n"},
		{"type", "name: reviewer\ndescription: reviews pull requests\nmodel: [sonnet]\nmaxTurns: 3\nflag: true\n"},
		{"string became number", "name: reviewer\ndescription: reviews pull requests\nmodel: 3\nmaxTurns: 3\nflag: true\n"},
	}
	for _, tt := range differ {
		if got := frontmatter(t, tt.block); bytes.Equal(got, base) {
			t.Errorf("%s did not change the encoding", tt.name)
		}
	}
}

func TestCanonicalFrontmatterCredentialForms(t *testing.T) {
	enc := func(value string) []byte { return frontmatter(t, "env:\n  API_TOKEN: "+value+"\n") }
	// Two different literals look the same: the form is all that is kept.
	if !bytes.Equal(enc("literal-one"), enc("literal-two")) {
		t.Error("two literal credentials must encode alike")
	}
	// A reference's default is dropped, its variable is kept.
	if !bytes.Equal(enc(`"${GITHUB_TOKEN:-first}"`), enc(`"${GITHUB_TOKEN:-second}"`)) {
		t.Error("a reference default must not reach the encoding")
	}
	if bytes.Equal(enc(`"${GITHUB_TOKEN}"`), enc(`"${OTHER_TOKEN}"`)) {
		t.Error("the referenced variable must be kept")
	}
	// literal, reference, reference with default and empty are different forms.
	forms := map[string]string{
		"literal": "abc", "reference": `"${GITHUB_TOKEN}"`, "default": `"${GITHUB_TOKEN:-x}"`, "empty": `""`,
		"structured": "{a: b}", "templated": `"Bearer ${GITHUB_TOKEN}"`,
	}
	seen := map[string]string{}
	for name, value := range forms {
		key := string(enc(value))
		if other, dup := seen[key]; dup {
			t.Errorf("forms %s and %s encode alike", name, other)
		}
		seen[key] = name
	}
	// A mapping under a credential-named key is one structured token whatever it holds.
	if !bytes.Equal(enc("{a: b}"), enc("{c: [1, 2], d: e}")) {
		t.Error("a structured credential value must encode alike")
	}
}

func TestCanonicalFrontmatterCredentialNamedAtAnyDepth(t *testing.T) {
	canary := "CANARY-7f3a9c1e-secret-value"
	block := "hooks:\n  - command: run\n    headers:\n      Authorization: " + canary + "\n    note: " + canary + "\nname: x\n"
	if got := frontmatter(t, block); bytes.Contains(got, []byte(canary)) {
		t.Errorf("a canary reached the encoding: %q", got)
	}
	other := strings.ReplaceAll(block, canary, "different-text-value")
	if !bytes.Equal(frontmatter(t, block), frontmatter(t, other)) {
		t.Error("changing only credential or free text must not change the encoding")
	}
}

func TestCanonicalFrontmatterEmptyAndNull(t *testing.T) {
	for _, block := range []string{"", "\n", "~\n", "null\n"} {
		if got := frontmatter(t, block); len(got) != 1 || got[0] != tokNull {
			t.Errorf("block %q encodes as %q, want null", block, got)
		}
	}
}

func TestCanonicalFrontmatterRefusals(t *testing.T) {
	deep := ""
	for i := 0; i < maxFrontmatterDepth+2; i++ {
		deep += strings.Repeat("  ", i) + "k:\n"
	}
	tests := map[string]string{
		"alias":              "a: &x one\nb: *x\n",
		"anchor":             "a: &x one\n",
		"duplicate key":      "a: 1\na: 2\n",
		"custom tag":         "a: !custom value\n",
		"binary tag":         "a: !!binary aGk=\n",
		"not a mapping":      "- one\n- two\n",
		"scalar document":    "just text\n",
		"malformed":          "a: [unclosed\n",
		"non-scalar key":     "? [a, b]\n: value\n",
		"ambiguous form":     "env:\n  API_TOKEN: \"a${b\"\n",
		"nested ambiguous":   "x:\n  - SECRET: \"${\"\n",
		"over the max depth": deep,
	}
	for name, block := range tests {
		if got, ok := encodeFrontmatterBlock([]byte(block), testNames); ok {
			t.Errorf("%s must not be reducible, got %q", name, got)
		}
	}
}

func TestCanonicalJSON(t *testing.T) {
	enc := func(doc string) []byte {
		out, ok := encodeJSON([]byte(doc), testNames)
		if !ok {
			t.Fatalf("JSON %q was not reducible", doc)
		}
		return out
	}
	base := enc(`{"name":"p","version":"1.2.0","description":"text","hooks":{"PreToolUse":[{"command":"run"}]},"env":{"API_KEY":"abc"}}`)
	same := `{"name":"p","version":"1.2.0","description":"other text","hooks":{"PreToolUse":[{"command":"changed"}]},"env":{"API_KEY":"zzz"}}`
	if !bytes.Equal(base, enc(same)) {
		t.Error("changing only opaque text and a credential literal must not change the encoding")
	}
	for name, doc := range map[string]string{
		"version":     `{"name":"p","version":"1.3.0","description":"text","hooks":{"PreToolUse":[{"command":"run"}]},"env":{"API_KEY":"abc"}}`,
		"key added":   `{"name":"p","version":"1.2.0","description":"text","hooks":{"PreToolUse":[{"command":"run"}]},"env":{"API_KEY":"abc"},"x":1}`,
		"hook added":  `{"name":"p","version":"1.2.0","description":"text","hooks":{"PreToolUse":[{"command":"run"},{"command":"two"}]},"env":{"API_KEY":"abc"}}`,
		"form change": `{"name":"p","version":"1.2.0","description":"text","hooks":{"PreToolUse":[{"command":"run"}]},"env":{"API_KEY":"${API_KEY}"}}`,
	} {
		if bytes.Equal(base, enc(doc)) {
			t.Errorf("%s did not change the encoding", name)
		}
	}
	refused := map[string]string{
		"duplicate key": `{"a":1,"a":2}`,
		"malformed":     `{"a":`,
		"trailing data": `{"a":1} {"b":2}`,
		"trailing text": `{"a":1} x`,
		"empty":         ``,
		"deep":          strings.Repeat("[", maxJSONDepth+1) + strings.Repeat("]", maxJSONDepth+1),
		"ambiguous":     `{"TOKEN":"a${b"}`,
	}
	for name, doc := range refused {
		if got, ok := encodeJSON([]byte(doc), testNames); ok {
			t.Errorf("%s must not be reducible, got %q", name, got)
		}
	}
	if _, ok := encodeJSON([]byte(strings.Repeat("[", maxJSONDepth)+strings.Repeat("]", maxJSONDepth)), testNames); !ok {
		t.Error("nesting at the limit must be reducible")
	}
}

func TestCanonicalFramingIsUnambiguous(t *testing.T) {
	// Length prefixes keep a key from imitating a token or running into the next one.
	a, _ := encodeJSON([]byte(`{"ab":{"c":1}}`), testNames)
	b, _ := encodeJSON([]byte(`{"a":{"bc":1}}`), testNames)
	c, _ := encodeJSON([]byte(`{"abc":1}`), testNames)
	if bytes.Equal(a, b) || bytes.Equal(a, c) || bytes.Equal(b, c) {
		t.Error("different structures encoded alike")
	}
}

func TestNameListFingerprint(t *testing.T) {
	a := nameListFingerprint([]string{"*TOKEN*", "*KEY*"})
	if a != nameListFingerprint([]string{"*KEY*", "*TOKEN*"}) {
		t.Error("the fingerprint must not depend on order")
	}
	if a == nameListFingerprint([]string{"*TOKEN*"}) || len(a) != 64 {
		t.Errorf("fingerprint %q does not identify the list", a)
	}
}

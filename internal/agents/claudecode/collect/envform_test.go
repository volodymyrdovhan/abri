package collect

import (
	"encoding/json"
	"slices"
	"testing"

	"github.com/volodymyrdovhan/abri/internal/agents/claudecode"
)

func TestEnvForms(t *testing.T) {
	env := map[string]json.RawMessage{
		"A_TOKEN":           json.RawMessage(`"literal-value"`),
		"B_REF":             json.RawMessage(`"${B_REF}"`),
		"C_DEFAULT":         json.RawMessage(`"${C:-fallback}"`),
		"D_DOLLAR":          json.RawMessage(`"$HOME"`),
		"E_EMPTY":           json.RawMessage(`""`),
		"F_NULL":            json.RawMessage(`null`),
		"G_NUMBER":          json.RawMessage(`1`),
		"CLAUDE_CONFIG_DIR": json.RawMessage(`"/abs/other/../home"`),
	}
	entries, dir, set := reduceEnv(env, []string{"*TOKEN*"}, true)
	want := map[string]string{
		"A_TOKEN": claudecode.FormLiteral, "B_REF": claudecode.FormReference, "C_DEFAULT": claudecode.FormReferenceDefault,
		"D_DOLLAR": claudecode.FormLiteral, "E_EMPTY": claudecode.FormEmpty, "F_NULL": claudecode.FormEmpty,
		"G_NUMBER": claudecode.FormLiteral, "CLAUDE_CONFIG_DIR": claudecode.FormLiteral,
	}
	if len(entries) != len(want) {
		t.Fatalf("entries = %d", len(entries))
	}
	for _, e := range entries {
		if e.Form != want[e.Name] {
			t.Errorf("%s: form %s, want %s", e.Name, e.Form, want[e.Name])
		}
		if e.CredentialNamed != (e.Name == "A_TOKEN") {
			t.Errorf("%s: credentialNamed = %v", e.Name, e.CredentialNamed)
		}
	}
	if !set || dir != "/abs/home" {
		t.Errorf("config dir = %q, %v", dir, set)
	}

	_, dir, set = reduceEnv(map[string]json.RawMessage{"CLAUDE_CONFIG_DIR": json.RawMessage(`"relative/dir"`)}, nil, true)
	if !set || dir != "" {
		t.Errorf("a relative config dir must not be kept: %q", dir)
	}
	_, dir, set = reduceEnv(map[string]json.RawMessage{"CLAUDE_CONFIG_DIR": json.RawMessage(`"/abs"`)}, nil, false)
	if set || dir != "" {
		t.Error("project settings must not keep CLAUDE_CONFIG_DIR")
	}
	if !credentialNamed("my_api_key", []string{"*API_KEY*"}) || credentialNamed("PATH", []string{"*API_KEY*"}) {
		t.Error("credential names are matched case-insensitively by pattern")
	}
}

func TestCredentialForms(t *testing.T) {
	headers, _, _ := reduceEnv(map[string]json.RawMessage{"X-API-Key": json.RawMessage(`"sentinel"`), "X-Access-Key": json.RawMessage(`"sentinel"`)}, []string{"*API_KEY*", "*ACCESS_KEY*"}, false)
	for _, header := range headers {
		if !header.CredentialNamed || header.Form != claudecode.FormLiteral {
			t.Errorf("hyphenated header: %+v", header)
		}
	}
	tests := []struct {
		name, value, form, variable string
	}{
		{"empty", "", claudecode.FormEmpty, ""},
		{"literal", "plain", claudecode.FormLiteral, ""},
		{"reference", "${API_TOKEN}", claudecode.FormReference, "API_TOKEN"},
		{"empty default", "${API_TOKEN:-}", claudecode.FormReference, "API_TOKEN"},
		{"non-empty default", "${API_TOKEN:-sentinel}", claudecode.FormReferenceDefault, "API_TOKEN"},
		{"bearer", "Bearer ${API_TOKEN}", claudecode.FormTemplatedReference, "API_TOKEN"},
		{"bearer shell reference", "Bearer $API_TOKEN", claudecode.FormTemplatedReference, "API_TOKEN"},
		{"bearer default", "bearer ${API_TOKEN:-sentinel}", claudecode.FormTemplatedDefault, "API_TOKEN"},
		{"nested", "${API_TOKEN:-${OTHER}}", claudecode.FormUnknown, ""},
		{"unclosed", "${API_TOKEN", claudecode.FormUnknown, ""},
		{"mixed", "prefix${API_TOKEN}", claudecode.FormUnknown, ""},
		{"unsupported operator", "${API_TOKEN-default}", claudecode.FormUnknown, ""},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			form, variable := valueForm(tt.value)
			if form != tt.form || variable != tt.variable {
				t.Errorf("form and variable = %q, %q; want %q, %q", form, variable, tt.form, tt.variable)
			}
		})
	}
	entries, _, _ := reduceEnv(map[string]json.RawMessage{
		"ORDINARY_NAME": json.RawMessage(`"${API_TOKEN:-sentinel}"`),
	}, []string{"*TOKEN*"}, false)
	if len(entries) != 1 || !entries[0].CredentialNamed || entries[0].Form != claudecode.FormReferenceDefault {
		t.Errorf("reference name was not classified: %+v", entries)
	}
	entries, _, _ = reduceEnv(map[string]json.RawMessage{"OTHER": json.RawMessage(`"${API_TOKEN:-${FALLBACK}}"`)}, []string{"*TOKEN*"}, false)
	if len(entries) != 1 || !entries[0].CredentialNamed || entries[0].Form != claudecode.FormUnknown {
		t.Errorf("malformed credential reference must be unknown: %+v", entries)
	}
}

func TestUpdateFlags(t *testing.T) {
	names := []string{"DISABLE_AUTOUPDATER", "DISABLE_UPDATES"}
	tests := []struct {
		name string
		env  map[string]json.RawMessage
		want []string
	}{
		{"none", map[string]json.RawMessage{}, nil},
		{"string one", map[string]json.RawMessage{"DISABLE_AUTOUPDATER": json.RawMessage(`"1"`)}, []string{"DISABLE_AUTOUPDATER"}},
		{"number one", map[string]json.RawMessage{"DISABLE_UPDATES": json.RawMessage(`1`)}, []string{"DISABLE_UPDATES"}},
		{"zero", map[string]json.RawMessage{"DISABLE_AUTOUPDATER": json.RawMessage(`"0"`)}, nil},
		{"true is not one", map[string]json.RawMessage{"DISABLE_AUTOUPDATER": json.RawMessage(`true`)}, nil},
		{"text is not one", map[string]json.RawMessage{"DISABLE_AUTOUPDATER": json.RawMessage(`"yes"`)}, nil},
		{"unlisted name", map[string]json.RawMessage{"OTHER": json.RawMessage(`"1"`)}, nil},
		{"both, in table order", map[string]json.RawMessage{
			"DISABLE_UPDATES": json.RawMessage(`"1"`), "DISABLE_AUTOUPDATER": json.RawMessage(`"1"`),
		}, names},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := updateFlags(tt.env, names); !slices.Equal(got, tt.want) {
				t.Fatalf("updateFlags = %v, want %v", got, tt.want)
			}
		})
	}
}

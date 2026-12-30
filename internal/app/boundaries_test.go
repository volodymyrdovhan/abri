package app_test

import (
	"bytes"
	"encoding/json"
	"slices"
	"strings"
	"testing"

	"github.com/santhosh-tekuri/jsonschema/v6"

	"github.com/volodymyrdovhan/abri/internal/facts"
	"github.com/volodymyrdovhan/abri/internal/report"
)

// boundariesOf renders a fixture's scan as the JSON report and returns the boundaries of the
// user's interactive context, by kind and state, with the raw document.
func boundariesOf(t *testing.T, fixture string) (map[string]report.Boundary, []byte, string) {
	t.Helper()
	run := runFixture(t, fixture)
	data, err := report.JSON(run.scan)
	if err != nil {
		t.Fatal(err)
	}
	var doc struct {
		Contexts []struct {
			ID, Session, Project string
			Boundaries           []report.Boundary `json:"boundaries"`
			BoundariesNote       string            `json:"boundariesNote"`
		} `json:"contexts"`
	}
	if err := json.Unmarshal(data, &doc); err != nil {
		t.Fatal(err)
	}
	out := map[string]report.Boundary{}
	for _, c := range doc.Contexts {
		if c.Session != "interactive" || c.Project != "" {
			continue
		}
		for _, b := range c.Boundaries {
			out[b.Kind+"/"+b.State+"/"+b.Label] = b
		}
	}
	return out, data, run.output
}

func hasBoundary(m map[string]report.Boundary, kind, state, labelPart string) (report.Boundary, bool) {
	for k, b := range m {
		if strings.HasPrefix(k, kind+"/"+state+"/") && strings.Contains(b.Label, labelPart) {
			return b, true
		}
	}
	return report.Boundary{}, false
}

// TestFR6B07BoundariesFixtures runs the boundaries fixtures through a scan and checks what the
// terminal and the JSON show for each: the deny rules and the sandbox with their sources, a Read deny
// rule without a sandbox as covering the file tools and readers only, refused prompts, the managed
// policy, and an unknown boundary never listed as in place (spec FR-6B07, SC-6B04).
func TestFR6B07BoundariesFixtures(t *testing.T) {
	t.Run("two deny rules and the sandbox", func(t *testing.T) {
		m, _, text := boundariesOf(t, "bound-deny-two-sandbox")
		for _, rule := range []string{"Read(~/.ssh/**)", "Read(~/.aws/**)"} {
			b, ok := hasBoundary(m, "deny-rule", "in-place", rule)
			if !ok || len(b.Sources) != 1 || b.Sources[0].Path != "~/.claude/settings.json" || !strings.Contains(b.Sources[0].Key, rule) {
				t.Errorf("deny rule %s: %+v (found %v)", rule, b, ok)
			}
			if !strings.Contains(b.Note, "Other commands are not covered") {
				t.Errorf("a deny rule must not be shown as covering the shell in general: %+v", b)
			}
			if !strings.Contains(text, "Deny rule "+rule) {
				t.Errorf("the terminal lacks the deny rule %s", rule)
			}
		}
		sb, ok := hasBoundary(m, "sandbox", "in-place", "Sandbox, as configured")
		if !ok || !strings.Contains(sb.Note, "failIfUnavailable is not true") || len(sb.Sources) == 0 {
			t.Errorf("sandbox boundary = %+v (found %v)", sb, ok)
		}
		if _, ok := hasBoundary(m, "managed-policy", "none-found", "none found"); !ok {
			t.Errorf("the managed policy line is missing: %v", m)
		}
		for _, want := range []string{"Boundaries found", "Sandbox, as configured", "Managed policy: none found", report.BoundariesNote} {
			if !strings.Contains(text, want) {
				t.Errorf("the terminal lacks %q:\n%s", want, text)
			}
		}
	})

	t.Run("a Read deny rule without a sandbox", func(t *testing.T) {
		m, _, _ := boundariesOf(t, "bound-read-deny-no-sandbox")
		b, ok := hasBoundary(m, "deny-rule", "in-place", "Read(~/.ssh/**)")
		if !ok || !strings.Contains(b.Covers, "file tools and the file-reading commands") || strings.Contains(b.Covers, "shell") {
			t.Fatalf("deny boundary = %+v (found %v)", b, ok)
		}
		if _, ok := hasBoundary(m, "sandbox", "in-place", ""); ok {
			t.Errorf("a sandbox that is off is not a boundary: %v", m)
		}
	})

	t.Run("prompts refused", func(t *testing.T) {
		m, _, _ := boundariesOf(t, "bound-dontask")
		if _, ok := hasBoundary(m, "prompts-refused", "in-place", "dontAsk"); !ok {
			t.Errorf("dontAsk mode is a boundary: %v", m)
		}
		m, _, _ = boundariesOf(t, "bound-deny-instead-true")
		b, ok := hasBoundary(m, "prompts-refused", "in-place", "denyInsteadOfPrompting")
		if !ok || b.Note != "" {
			t.Errorf("denyInsteadOfPrompting in default mode: %+v (found %v), want a boundary with no reviewer note", b, ok)
		}
		// Where auto mode may apply, the reviewer can still approve a call, and the block says so.
		m, _, _ = boundariesOf(t, "bound-deny-instead-built-in")
		b, ok = hasBoundary(m, "prompts-refused", "in-place", "denyInsteadOfPrompting")
		if !ok || !strings.Contains(b.Note, "automatic reviewer can still approve") {
			t.Errorf("denyInsteadOfPrompting at the built-in start: %+v (found %v)", b, ok)
		}
		m, _, _ = boundariesOf(t, "guard-ssh-default-mode")
		if _, ok := hasBoundary(m, "prompts-refused", "", ""); ok {
			t.Errorf("default mode refuses nothing: %v", m)
		}
	})

	t.Run("an unknown boundary is never in place", func(t *testing.T) {
		m, _, _ := boundariesOf(t, "bound-unknown-deny")
		if _, ok := hasBoundary(m, "deny-rule", "unknown", "could not be read"); !ok {
			t.Errorf("an unreadable deny list is an unknown boundary: %v", m)
		}
		if _, ok := hasBoundary(m, "deny-rule", "in-place", ""); ok {
			t.Errorf("an unknown deny list must not be listed as in place: %v", m)
		}
		m, _, _ = boundariesOf(t, "managed-profile-only")
		if b, ok := hasBoundary(m, "managed-policy", "unknown", "could not be decided"); !ok {
			t.Errorf("a managed profile Abri cannot read is unknown: %v %+v", m, b)
		}
	})

	t.Run("nothing found", func(t *testing.T) {
		_, _, text := boundariesOf(t, "guard-ssh-default-mode")
		if !strings.Contains(text, "No deny rule over a credential location, sandbox or refusal of prompts found.") {
			t.Errorf("a configuration with no boundary says so:\n%s", text)
		}
	})
}

// TestFR6B07JSONMatchesSchema checks that the JSON report with the boundaries validates against the
// scan schema of major version 2, and that the scan itself, which the snapshot stores, carries none.
func TestFR6B07JSONMatchesSchema(t *testing.T) {
	schema, err := jsonschema.NewCompiler().Compile("../../schema/scan-2.schema.json")
	if err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"bound-deny-two-sandbox", "bound-unknown-deny", "managed-profile-only", "empty-home-ssh", "empty-home-absent"} {
		run := runFixture(t, name)
		data, err := report.JSON(run.scan)
		if err != nil {
			t.Fatal(err)
		}
		inst, err := jsonschema.UnmarshalJSON(bytes.NewReader(data))
		if err != nil {
			t.Fatal(err)
		}
		if err := schema.Validate(inst); err != nil {
			t.Errorf("%s: the JSON report does not match the scan schema: %v", name, err)
		}
		plain, _ := json.Marshal(run.scan)
		if bytes.Contains(plain, []byte(`"boundaries":`)) || bytes.Contains(plain, []byte(`"boundariesNote":`)) {
			t.Errorf("%s: the scan itself must not carry the boundaries", name)
		}
	}
	if kinds := facts.Kinds(); !slices.Contains(kinds, facts.KindGuardrails) || !slices.Contains(kinds, facts.KindDenyRules) {
		t.Errorf("the guardrail fact kinds are not listed: %v", kinds)
	}
}

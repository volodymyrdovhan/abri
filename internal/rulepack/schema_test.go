package rulepack

import (
	"bytes"
	"encoding/json"
	"io/fs"
	"strings"
	"testing"

	"github.com/santhosh-tekuri/jsonschema/v6"
	"go.yaml.in/yaml/v3"

	rulefiles "github.com/volodymyrdovhan/abri/rules"
)

// TestRulesMatchSchema validates every shipped rule file against the published rule schema
// (SC-011), which mirrors the code checks.
func TestRulesMatchSchema(t *testing.T) {
	schema, err := jsonschema.NewCompiler().Compile("../../schema/rule-2.schema.json")
	if err != nil {
		t.Fatal(err)
	}
	files, err := fs.Glob(rulefiles.Files, "*/*.yaml")
	if err != nil {
		t.Fatal(err)
	}
	checked := 0
	for _, name := range files {
		if strings.HasPrefix(name, "data/") {
			continue
		}
		t.Run(name, func(t *testing.T) {
			raw, err := fs.ReadFile(rulefiles.Files, name)
			if err != nil {
				t.Fatal(err)
			}
			var doc any
			if err := yaml.Unmarshal(raw, &doc); err != nil {
				t.Fatal(err)
			}
			encoded, err := json.Marshal(doc)
			if err != nil {
				t.Fatal(err)
			}
			inst, err := jsonschema.UnmarshalJSON(bytes.NewReader(encoded))
			if err != nil {
				t.Fatal(err)
			}
			if err := schema.Validate(inst); err != nil {
				t.Fatalf("%s does not match the rule schema: %v", name, err)
			}
		})
		checked++
	}
	if checked == 0 {
		t.Fatal("no rule files checked")
	}
}

func TestSubjectRuleSchemaContract(t *testing.T) {
	pack, err := Loader{FS: rulefiles.Files}.Load()
	if err != nil {
		t.Fatal(err)
	}
	var subjects int
	for _, rule := range pack.Rules {
		if rule.SubjectKind == "" {
			continue
		}
		subjects++
		if len(rule.Requires) != 1 || rule.Requires[0] != rule.SubjectKind {
			t.Errorf("%s: subject %q must be its only required kind", rule.ID, rule.SubjectKind)
		}
	}
	if subjects < 6 {
		t.Fatalf("expected per-subject extension rules, got %d", subjects)
	}
}

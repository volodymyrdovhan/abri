package facts

import (
	"go/ast"
	"go/parser"
	"go/token"
	"regexp"
	"slices"
	"strconv"
	"testing"
)

func TestStableIDs(t *testing.T) {
	a := ShortID("capability.shell", "ctx", "shell")
	if a != ShortID("capability.shell", "ctx", "shell") {
		t.Fatal("ShortID is not stable")
	}
	if a == ShortID("capability.shellctx", "", "shell") {
		t.Fatal("ShortID must separate its fields")
	}
	if len(a) != 16 {
		t.Fatalf("ShortID length = %d, want 16", len(a))
	}
	if ContextID("claude-code", "/h", "", SessionHeadless) == ContextID("claude-code", "/h", "/p", SessionHeadless) {
		t.Fatal("user and project contexts must differ")
	}
}

func TestFindingOrder(t *testing.T) {
	fs := []Finding{
		{Rule: RuleRef{ID: "B"}, Consequence: "ai-permissions", Severity: SeverityMedium, Context: "c1"},
		{Rule: RuleRef{ID: "A"}, Consequence: "ai-permissions", Severity: SeverityHigh, Context: "c2"},
		{Rule: RuleRef{ID: "A"}, Consequence: "ai-permissions", Severity: SeverityHigh, Context: "c1"},
		{Rule: RuleRef{ID: "Z"}, Consequence: "secrets", Severity: SeverityLow, Context: "c1"},
	}
	SortFindings(fs)
	var got []string
	for _, f := range fs {
		got = append(got, f.Rule.ID+"/"+f.Context)
	}
	want := []string{"Z/c1", "A/c1", "A/c2", "B/c1"}
	if !slices.Equal(got, want) {
		t.Fatalf("order = %v, want %v", got, want)
	}
}

func TestWeaker(t *testing.T) {
	if Weaker(EvidenceConfigured, EvidenceInferred) != EvidenceInferred {
		t.Fatal("inferred is weaker than configured")
	}
	if Weaker(EvidenceUnknown, EvidenceConfigured) != EvidenceUnknown {
		t.Fatal("unknown is the weakest")
	}
}

func TestReasonsAndKinds(t *testing.T) {
	reasons := []Reason{
		ReasonUnreadable, ReasonMalformed, ReasonOverLimit, ReasonOutsideScope, ReasonSymlinkLoop,
		ReasonUnsupported, ReasonHostnameUnresolved, ReasonStateFileNotFound, ReasonUnparseable,
		ReasonManagedProfile, ReasonManagedMerge, ReasonManagedBehaviourInvalid,
		ReasonManagedTypeConflict, ReasonManagedCacheUnrecognised, ReasonRepositoryRootUnknown,
		ReasonTrustNotPersisted, ReasonTrustKeyAmbiguous, ReasonNoLauncherFound,
		ReasonLauncherUnmapped, ReasonLocalTrackingUnknown,
		ReasonUnresolvableDirectory, ReasonSensitiveLinkNotFollowed, ReasonACLNotRead,
		ReasonRetryUnderReadBlock, ReasonPlanBypassUnknown, ReasonAutoAvailability, ReasonPlanAllowRules, ReasonVersionUnknown, ReasonSandboxApprovalUnknown, ReasonSandboxUnverified,
		ReasonVersionOutsideRange, ReasonRuleEvaluation, ReasonAgentFailed,
	}
	seen := map[string]bool{}
	for _, r := range reasons {
		if !kebab.MatchString(string(r)) || seen[string(r)] {
			t.Errorf("reason %q is not unique kebab-case", r)
		}
		seen[string(r)] = true
	}
	kinds := []string{
		KindPermissionMode, KindCapabilityShell, KindCredentialLiteral, KindAgentVersion,
		KindProjectUnassessed, KindConfigHomeUnassessed, KindSandbox, KindCapabilityNetwork,
		KindCapabilityFileRead, KindCapabilityFileEdit, KindDirectoryAdditional, KindResourceSensitive,
	}
	seen = map[string]bool{}
	for _, k := range kinds {
		if seen[k] {
			t.Errorf("kind %q is duplicated", k)
		}
		seen[k] = true
	}
}

var kebab = regexp.MustCompile(`^[a-z]+(-[a-z]+)*$`)

// stringConstants returns the value of every string constant in file whose name starts with
// prefix, read from the source so that a constant added later cannot be forgotten in a list.
func stringConstants(t *testing.T, file, prefix string) []string {
	t.Helper()
	parsed, err := parser.ParseFile(token.NewFileSet(), file, nil, 0)
	if err != nil {
		t.Fatal(err)
	}
	var out []string
	for _, decl := range parsed.Decls {
		gen, ok := decl.(*ast.GenDecl)
		if !ok || gen.Tok != token.CONST {
			continue
		}
		for _, spec := range gen.Specs {
			vs, ok := spec.(*ast.ValueSpec)
			if !ok || len(vs.Names) != 1 || len(vs.Values) != 1 || !regexp.MustCompile("^"+prefix+"[A-Z]").MatchString(vs.Names[0].Name) {
				continue
			}
			lit, ok := vs.Values[0].(*ast.BasicLit)
			if !ok || lit.Kind != token.STRING {
				continue
			}
			value, err := strconv.Unquote(lit.Value)
			if err != nil {
				t.Fatal(err)
			}
			out = append(out, value)
		}
	}
	return out
}

func TestKindsAndScopesAreComplete(t *testing.T) {
	for _, tc := range []struct {
		name, file, prefix string
		listed             []string
		extra              []string
	}{
		{"kinds", "fact.go", "Kind", Kinds(), nil},
		// The empty scope belongs to a plugin that settings declare and no record installs.
		{"scopes", "source.go", "Scope", Scopes(), []string{""}},
		// The change report's enums are in the closed schema too (spec FR-513).
		{"comparable states", "change.go", "Comparable", ComparableStates(), nil},
		{"comparison reasons", "change.go", "Comparison", ComparisonReasons(), nil},
		{"change sides", "change.go", "Side", ChangeSides(), nil},
		{"change kinds", "change.go", "ChangeKind", ChangeKinds(), nil},
		{"directions", "change.go", "Direction", Directions(), nil},
		{"version classes", "change.go", "VersionClass", VersionClasses(), nil},
		{"not-compared reasons", "change.go", "NotCompared", NotComparedReasons(), nil},
		{"content identity states", "scan.go", "ContentIdentity", ContentIdentityStates(), nil},
		{"identity reasons", "identity.go", "IdentityReason", IdentityReasons(), nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			defined := append(stringConstants(t, tc.file, tc.prefix), tc.extra...)
			if len(defined) == 0 {
				t.Fatal("no constants found: the test is not reading the source")
			}
			for _, v := range defined {
				if !slices.Contains(tc.listed, v) {
					t.Errorf("%q is defined but missing from the list", v)
				}
			}
			if len(slices.Compact(slices.Sorted(slices.Values(tc.listed)))) != len(tc.listed) {
				t.Errorf("the list holds a duplicate: %v", tc.listed)
			}
			for _, v := range tc.listed {
				if !slices.Contains(defined, v) {
					t.Errorf("%q is listed but not defined", v)
				}
			}
		})
	}
}

func TestDistinguishedFactIDs(t *testing.T) {
	base := NewFact(KindMCPServer, "ctx", "src:name", map[string]any{}, Evidence{})
	user, local := base.Distinguished("user"), base.Distinguished("project-local")
	if user.ID == base.ID || user.ID == local.ID || user.Subject != base.Subject || user.Kind != base.Kind {
		t.Errorf("ids: base %s, user %s, local %s", base.ID, user.ID, local.ID)
	}
	if again := base.Distinguished("user"); again.ID != user.ID {
		t.Error("a distinguished id is not stable")
	}
}

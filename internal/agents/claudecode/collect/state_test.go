package collect

import (
	"maps"
	"path/filepath"
	"reflect"
	"slices"
	"strconv"
	"strings"
	"testing"

	"github.com/volodymyrdovhan/abri/internal/agents/claudecode"
	"github.com/volodymyrdovhan/abri/internal/facts"
	"github.com/volodymyrdovhan/abri/internal/safefs"
)

func TestStateKeys(t *testing.T) {
	tests := []struct {
		name   string
		doc    string
		want   map[string]bool
		reason facts.Reason
	}{
		{
			"flags and keys", `{"projects": {"/a": {"hasTrustDialogAccepted": true}, "/b": {"hasTrustDialogAccepted": false}, "/c": {}}}`,
			map[string]bool{"/a": true, "/b": false, "/c": false},
			"",
		},
		{"no projects key", `{"numStartups": 3}`, map[string]bool{}, ""},
		{"null projects", `{"projects": null}`, map[string]bool{}, ""},
		{
			"a project that is not an object", `{"projects": {"/a": null, "/b": [1, {"x": 2}], "/c": "x"}}`,
			map[string]bool{"/a": false, "/b": false, "/c": false},
			"",
		},
		{
			"a flag of another type is not true", `{"projects": {"/a": {"hasTrustDialogAccepted": "true"}, "/b": {"hasTrustDialogAccepted": 1}, "/c": {"hasTrustDialogAccepted": null}}}`,
			map[string]bool{"/a": false, "/b": false, "/c": false},
			"",
		},
		{
			"the later duplicate key wins", `{"projects": {"/a": {"hasTrustDialogAccepted": true}, "/a": {"hasTrustDialogAccepted": false}}}`,
			map[string]bool{"/a": false},
			"",
		},
		{
			"the later duplicate flag wins", `{"projects": {"/a": {"hasTrustDialogAccepted": false, "hasTrustDialogAccepted": true}}}`,
			map[string]bool{"/a": true},
			"",
		},
		{
			"the later projects object replaces the earlier", `{"projects": {"/a": {}}, "projects": {"/b": {}}}`,
			map[string]bool{"/b": false},
			"",
		},
		{"escaped keys are decoded", `{"projects": {"/a b": {}}}`, map[string]bool{"/a b": false}, ""},
		{"projects of the wrong type", `{"projects": []}`, nil, facts.ReasonMalformed},
		{"projects as a string", `{"projects": "x"}`, nil, facts.ReasonMalformed},
		{"not an object", `[]`, nil, facts.ReasonMalformed},
		{"null", `null`, nil, facts.ReasonMalformed},
		{"empty", ``, nil, facts.ReasonMalformed},
		{"truncated", `{"projects": {"/a": {"hasTrustDialogAccepted": tr`, nil, facts.ReasonMalformed},
		{"trailing data", `{} {}`, nil, facts.ReasonMalformed},
		{"trailing comma", `{"projects": {"/a": {},}}`, nil, facts.ReasonMalformed},
		{"huge exponent", `{"x": 1e999, "projects": {}}`, map[string]bool{}, ""},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, reason := parseState([]byte(tt.doc))
			if reason != tt.reason {
				t.Fatalf("reason = %q, want %q", reason, tt.reason)
			}
			if reason == "" && !maps.Equal(got, tt.want) {
				t.Fatalf("projects = %v, want %v", got, tt.want)
			}
		})
	}
}

func TestStateDiscardsOthers(t *testing.T) {
	canaries := []string{"CANARY-ACCOUNT-1a2b3c", "CANARY-USERID-4d5e6f", "CANARY-PROMPT-7a8b9c", "CANARY-MCP-0d1e2f", "CANARY-HISTORY-3a4b5c"}
	doc := `{
		"oauthAccount": {"emailAddress": "` + canaries[0] + `"},
		"userID": "` + canaries[1] + `",
		"projects": {
			"/app": {"hasTrustDialogAccepted": true, "lastSessionFirstPrompt": "` + canaries[2] + `",
				"mcpServers": {"x": {"command": "` + canaries[3] + `"}}, "history": ["` + canaries[4] + `"]},
			"/other": {"mcpServers": {"y": {"env": {"TOKEN": "` + canaries[3] + `"}}}}
		}
	}`
	got, reason := parseState([]byte(doc))
	if reason != "" {
		t.Fatal(reason)
	}
	if want := map[string]bool{"/app": true, "/other": false}; !maps.Equal(got, want) {
		t.Fatalf("projects = %v, want %v", got, want)
	}
	walkStrings(reflect.ValueOf(got), func(s string) {
		for _, c := range canaries {
			if strings.Contains(s, c) {
				t.Errorf("a neighbouring value is held: %q", s)
			}
		}
	})
}

func TestSelectedProjectMCPState(t *testing.T) {
	dir := tempDir(t)
	file := filepath.Join(dir, "state.json")
	writeFile(t, file, `{"claudeAiMcpEverConnected":true,"mcpServers":{"user":{"command":"node"}},"projects":{"/selected":{"mcpServers":{"local":{"command":"node","env":{"API_TOKEN":"private-value"}}},"enabledMcpjsonServers":["shared"],"history":"discard-me"},"/other":{"mcpServers":{"decoy":{"command":"discard-me"}}}}}`)
	st := readStateSelected(safefs.New([]string{dir}, nil, safefs.Options{}), file, "source", map[string]bool{"/selected": true}, []string{"*TOKEN*"})
	if st.state != facts.StatePresent || st.connectors.State != facts.StatePresent || !st.connectors.Bool || len(st.userMCP.Servers) != 1 || len(st.mcpProjects) != 1 || len(st.mcpProjects["/selected"].Servers.Servers) != 1 || !slices.Equal(st.mcpProjects["/selected"].Enabled.Items, []string{"shared"}) {
		t.Fatalf("selected extension state: %+v", st)
	}
	if key := st.mcpProjects["/selected"].Servers.Servers[0].Key; key != "projects./selected.mcpServers.local" {
		t.Errorf("project-local source key: %q", key)
	}
	if got := st.mcpProjects["/selected"].Servers.Key; got != "projects./selected.mcpServers" {
		t.Errorf("project-local source map key: %q", got)
	}
	walkStrings(reflect.ValueOf(st), func(s string) {
		if strings.Contains(s, "private-value") || strings.Contains(s, "discard-me") || s == "decoy" {
			t.Errorf("unselected or secret value retained: %q", s)
		}
	})
}

func TestProjectMCPStateAmbiguity(t *testing.T) {
	st := stateRead{state: facts.StatePresent, projects: map[string]bool{"/repo": true}, mcpProjects: map[string]claudecode.ProjectMCPState{"/repo": {State: facts.StatePresent}}}
	if got := resolveProjectMCPState(repoResult{found: true, root: "/repo"}, st, "/repo", "/repo"); got.State != facts.StatePresent {
		t.Fatalf("exact project: %+v", got)
	}
	st.projects["/REPO"] = true
	if got := resolveProjectMCPState(repoResult{found: true, root: "/repo"}, st, "/repo", "/repo"); got.State != facts.StateUnknown || got.Reason != facts.ReasonTrustKeyAmbiguous {
		t.Fatalf("case ambiguity: %+v", got)
	}
	if got := resolveProjectMCPState(repoResult{unknown: true}, st, "/repo", "/repo"); got.Reason != facts.ReasonRepositoryRootUnknown {
		t.Fatalf("unknown repository: %+v", got)
	}
}

// nestedState builds a state file whose objects nest the given number of levels, counting the
// top-level object as level 1, under a key outside "projects".
func nestedState(levels int) string {
	return `{"x":` + strings.Repeat(`{"y":`, levels-2) + `{}` + strings.Repeat(`}`, levels-2) + `}`
}

func TestStateDepth(t *testing.T) {
	for levels, want := range map[int]facts.Reason{31: "", 32: "", 33: facts.ReasonOverLimit, 200: facts.ReasonOverLimit} {
		if _, reason := parseState([]byte(nestedState(levels))); reason != want {
			t.Errorf("%d levels outside projects: reason %q, want %q", levels, reason, want)
		}
	}
	inProject := func(levels int) string {
		// "projects" is level 2 and the project object level 3; the nest starts below it.
		return `{"projects": {"/a": {"deep": ` + strings.Repeat(`[`, levels-3) + strings.Repeat(`]`, levels-3) + `}}}`
	}
	for levels, want := range map[int]facts.Reason{32: "", 33: facts.ReasonOverLimit} {
		if _, reason := parseState([]byte(inProject(levels))); reason != want {
			t.Errorf("%d levels inside a project: reason %q, want %q", levels, reason, want)
		}
	}
	array := `{"x":` + strings.Repeat(`[`, 33) + strings.Repeat(`]`, 33) + `}`
	if _, reason := parseState([]byte(array)); reason != facts.ReasonOverLimit {
		t.Errorf("33 arrays: reason %q", reason)
	}
}

func TestStateLimits(t *testing.T) {
	build := func(n int) string {
		var b strings.Builder
		b.WriteString(`{"projects": {`)
		for i := range n {
			if i > 0 {
				b.WriteByte(',')
			}
			b.WriteString(`"/p` + strconv.Itoa(i) + `":{}`)
		}
		b.WriteString(`}}`)
		return b.String()
	}
	if got, reason := parseState([]byte(build(maxStateProjects))); reason != "" || len(got) != maxStateProjects {
		t.Errorf("100,000 projects: %d keys, reason %q", len(got), reason)
	}
	if _, reason := parseState([]byte(build(maxStateProjects + 1))); reason != facts.ReasonOverLimit {
		t.Errorf("100,001 projects: reason %q, want over-limit", reason)
	}
}

func TestStateLimitCountsRepeatedKeys(t *testing.T) {
	build := func(n int) string {
		return `{"projects": {` + strings.TrimSuffix(strings.Repeat(`"/same":{},`, n), ",") + `}}`
	}
	if got, reason := parseState([]byte(build(maxStateProjects))); reason != "" || len(got) != 1 {
		t.Errorf("100,000 repeats: %d keys, reason %q", len(got), reason)
	}
	if _, reason := parseState([]byte(build(maxStateProjects + 1))); reason != facts.ReasonOverLimit {
		t.Errorf("100,001 repeats: reason %q, want over-limit", reason)
	}
}

func TestReadState(t *testing.T) {
	dir := tempDir(t)
	file := filepath.Join(dir, ".claude.json")
	fsys := safefs.New([]string{file}, nil, safefs.Options{})
	if got := readState(fsys, file); got.state != facts.StateNotFound || got.projects != nil {
		t.Errorf("missing file: %+v", got)
	}
	writeFile(t, file, `{"projects": {"/a": {"hasTrustDialogAccepted": true}}}`)
	if got := readState(fsys, file); got.state != facts.StatePresent || !got.projects["/a"] {
		t.Errorf("read: %+v", got)
	}
	writeFile(t, file, `{`)
	if got := readState(fsys, file); got.state != facts.StateUnknown || got.reason != facts.ReasonMalformed {
		t.Errorf("malformed: %+v", got)
	}
	outside := safefs.New([]string{dir + "/elsewhere"}, nil, safefs.Options{})
	if got := readState(outside, file); got.reason != facts.ReasonOutsideScope {
		t.Errorf("a state file outside every root: %+v", got)
	}
}

func TestUnassessedLexical(t *testing.T) {
	projects := map[string]bool{
		"/work/app": true, "/work/other": false, "/work/../work/app/": false, "/a/../b": false,
		"/c//d": false, "rel/x": false, "/work/other/.": false,
	}
	got := unassessedProjects(projects, []string{"/work/app", "/b/"})
	want := []string{"/c/d", "/work/other", "rel/x"}
	if !slices.Equal(got, want) {
		t.Fatalf("unassessed = %v, want %v (named forms removed, cleaned, de-duplicated, in path order)", got, want)
	}
	if got := unassessedProjects(nil, []string{"/x"}); len(got) != 0 {
		t.Errorf("no projects: %v", got)
	}
}

func FuzzStateFile(f *testing.F) {
	for _, seed := range []string{
		``, `{}`, `{"projects":{"/a":{"hasTrustDialogAccepted":true}}}`, `{"projects":null}`, `[[[[`,
		`{"projects":{"/a":{"x":[{"y":{}}]}}}`, `{"projects":{"a":1,"a":2}}`, `{"projects":{"\ud800":{}}}`,
		nestedState(33), `{"projects":{"/a":{"hasTrustDialogAccepted":true}}} x`,
	} {
		f.Add([]byte(seed))
	}
	f.Fuzz(func(t *testing.T, data []byte) {
		projects, reason := parseState(data)
		if reason == "" && projects == nil {
			t.Fatal("a successful read must return a map")
		}
		if reason != "" && projects != nil {
			t.Fatal("a failed read must return no projects")
		}
		if len(projects) > maxStateProjects {
			t.Fatalf("%d projects", len(projects))
		}
		again, reason2 := parseState(data)
		if reason != reason2 || !maps.Equal(projects, again) {
			t.Fatal("parsing is not deterministic")
		}
	})
}

func TestFR3C07Approval(t *testing.T) {
	dir := tempDir(t)
	file := filepath.Join(dir, "state.json")
	writeFile(t, file, `{"projects":{
		"/yes":{"hasClaudeMdExternalIncludesApproved":true,"hasClaudeMdExternalIncludesWarningShown":true,"lastSessionFirstPrompt":"discard-me"},
		"/no":{"hasClaudeMdExternalIncludesApproved":false},
		"/absent":{"hasTrustDialogAccepted":true},
		"/null":{"hasClaudeMdExternalIncludesApproved":null},
		"/wrong":{"hasClaudeMdExternalIncludesApproved":"yes"},
		"/unselected":{"hasClaudeMdExternalIncludesApproved":true}}}`)
	selected := map[string]bool{"/yes": true, "/no": true, "/absent": true, "/null": true, "/wrong": true}
	st := readStateSelected(safefs.New([]string{dir}, nil, safefs.Options{}), file, "source", selected, nil)
	for project, want := range map[string]claudecode.Value{
		"/yes":    {State: facts.StatePresent, Bool: true},
		"/no":     {State: facts.StatePresent},
		"/absent": {State: facts.StateNotFound},
		"/null":   {State: facts.StateNotFound},
		"/wrong":  {State: facts.StateUnknown},
	} {
		if got := st.mcpProjects[project].ExternalIncludes; got != want {
			t.Errorf("%s: %+v, want %+v", project, got, want)
		}
	}
	if _, kept := st.mcpProjects["/unselected"]; kept {
		t.Error("an unselected project was kept")
	}
	walkStrings(reflect.ValueOf(st), func(s string) {
		if strings.Contains(s, "discard-me") || strings.Contains(s, "WarningShown") {
			t.Errorf("a neighbouring key or value is held: %q", s)
		}
	})
}

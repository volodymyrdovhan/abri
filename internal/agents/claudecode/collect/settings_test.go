package collect

import (
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/volodymyrdovhan/abri/internal/agents/claudecode"
	"github.com/volodymyrdovhan/abri/internal/facts"
	"github.com/volodymyrdovhan/abri/internal/safefs"
)

func tempDir(t *testing.T) string {
	t.Helper()
	dir, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	return dir
}

func must(t *testing.T, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}

func writeFile(t *testing.T, path, content string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
}

func read(t *testing.T, dir, content string) settingsFile {
	t.Helper()
	file := filepath.Join(dir, "settings.json")
	if content != "" {
		writeFile(t, file, content)
	}
	fsys := safefs.New([]string{dir}, nil, safefs.Options{})
	return readSettings(fsys, file, "~/settings.json", facts.ScopeUser, testOptions)
}

var testOptions = decodeOptions{
	credentialNames: []string{"*TOKEN*"},
	updateVariables: []string{"DISABLE_AUTOUPDATER", "DISABLE_UPDATES"},
	keepConfigDir:   true,
}

func TestProjectMCPSettings(t *testing.T) {
	s := decode(facts.ScopeUser, `{"enableAllProjectMcpServers":true,"enabledMcpjsonServers":["one"],"disabledMcpjsonServers":["two"]}`)
	if s.MCPAllowAll.State != facts.StatePresent || !s.MCPAllowAll.Bool || s.MCPEnabled.State != facts.StatePresent || !slices.Equal(s.MCPEnabled.Items, []string{"one"}) || !slices.Equal(s.MCPDisabled.Items, []string{"two"}) {
		t.Fatalf("project MCP settings: %+v", s)
	}
	bad := decode(facts.ScopeProject, `{"enableAllProjectMcpServers":"yes","enabledMcpjsonServers":3}`)
	if bad.MCPAllowAll.State != facts.StateUnknown || bad.MCPEnabled.State != facts.StateUnknown {
		t.Fatalf("wrong types should be unknown: %+v", bad)
	}
}

// decode decodes a document in a scope, as the managed reader does.
func decode(scope, doc string) claudecode.Settings {
	return decodeSettings([]byte(doc), "id", scope, testOptions).settings
}

func TestSettingsKeptKeys(t *testing.T) {
	f := read(t, tempDir(t), `{
		"permissions": {"allow": ["Bash"], "ask": ["Bash(git push *)"], "deny": ["Read(./.env)"],
			"defaultMode": "dontAsk", "disableBypassPermissionsMode": "disable", "disableAutoMode": "disable"},
		"sandbox": {"enabled": true},
		"skipDangerousModePermissionPrompt": true,
		"model": "ignored",
		"env": {"GITHUB_TOKEN": "x", "PLAIN": "${PLAIN}"}
	}`)
	s := f.settings
	if s.State != facts.StatePresent || f.source.State != facts.StatePresent {
		t.Fatalf("state = %s", s.State)
	}
	if s.DefaultMode.Text != "dontAsk" || s.DisableBypass.Text != "disable" || s.DisableAuto.Text != "disable" {
		t.Errorf("scalar keys = %+v %+v %+v", s.DefaultMode, s.DisableBypass, s.DisableAuto)
	}
	if !s.Sandbox.Enabled.Bool || !s.SkipDangerous.Bool {
		t.Errorf("booleans = %+v %+v", s.Sandbox.Enabled, s.SkipDangerous)
	}
	if len(s.Allow.Items) != 1 || len(s.Ask.Items) != 1 || len(s.Deny.Items) != 1 {
		t.Errorf("lists = %+v %+v %+v", s.Allow, s.Ask, s.Deny)
	}
	if len(s.Env) != 2 || s.Env[0].Name != "GITHUB_TOKEN" || !s.Env[0].CredentialNamed || s.Env[1].Form != "reference" {
		t.Errorf("env = %+v", s.Env)
	}
}

func TestSettingsWrongTypes(t *testing.T) {
	f := read(t, tempDir(t), `{"permissions": {"allow": "Bash", "defaultMode": 3}, "sandbox": [], "skipDangerousModePermissionPrompt": "yes"}`)
	s := f.settings
	if s.State != facts.StatePresent {
		t.Fatalf("a wrong-typed key must not make the whole file unknown: %s", s.State)
	}
	for name, state := range map[string]facts.State{
		"allow": s.Allow.State, "defaultMode": s.DefaultMode.State, "sandbox.enabled": s.Sandbox.Enabled.State,
		"skipDangerous": s.SkipDangerous.State, "deny": s.Deny.State,
	} {
		want := facts.StateUnknown
		if name == "deny" {
			want = facts.StateNotFound
		}
		if state != want {
			t.Errorf("%s = %s, want %s", name, state, want)
		}
	}
	if f = read(t, tempDir(t), `{"permissions": []}`); f.settings.Allow.State != facts.StateUnknown {
		t.Errorf("permissions of the wrong type must make its keys unknown")
	}
}

func TestSettingsStates(t *testing.T) {
	if f := read(t, tempDir(t), ""); f.settings.State != facts.StateNotFound {
		t.Errorf("missing file: %s", f.settings.State)
	}
	for _, content := range []string{`{"a": 1,}`, `null`, `[1]`} {
		f := read(t, tempDir(t), content)
		if f.settings.State != facts.StateUnknown || f.settings.Reason != facts.ReasonMalformed {
			t.Errorf("%q: %s %s", content, f.settings.State, f.settings.Reason)
		}
	}
	if os.Geteuid() != 0 {
		dir := tempDir(t)
		writeFile(t, filepath.Join(dir, "settings.json"), "{}")
		if err := os.Chmod(filepath.Join(dir, "settings.json"), 0); err != nil {
			t.Fatal(err)
		}
		if f := read(t, dir, ""); f.settings.Reason != facts.ReasonUnreadable {
			t.Errorf("unreadable: %s", f.settings.Reason)
		}
	}
}

func TestNewKeys(t *testing.T) {
	s := decode(facts.ScopeUser, `{
		"autoUpdatesChannel": "stable",
		"disableAutoMode": "disable",
		"env": {"DISABLE_AUTOUPDATER": "1", "DISABLE_UPDATES": "0", "OTHER": "1"}
	}`)
	if s.ChannelKey.Text != "stable" || s.DisableAuto.Text != "disable" {
		t.Errorf("channel = %+v, disableAutoMode = %+v", s.ChannelKey, s.DisableAuto)
	}
	if !slices.Equal(s.UpdateFlags, []string{"DISABLE_AUTOUPDATER"}) {
		t.Errorf("update flags = %v, want only the listed variable that is 1", s.UpdateFlags)
	}
	if s.PolicyKeys["env"] != claudecode.KindObject || s.PolicyKeys["autoUpdatesChannel"] != claudecode.KindString {
		t.Errorf("policy keys = %v", s.PolicyKeys)
	}
	if s.KeptKinds["permissions.allow"] != "" {
		t.Errorf("an absent key has no kind: %v", s.KeptKinds)
	}
	if got := decode(facts.ScopeUser, `{"autoUpdatesChannel": "token=abc123"}`).ChannelKey.Text; strings.Contains(got, "abc123") {
		t.Errorf("a secret-looking channel value must be reduced at the parse boundary: %q", got)
	}
	wrong := decode(facts.ScopeUser, `{"autoUpdatesChannel": 3, "disableAutoMode": true}`)
	if wrong.ChannelKey.State != facts.StateUnknown || wrong.DisableAuto.State != facts.StateUnknown {
		t.Errorf("wrong types must be unknown: %+v %+v", wrong.ChannelKey, wrong.DisableAuto)
	}
}

func TestDisableAutoForms(t *testing.T) {
	tests := []struct {
		name, doc string
		want      facts.State
		text      string
	}{
		{"neither", `{}`, facts.StateNotFound, ""},
		{"nested only", `{"permissions": {"disableAutoMode": "disable"}}`, facts.StatePresent, "disable"},
		{"top level only", `{"disableAutoMode": "disable"}`, facts.StatePresent, "disable"},
		{"both", `{"disableAutoMode": "disable", "permissions": {"disableAutoMode": "disable"}}`, facts.StatePresent, "disable"},
		{"disable from one form wins", `{"disableAutoMode": "x", "permissions": {"disableAutoMode": "disable"}}`, facts.StatePresent, "disable"},
		{"a wrong-typed form is unknown", `{"disableAutoMode": 1, "permissions": {"disableAutoMode": "x"}}`, facts.StateUnknown, ""},
		{"null counts as not set", `{"disableAutoMode": null}`, facts.StateNotFound, ""},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := decode(facts.ScopeUser, tt.doc).DisableAuto
			if got.State != tt.want || got.Text != tt.text {
				t.Fatalf("disableAutoMode = %+v, want %s %q", got, tt.want, tt.text)
			}
		})
	}
}

func TestRulesOnlyManagedOnly(t *testing.T) {
	doc := `{"allowManagedPermissionRulesOnly": true, "managedSourcesBehavior": "merge"}`
	for scope, want := range map[string]bool{
		facts.ScopeManaged: true, facts.ScopeManagedRemote: true,
		facts.ScopeUser: false, facts.ScopeProject: false, facts.ScopeProjectLocal: false,
	} {
		s := decode(scope, doc)
		if got := s.ManagedRulesOnly.State == facts.StatePresent && s.ManagedRulesOnly.Bool; got != want {
			t.Errorf("%s: allowManagedPermissionRulesOnly read = %v, want %v", scope, got, want)
		}
		if got := s.ManagedBehaviour.Text == "merge"; got != want {
			t.Errorf("%s: managedSourcesBehavior read = %v, want %v", scope, got, want)
		}
	}
	if s := decode(facts.ScopeManaged, `{"allowManagedPermissionRulesOnly": "yes"}`); s.ManagedRulesOnly.State != facts.StateUnknown {
		t.Errorf("a wrong type is unknown, got %+v", s.ManagedRulesOnly)
	}
}

func TestNullKeys(t *testing.T) {
	s := decode(facts.ScopeUser, `{
		"permissions": null,
		"sandbox": {"enabled": null},
		"env": null,
		"autoUpdatesChannel": null,
		"skipDangerousModePermissionPrompt": null
	}`)
	for name, state := range map[string]facts.State{
		"defaultMode": s.DefaultMode.State, "allow": s.Allow.State, "sandbox.enabled": s.Sandbox.Enabled.State,
		"channel": s.ChannelKey.State, "skipDangerous": s.SkipDangerous.State,
	} {
		if state != facts.StateNotFound {
			t.Errorf("%s = %s, a null is not set", name, state)
		}
	}
	if s.EnvState != facts.StateNotFound {
		t.Errorf("env null = %s", s.EnvState)
	}
	for _, key := range []string{"permissions", "sandbox.enabled", "env", "autoUpdatesChannel", "skipDangerousModePermissionPrompt"} {
		if !s.Nulls[key] {
			t.Errorf("null at %q not recorded: %v", key, s.Nulls)
		}
	}
	if s.PolicyKeys["permissions"] != claudecode.KindNull {
		t.Errorf("a null policy key keeps its kind: %v", s.PolicyKeys)
	}
}

func TestPluginUpdateFlagsByScope(t *testing.T) {
	opt := testOptions
	opt.pluginUpdateVariables = []string{"DISABLE_UPDATES", "CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC", "FORCE_AUTOUPDATE_PLUGINS"}
	doc := []byte(`{"env":{"DISABLE_UPDATES":"0","CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC":"1","FORCE_AUTOUPDATE_PLUGINS":1,"OTHER":"secret-value"}}`)
	for _, tc := range []struct {
		scope string
		want  []string
	}{
		{facts.ScopeUser, []string{"CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC", "FORCE_AUTOUPDATE_PLUGINS"}},
		{facts.ScopeManaged, []string{"CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC", "FORCE_AUTOUPDATE_PLUGINS"}},
		{facts.ScopeProject, nil},
		{facts.ScopeProjectLocal, nil},
	} {
		s := decodeSettings(doc, "src", tc.scope, opt).settings
		if !slices.Equal(s.PluginUpdateFlags, tc.want) || len(s.UpdateFlags) != 0 {
			t.Errorf("scope %s: plugin %v agent %v", tc.scope, s.PluginUpdateFlags, s.UpdateFlags)
		}
		if strings.Contains(fmt.Sprintf("%+v", s), "secret-value") {
			t.Errorf("scope %s retained an environment literal", tc.scope)
		}
	}
}

func TestFR3C03InstructionFiles(t *testing.T) {
	mode := func(m claudecode.InstructionMode) string { return string(m.State) + "/" + m.Mode }
	read := func(scope, plugins string) claudecode.InstructionFilesSetting {
		return decode(scope, `{"pluginConfigs": `+plugins+`}`).Plugins.InstructionFiles
	}
	t.Run("both ids, each value", func(t *testing.T) {
		for _, m := range []string{claudecode.ModeClaudeOrAgents, claudecode.ModeClaudeAndAgent, claudecode.ModeClaudeOnly, claudecode.ModeManagedOnly} {
			got := read(facts.ScopeUser, `{"cc-plugin-agents-md@builtin": {"options": {"instructionFiles": "`+m+`"}}, "agents-md@builtin": {"options": {"instructionFiles": "claude-md"}}}`)
			if mode(got.Current) != "present/"+m || mode(got.Legacy) != "present/claude-md" {
				t.Errorf("%s: %s %s", m, mode(got.Current), mode(got.Legacy))
			}
		}
	})
	t.Run("scope does not change what is read", func(t *testing.T) {
		for _, scope := range []string{facts.ScopeUser, facts.ScopeProject, facts.ScopeManaged} {
			got := read(scope, `{"cc-plugin-agents-md@builtin": {"options": {"instructionFiles": "managed-only"}}}`)
			if mode(got.Current) != "present/managed-only" || got.Legacy.State != facts.StateNotFound {
				t.Errorf("%s: %+v", scope, got)
			}
		}
	})
	t.Run("absent, other plugins and other options", func(t *testing.T) {
		if got := decode(facts.ScopeUser, `{}`).Plugins.InstructionFiles; got.Current.State != facts.StateNotFound || got.Legacy.State != facts.StateNotFound {
			t.Errorf("no key: %+v", got)
		}
		got := read(facts.ScopeUser, `{"other@market": {"options": {"instructionFiles": "claude-md"}}, "cc-plugin-agents-md@builtin": {"options": {"other": "claude-md"}}, "agents-md@builtin": {}}`)
		if got.Current.State != facts.StateNotFound || got.Legacy.State != facts.StateNotFound {
			t.Errorf("%+v", got)
		}
	})
	t.Run("anything else is unknown", func(t *testing.T) {
		for name, plugins := range map[string]string{
			"unlisted value":  `{"cc-plugin-agents-md@builtin": {"options": {"instructionFiles": "everything"}}}`,
			"not a string":    `{"cc-plugin-agents-md@builtin": {"options": {"instructionFiles": 3}}}`,
			"options a list":  `{"cc-plugin-agents-md@builtin": {"options": ["claude-md"]}}`,
			"entry a string":  `{"cc-plugin-agents-md@builtin": "claude-md"}`,
			"the id repeated": `{"cc-plugin-agents-md@builtin": {"options": {"instructionFiles": "claude-md"}}, "cc-plugin-agents-md@builtin": {"options": {"instructionFiles": "managed-only"}}}`,
		} {
			if got := read(facts.ScopeUser, plugins).Current; got.State != facts.StateUnknown || got.Mode != "" {
				t.Errorf("%s: %+v", name, got)
			}
		}
		for name, plugins := range map[string]string{"a list": `[]`, "a string": `"x"`} {
			if got := read(facts.ScopeUser, plugins); got.Current.State != facts.StateUnknown || got.Legacy.State != facts.StateUnknown {
				t.Errorf("%s: %+v", name, got)
			}
		}
	})
}

func TestFR3C02Excludes(t *testing.T) {
	const canary = "excludeCanary8m2"
	for name, tt := range map[string]struct {
		json  string
		state facts.State
		count int
	}{
		"absent":    {`{}`, facts.StateNotFound, 0},
		"null":      {`{"claudeMdExcludes": null}`, facts.StateNotFound, 0},
		"empty":     {`{"claudeMdExcludes": []}`, facts.StatePresent, 0},
		"patterns":  {`{"claudeMdExcludes": ["**/` + canary + `/CLAUDE.md", "/home/u/other/.claude/rules/**", "x"]}`, facts.StatePresent, 3},
		"a string":  {`{"claudeMdExcludes": "**/CLAUDE.md"}`, facts.StateUnknown, 0},
		"mixed":     {`{"claudeMdExcludes": ["a", 2]}`, facts.StateUnknown, 0},
		"an object": {`{"claudeMdExcludes": {"a": "b"}}`, facts.StateUnknown, 0},
	} {
		got := decode(facts.ScopeProject, tt.json).ClaudeMdExcludes
		if got.State != tt.state || got.Count != tt.count {
			t.Errorf("%s: %+v", name, got)
		}
		if strings.Contains(fmt.Sprintf("%+v", got), canary) {
			t.Errorf("%s: a pattern was kept", name)
		}
	}
}

func TestFR3C09ManagedClaudeMd(t *testing.T) {
	const canary = "claudeMdCanary5w7"
	text := `{"claudeMd": "Always be careful ` + canary + `\nline two \u202e hidden"}`
	got := decode(facts.ScopeManaged, text).ClaudeMd
	if got.Kind != claudecode.InstructionMemory || got.Origin != claudecode.OriginManagedInline || got.Key != "claudeMd" || got.State != facts.StatePresent {
		t.Fatalf("%+v", got)
	}
	if len(got.Occurrences) != 1 || got.Occurrences[0].CodePoint != 0x202E || got.Occurrences[0].Line != 2 || got.Occurrences[0].Column != 10 {
		t.Fatalf("occurrences: %+v", got.Occurrences)
	}
	if strings.Contains(fmt.Sprintf("%+v", got), canary) {
		t.Fatal("the instruction text was kept")
	}
	if got := decode(facts.ScopeUser, text).ClaudeMd; got.Kind != "" {
		t.Errorf("a user document's claudeMd was read: %+v", got)
	}
	if got := decode(facts.ScopeManaged, `{"claudeMd": 5}`).ClaudeMd; got.State != facts.StateUnknown || got.Reason != facts.ReasonMalformed {
		t.Errorf("wrong type: %+v", got)
	}
	if got := decode(facts.ScopeManaged, `{}`).ClaudeMd; got.Kind != "" {
		t.Errorf("absent: %+v", got)
	}
}

// TestFR6B02DenyInsteadOfPrompting checks that permissions.denyInsteadOfPrompting is read from
// user and managed settings only, because a repository cannot set it (research P118).
func TestFR6B02DenyInsteadOfPrompting(t *testing.T) {
	const doc = `{"permissions": {"denyInsteadOfPrompting": true}}`
	tests := []struct {
		name  string
		scope string
		doc   string
		state facts.State
		value bool
	}{
		{"user", facts.ScopeUser, doc, facts.StatePresent, true},
		{"managed", facts.ScopeManaged, doc, facts.StatePresent, true},
		{"user false", facts.ScopeUser, `{"permissions": {"denyInsteadOfPrompting": false}}`, facts.StatePresent, false},
		{"absent", facts.ScopeUser, `{"permissions": {}}`, facts.StateNotFound, false},
		{"null counts as not set", facts.ScopeUser, `{"permissions": {"denyInsteadOfPrompting": null}}`, facts.StateNotFound, false},
		{"wrong type", facts.ScopeUser, `{"permissions": {"denyInsteadOfPrompting": "yes"}}`, facts.StateUnknown, false},
		{"permissions of the wrong type", facts.ScopeUser, `{"permissions": []}`, facts.StateUnknown, false},
		{"project is ignored", facts.ScopeProject, doc, facts.StateNotFound, false},
		{"local is ignored", facts.ScopeProjectLocal, doc, facts.StateNotFound, false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := decode(tt.scope, tt.doc).DenyInsteadOfPrompting
			if got.State != tt.state || got.Bool != tt.value {
				t.Fatalf("value = %+v, want state %s bool %v", got, tt.state, tt.value)
			}
		})
	}
}

// TestFR6B02AutoDuringPlan checks that useAutoModeDuringPlan is read from user, local and managed
// settings, never from a project's shared file (research P117).
func TestFR6B02AutoDuringPlan(t *testing.T) {
	const doc = `{"useAutoModeDuringPlan": false}`
	tests := []struct {
		name  string
		scope string
		doc   string
		state facts.State
		value bool
	}{
		{"user", facts.ScopeUser, doc, facts.StatePresent, false},
		{"local", facts.ScopeProjectLocal, doc, facts.StatePresent, false},
		{"managed", facts.ScopeManaged, doc, facts.StatePresent, false},
		{"true", facts.ScopeUser, `{"useAutoModeDuringPlan": true}`, facts.StatePresent, true},
		{"absent", facts.ScopeUser, `{}`, facts.StateNotFound, false},
		{"wrong type", facts.ScopeUser, `{"useAutoModeDuringPlan": 0}`, facts.StateUnknown, false},
		{"shared project file is ignored", facts.ScopeProject, doc, facts.StateNotFound, false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := decode(tt.scope, tt.doc).AutoDuringPlan
			if got.State != tt.state || got.Bool != tt.value {
				t.Fatalf("value = %+v, want state %s bool %v", got, tt.state, tt.value)
			}
		})
	}
}

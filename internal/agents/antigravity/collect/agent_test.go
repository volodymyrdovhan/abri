package collect

import (
	"encoding/json"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/volodymyrdovhan/abri/internal/facts"
	"github.com/volodymyrdovhan/abri/internal/platform"
	"github.com/volodymyrdovhan/abri/internal/platform/fake"
	"github.com/volodymyrdovhan/abri/internal/safefs"
)

// scan is a scan of invented files below a temporary root, where "user" is the user's home and
// {root} in a file is the root.
type scan struct {
	root   string
	result facts.AgentResult
	opened []string
}

type files map[string]string

type setup struct {
	projects []string
	env      map[string]string
	links    map[string]string
	homes    []string
	notOwned []string
	change   func(place func(string) string)
}

func run(t *testing.T, tree files, s setup) scan {
	t.Helper()
	root, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	place := func(p string) string { return filepath.Join(root, filepath.FromSlash(p)) }
	must := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	must(os.MkdirAll(place("user"), 0o755))
	for name, content := range tree {
		must(os.MkdirAll(filepath.Dir(place(name)), 0o755))
		must(os.WriteFile(place(name), []byte(strings.ReplaceAll(content, "{root}", root)), 0o600))
	}
	for link, target := range s.links {
		must(os.MkdirAll(filepath.Dir(place(link)), 0o755))
		must(os.Symlink(target, place(link)))
	}
	if s.change != nil {
		s.change(place)
	}
	out := scan{root: root}
	anchors := fake.New(root, platform.MacOS)
	anchors.NotOwned = s.notOwned
	agent := Agent{Anchors: anchors, Observe: func(op safefs.Op, p string) {
		if op == safefs.OpOpen || op == safefs.OpReadDir {
			out.opened = append(out.opened, p)
		}
	}}
	for _, h := range s.homes {
		agent.Homes = append(agent.Homes, place(h))
	}
	req := facts.ScanRequest{Env: map[string]string{}, Now: time.Date(2026, 12, 25, 9, 0, 0, 0, time.UTC)}
	for k, v := range s.env {
		req.Env[k] = strings.ReplaceAll(v, "{root}", root)
	}
	for _, p := range s.projects {
		req.Projects = append(req.Projects, place(p))
	}
	req.Data.SensitiveLocations = []facts.SensitiveLocation{
		{Category: "ssh", Label: "SSH private keys", Anchor: "home", Path: ".ssh/id_rsa", Kind: "file"},
		{Category: "dotenv", Label: "project environment files", Anchor: "project", Path: ".env", Kind: "file"},
	}
	req.Data.CredentialNames = []string{"*TOKEN*", "*API_KEY*", "*SECRET*", "*PASSWORD*"}
	req.Data.PackageRunners = []string{"npx"}
	req.Data.FileReaders = []string{"cat"}
	res, err := agent.Scan(t.Context(), req)
	must(err)
	out.result = res
	return out
}

const (
	settingsPath = "user/.gemini/antigravity-cli/settings.json"
	shared       = "user/.gemini/config/"
	git          = "user/work/.git/HEAD"
	trusted      = `"trustedWorkspaces": ["{root}/user/work"]`
)

var work = setup{projects: []string{"user/work"}}

// value is an attribute of the first fact of a kind whose subject holds a text.
func (s scan) value(kind, subject, name string) string {
	for _, f := range s.result.Facts {
		if f.Kind == kind && strings.Contains(f.Subject, subject) {
			switch v := f.Attrs[name].(type) {
			case string:
				return v
			case bool:
				if v {
					return "true"
				}
				return "false"
			}
		}
	}
	return ""
}

func (s scan) source(t *testing.T, suffix string) facts.Source {
	t.Helper()
	i := slices.IndexFunc(s.result.Sources, func(o facts.Source) bool { return strings.HasSuffix(o.Path, suffix) })
	if i < 0 {
		t.Fatalf("no source %s in %v", suffix, s.result.Sources)
	}
	return s.result.Sources[i]
}

// clean fails when a file with a canary was opened, or its text reached the result.
func (s scan) clean(t *testing.T, names ...string) {
	t.Helper()
	for _, p := range s.opened {
		if slices.ContainsFunc(names, func(n string) bool { return strings.HasSuffix(p, n) }) {
			t.Errorf("opened %s", p)
		}
	}
	data, err := json.Marshal(s.result)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(data), "CANARY") {
		t.Error("a canary reached the result")
	}
}

func TestPolicy(t *testing.T) {
	type want struct{ shell, network, edit, read, ssh, env string }
	const (
		auto    = `"agentMode": "auto"`
		plain   = `"agentMode": ""`
		edits   = `"agentMode": "accept-edits"`
		sandbox = `"toolPermission": "proceed-in-sandbox", "enableTerminalSandbox": true`
	)
	asks := want{"none", "asks", "asks none", "project", "no", "yes"}
	open := want{"unknown", "unknown", "unknown unknown", "unknown", "unknown", "unknown"}
	all := want{"any", "allowed", "allowed anywhere", "whole-disk", "yes", "yes"}
	strict := want{"none", "asks", "asks none", "none", "no", "no"}
	tests := []struct {
		name, settings string
		want           want
		more           files
	}{
		{"nothing set", ``, open, nil},
		{"auto", auto, open, nil},
		{"default mode", plain, asks, nil},
		{"plan mode", `"agentMode": "plan"`, asks, nil},
		{"unlisted mode", `"agentMode": "new"`, open, nil},
		{"unlisted permission", plain + `, "toolPermission": "new"`, open, nil},
		{"accept edits", edits, want{"none", "asks", "allowed project", "project", "no", "yes"}, nil},
		{"accept edits everywhere", edits + `, "allowNonWorkspaceAccess": true`, want{"none", "asks", "allowed anywhere", "whole-disk", "yes", "yes"}, nil},
		{"always proceed", `"toolPermission": "always-proceed"`, all, nil},
		{"always proceed over auto", auto + `, "toolPermission": "always-proceed"`, all, nil},
		{"strict over auto and allow rules", auto + `, "toolPermission": "strict", "permissions": {"allow": ["command(*)", "read_file(*)", "read_url(*)"]}`, strict, nil},
		{"sandbox", edits + ", " + sandbox, want{"sandboxed", "asks", "allowed project", "project", "no", "yes"}, nil},
		{"sandbox off", plain + `, "toolPermission": "proceed-in-sandbox"`, asks, nil},
		{"sandbox that only holds", plain + `, "enableTerminalSandbox": true`, asks, nil},
		{"every command allowed", plain + `, "permissions": {"allow": ["command(*)"]}`, all, nil},
		{"ask before every command wins", plain + `, "permissions": {"allow": ["command(*)"], "ask": ["command(*)"]}`, asks, nil},
		{"ask before every command, always proceed", `"toolPermission": "always-proceed", "permissions": {"ask": ["command(*)"]}`, want{"none", "allowed", "unknown unknown", "project", "no", "yes"}, nil},
		{"older rule", plain + `, "permissions": {"allow": ["unsandboxed(*)"]}`, open, nil},
		{"older rule for a program that prints files", plain + `, "permissions": {"allow": ["unsandboxed(cat)"]}`, want{"none", "asks", "asks none", "project", "unknown", "yes"}, nil},
		{"every site", plain + `, "permissions": {"allow": ["read_url(*)"]}`, want{"none", "allowed", "asks none", "project", "no", "yes"}, nil},
		{"every file", plain + `, "permissions": {"allow": ["read_file(*)"]}`, want{"none", "asks", "asks none", "whole-disk", "yes", "yes"}, nil},
		{"writing implies reading", plain + `, "permissions": {"allow": ["write_file(*)"]}`, want{"none", "asks", "allowed anywhere", "whole-disk", "yes", "yes"}, nil},
		{"one folder", plain + `, "permissions": {"allow": ["read_file({root}/user/.SSH)"]}`, want{"none", "asks", "asks none", "project", "yes", "yes"}, nil},
		{"a tilde is not documented", plain + `, "permissions": {"allow": ["read_file(~/.ssh)"]}`, want{"none", "asks", "asks none", "project", "unknown", "yes"}, nil},
		{"denied file", plain + `, "allowNonWorkspaceAccess": true, "permissions": {"deny": ["read_file({root}/user/.ssh)"]}`, want{"none", "asks", "asks none", "whole-disk", "no", "yes"}, nil},
		{"a denied tilde does not count", plain + `, "allowNonWorkspaceAccess": true, "permissions": {"deny": ["read_file(~/.ssh)"]}`, want{"none", "asks", "asks none", "whole-disk", "yes", "yes"}, nil},
		{"denied file, any command", `"toolPermission": "always-proceed", "permissions": {"deny": ["read_file(*)"]}`, all, nil},
		{"a command that prints files", plain + `, "permissions": {"allow": ["command(cat)"]}`, want{"none", "asks", "asks none", "project", "yes", "yes"}, nil},
		{"a command that prints one file and what follows it", plain + `, "permissions": {"allow": ["command(cat notes.txt)"]}`, want{"none", "asks", "asks none", "project", "unknown", "yes"}, nil},
		{"a denied file beside it", plain + `, "permissions": {"allow": ["command(cat notes.txt)"], "deny": ["read_file({root}/user/.ssh)"]}`, want{"none", "asks", "asks none", "project", "unknown", "yes"}, nil},
		{"a command that prints files, perhaps denied", plain + `, "permissions": {"allow": ["command(cat)"], "deny": ["command(regex:c.t)"]}`, want{"none", "asks", "asks none", "project", "unknown", "yes"}, nil},
		{"strict over a rule that may be denied", `"toolPermission": "strict", "permissions": {"allow": ["command(cat)"], "deny": ["command(regex:c.t)"]}`, strict, nil},
		{"a denied command that prints files", plain + `, "permissions": {"allow": ["command(cat notes.txt)"], "deny": ["command(cat)"]}`, asks, nil},
		{"shared rules", plain, open, files{shared + "config.json": `{"x": {"allow": ["command(git)"]}}`}},
		{"shared file without rules", plain, asks, files{shared + "config.json": `{"plugins": {}}`}},
		{"damaged shared file", plain, open, files{shared + "config.json": `{`}},
		{"default project", plain, open, files{shared + "projects/default-cli-project.json": `{"permissionGrants": {"allow": ["command(git)"]}}`}},
		{"shared rules take nothing away", `"toolPermission": "always-proceed"`, all, files{shared + "config.json": `{"deny": ["command(*)"]}`}},
		{"denied, whatever a shared rule allows", plain + `, "permissions": {"deny": ["command(*)", "read_file(*)"]}`, want{"none", "unknown", "denied none", "none", "no", "no"}, files{shared + "config.json": `{"allow": ["command(git)"]}`}},
		{"wrong type", `"toolPermission": 1`, open, nil},
		{"the default mode by its name in /config", `"agentMode": "default"`, open, nil},

		{"strict beside another project's file", `"toolPermission": "strict"`, open, files{shared + "projects/mine.json": `{"permissionGrants": {"allow": ["command(git)"]}}`}},
		{"strict beside a rule of another form", `"toolPermission": "strict"`, open, files{shared + "config.json": `{"grants": [{"action": "command", "target": "*"}]}`}},
		{"strict beside a file without rules", `"toolPermission": "strict"`, strict, files{shared + "config.json": `{"$schema": "x", "plugins": {"a": {"enabled": true}}, "sidecars": {"b": {"enabled": true, "projectId": "1"}}, "empty": []}`}},
		{"a rule beside the plugins", plain, open, files{shared + "config.json": `{"plugins": {"a": {"allow": ["command(git)"]}}}`}},
		{"ask before every command, project rules", plain + `, "permissions": {"ask": ["command(*)"]}`, open, files{shared + "projects/mine.json": `{"permissionGrants": {"allow": ["command(git)"]}}`}},
		{"ask before every file, project rules", plain + `, "permissions": {"deny": ["command(*)"], "ask": ["read_file(*)", "write_file(*)"]}`, want{"none", "unknown", "unknown unknown", "unknown", "unknown", "unknown"}, files{shared + "projects/mine.json": `{"permissionGrants": {"allow": ["command(git)"]}}`}},
		{"ask before every site, always proceed, project rules", `"toolPermission": "always-proceed", "permissions": {"deny": ["command(*)"], "ask": ["read_url(*)", "execute_url(*)"]}`, want{"none", "unknown", "unknown unknown", "unknown", "unknown", "unknown"}, files{shared + "projects/mine.json": `{"permissionGrants": {"allow": ["command(git)"]}}`}},

		{"a pattern for every command", plain + `, "permissions": {"allow": ["command(regex:.*)"]}`, all, nil},
		{"a pattern for every command, in a group", plain + `, "permissions": {"allow": ["command(regex:^(.+)$)"]}`, all, nil},
		{"a pattern for nearly every command", plain + `, "permissions": {"allow": ["command(regex:[a-z-]+ .*)"]}`, all, nil},
		{"ask before a pattern for every command", plain + `, "permissions": {"allow": ["command(*)"], "ask": ["command(regex:.*)"]}`, asks, nil},
		{"ask before a pattern for nearly every command", plain + `, "permissions": {"allow": ["command(*)"], "ask": ["command(regex:[a-z-]+ .*)"]}`, all, nil},
		{"a pattern for one program", plain + `, "permissions": {"allow": ["command(regex:git( .*)?)", "command(regex:npm run (build|lint))"]}`, asks, nil},
		{"a pattern for a program that prints files", plain + `, "permissions": {"allow": ["command(regex:(cat|less) .*)"]}`, want{"none", "asks", "asks none", "project", "yes", "yes"}, nil},
		{"a word pattern for a program that prints files", plain + `, "permissions": {"allow": ["command(regex:c.t)"]}`, want{"none", "asks", "asks none", "project", "yes", "yes"}, nil},
		{"a pattern for a program that prints some files", plain + `, "permissions": {"allow": ["command(regex:cat notes.*)"]}`, want{"none", "asks", "asks none", "project", "unknown", "yes"}, nil},
		{"a pattern that cannot be read", plain + `, "permissions": {"allow": ["command(regex:cat (?=x))"]}`, want{"none", "asks", "asks none", "project", "unknown", "yes"}, nil},
		{"a program that prints files, by its path", plain + `, "permissions": {"allow": ["command(/bin/cat)"]}`, want{"none", "asks", "asks none", "project", "yes", "yes"}, nil},
		{"a program that is not named", plain + `, "permissions": {"allow": ["command(X=1 cat)"]}`, want{"none", "asks", "asks none", "project", "unknown", "yes"}, nil},

		{"writing below a folder above the home", plain + `, "permissions": {"allow": ["write_file({root}/user)"]}`, want{"none", "asks", "allowed named-paths", "project", "yes", "yes"}, nil},
		{"writing elsewhere", plain + `, "permissions": {"allow": ["write_file(/srv)"]}`, want{"none", "asks", "allowed named-paths", "project", "no", "yes"}, nil},
		{"writing elsewhere, mode open", `"permissions": {"allow": ["write_file(/srv)"]}`, want{"unknown", "unknown", "allowed unknown", "unknown", "unknown", "unknown"}, nil},
		{"writing elsewhere, asked", plain + `, "permissions": {"allow": ["write_file(/srv)"], "ask": ["write_file(*)"]}`, asks, nil},
		{"writing elsewhere, denied", plain + `, "permissions": {"allow": ["write_file(/srv/a)"], "deny": ["read_file(/srv)"]}`, asks, nil},
		{"writing elsewhere, perhaps denied", plain + `, "permissions": {"allow": ["write_file(/srv)"], "deny": ["write_file(/s*)"]}`, want{"none", "asks", "unknown unknown", "project", "no", "yes"}, nil},
		{"writing elsewhere, strict", `"toolPermission": "strict", "permissions": {"allow": ["write_file(/srv)"]}`, strict, nil},

		{"auto, ask before writing", auto + `, "permissions": {"ask": ["write_file(*)"]}`, open, nil},
		{"auto, ask before reading", auto + `, "permissions": {"ask": ["read_file(*)"]}`, open, nil},
		{"auto, reading denied", auto + `, "permissions": {"deny": ["read_file(*)"]}`, open, nil},
		{"sandbox, ask before writing", `"agentMode": "", ` + sandbox + `, "permissions": {"ask": ["write_file(*)"]}`, want{"sandboxed", "asks", "allowed project", "project", "no", "yes"}, nil},
		{"sandbox, ask before reading", `"agentMode": "", ` + sandbox + `, "permissions": {"ask": ["read_file(*)"]}`, want{"sandboxed", "asks", "allowed project", "project", "no", "no"}, nil},
		{"sandbox, reading denied", `"agentMode": "", ` + sandbox + `, "permissions": {"deny": ["read_file(*)"]}`, want{"sandboxed", "asks", "denied none", "none", "no", "no"}, nil},
		{"sandbox, mode open, ask before reading", sandbox + `, "permissions": {"ask": ["read_file(*)"]}`, want{"sandboxed", "unknown", "unknown unknown", "unknown", "unknown", "unknown"}, nil},

		{"unlisted permission, ask before every command", plain + `, "toolPermission": "new", "permissions": {"ask": ["command(*)"]}`, want{"none", "unknown", "unknown unknown", "unknown", "unknown", "unknown"}, nil},
		{"unlisted permission, files outside", plain + `, "toolPermission": "new", "allowNonWorkspaceAccess": true`, open, nil},
		{"unlisted permission, ask before every command and site", plain + `, "toolPermission": "new", "permissions": {"ask": ["command(*)", "read_url(*)", "execute_url(*)"]}`, want{"none", "asks", "unknown unknown", "unknown", "unknown", "unknown"}, nil},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			settings := trusted
			if tt.settings != "" {
				settings += ", " + tt.settings
			}
			tree := files{settingsPath: "{" + settings + "}", git: "", "user/.ssh/id_rsa": "CANARY", "user/work/.env": "CANARY"}
			maps.Copy(tree, tt.more)
			s := run(t, tree, work)
			s.clean(t, "/id_rsa", "/.env")
			got := want{
				s.value(facts.KindCapabilityShell, "", "unprompted"), s.value(facts.KindCapabilityNetwork, "", "result"),
				s.value(facts.KindCapabilityFileEdit, "", "result") + " " + s.value(facts.KindCapabilityFileEdit, "", "area"),
				s.value(facts.KindCapabilityFileRead, "", "area"),
				s.value(facts.KindResourceSensitive, "ssh", "reachable"), s.value(facts.KindResourceSensitive, "dotenv", "reachable"),
			}
			if got != tt.want {
				t.Errorf("\n got %+v\nwant %+v", got, tt.want)
			}
			for _, f := range s.result.Facts {
				if r, _ := f.Attrs["reason"].(string); f.Evidence.State == facts.EvidenceUnknown && r == "" {
					t.Errorf("%s %s is unknown without a reason", f.Kind, f.Subject)
				}
			}
		})
	}
}

// Sandboxed commands in auto mode may leave the sandbox, so the result says that it could be more.
func TestSandboxInAutoMode(t *testing.T) {
	s := run(t, files{settingsPath: `{"toolPermission": "proceed-in-sandbox", "enableTerminalSandbox": true}`}, setup{})
	if got := s.value(facts.KindCapabilityShell, "", "unprompted") + " " + s.value(facts.KindCapabilityShell, "", "couldBeAny"); got != "sandboxed true" {
		t.Errorf("shell %s", got)
	}
}

func TestCommandRules(t *testing.T) {
	s := run(t, files{settingsPath: `{"agentMode": "", "permissions": {
		"allow": ["command(git push)", "command(sudo)", "command(gh auth CANARYLETTERS)", "command(regex:npm CANARY.*)", "command(curl -H CANARY)",
			"mcp(a/b)", "read_url(https://mail.example.com/CANARY?x=CANARY)", "write_file(/a/b)", "not a rule", "command (x)"],
		"ask": ["command(git push origin)", "mcp(a/*)", "read_url(example.com)"],
		"deny": ["command(sudo)", "read_file(/a)"]}}`}, setup{})
	s.clean(t)
	got := map[string]string{}
	for _, f := range s.result.Facts {
		if f.Kind == facts.KindCommandRule && f.Attrs["decision"] == "allow" {
			got[f.Attrs["action"].(string)+" "+f.Attrs["prefix"].(string)] = f.Attrs["effective"].(string)
		}
	}
	want := map[string]string{
		"command git push": "allow", "command sudo": "deny", "command gh auth <reduced>": "allow", "command a pattern": "unknown",
		"command curl -H <reduced>": "allow", "mcp a/b": "ask", "read_url mail.example.com": "ask", "write_file /a/b": "deny",
	}
	if !maps.Equal(got, want) {
		t.Errorf("\n got %v\nwant %v", got, want)
	}
}

func TestPresence(t *testing.T) {
	for name, tt := range map[string]struct {
		tree  files
		setup setup
		want  facts.State
	}{
		"nothing":              {nil, setup{}, facts.StateNotFound},
		"only the Gemini CLI":  {files{"user/.gemini/settings.json": "{}", "user/.gemini/GEMINI.md": "x"}, setup{}, facts.StateNotFound},
		"settings":             {files{settingsPath: "{}"}, setup{}, facts.StatePresent},
		"shared folder":        {files{shared + "mcp_config.json": "{}"}, setup{}, facts.StatePresent},
		"only the program":     {files{"user/.local/bin/agy": "x"}, setup{}, facts.StatePresent},
		"not on PATH":          {files{"user/.local/bin/agy": "x"}, setup{env: map[string]string{"PATH": "/none"}}, facts.StateNotFound},
		"a home that is named": {files{"other/antigravity-cli/settings.json": "{}"}, setup{homes: []string{"other"}}, facts.StatePresent},
		"another user's home":  {files{settingsPath: "{}"}, setup{notOwned: []string{".gemini"}}, facts.StateUnknown},
	} {
		t.Run(name, func(t *testing.T) {
			s := run(t, tt.tree, tt.setup)
			if s.result.State != tt.want {
				t.Errorf("state %s, want %s", s.result.State, tt.want)
			}
			if tt.want != facts.StatePresent && len(s.opened) > 0 {
				t.Errorf("opened %v", s.opened)
			}
			if s.result.Version != "" {
				t.Errorf("version %q", s.result.Version)
			}
		})
	}
	if scope := run(t, files{settingsPath: "{}"}, setup{}).result.Scope.Homes; len(scope) != 0 {
		t.Errorf("the default home is in the scope: %v", scope)
	}
	if named := run(t, files{"other/config/hooks.json": "{}"}, setup{homes: []string{"other"}}).result.Scope.Homes; len(named) != 1 || !strings.HasPrefix(named[0], facts.AntigravityHomeScope) {
		t.Errorf("scope %v", named)
	}
}

func TestDamagedFiles(t *testing.T) {
	for name, text := range map[string]string{"cut off": `{"toolPermission": "strict"`, "not an object": `[]`, "null": `null`, "rules of a wrong type": `{"permissions": {"allow": "command(*)"}}`} {
		t.Run(name, func(t *testing.T) {
			s := run(t, files{settingsPath: text, git: ""}, work)
			if got := s.source(t, "/settings.json"); got.State != facts.StateUnknown || got.Reason != facts.ReasonMalformed {
				t.Errorf("source %+v", got)
			}
			if got := s.value(facts.KindCapabilityShell, "", "unprompted"); got != "unknown" {
				t.Errorf("shell %s", got)
			}
			if s.result.Contexts[0].Trusted != "unknown" {
				t.Errorf("trust %q", s.result.Contexts[0].Trusted)
			}
		})
	}
	// A byte order mark is no damage.
	if got := run(t, files{settingsPath: "\xef\xbb\xbf" + `{"toolPermission": "strict"}`}, setup{}).value(facts.KindCapabilityShell, "", "unprompted"); got != "none" {
		t.Errorf("shell %s", got)
	}
	// A damaged extension file leaves what it may hold unknown, and nothing else.
	s := run(t, files{settingsPath: `{"agentMode": ""}`, shared + "mcp_config.json": `{"mcpServers": []}`, shared + "hooks.json": `{`}, setup{})
	if s.value(facts.KindMCPServer, "file:", "unprompted") != "unknown" || s.value(facts.KindHook, "file:", "applies") != "unknown" || s.value(facts.KindCapabilityShell, "", "unprompted") != "none" {
		t.Errorf("facts %+v", s.result.Facts)
	}
}

func TestTrust(t *testing.T) {
	const servers = `{"mcpServers": {"a": {"command": "x"}}}`
	for name, tt := range map[string]struct{ list, trust, applies string }{
		"listed":            {`"{root}/user/work"`, "true", "yes"},
		"listed with slash": {`"{root}/user/work/"`, "true", "yes"},
		"not listed":        {``, "none", "unknown"},
		"folder above":      {`"{root}/user"`, "unknown", "unknown"},
		"similar name":      {`"{root}/user/wor"`, "none", "unknown"},
	} {
		t.Run(name, func(t *testing.T) {
			s := run(t, files{
				settingsPath: `{"trustedWorkspaces": [` + tt.list + `]}`, git: "", "user/work/.agents/mcp_config.json": servers,
				"user/work/.agents/hooks.json": `{"g": {"Stop": [{"command": "x"}]}}`, "user/work/.agents/agents/a.md": "x", "user/work/AGENTS.md": "x",
			}, work)
			got := []string{s.result.Contexts[0].Trusted, s.value(facts.KindMCPServer, "a", "applies"), s.value(facts.KindHook, "", "applies"), s.value(facts.KindInstruction, "a.md", "applies"), s.value(facts.KindInstruction, "AGENTS.md", "applies")}
			if want := []string{tt.trust, tt.applies, tt.applies, tt.applies, "yes"}; !slices.Equal(got, want) {
				t.Errorf("got %v, want %v", got, want)
			}
		})
	}
	s := run(t, files{settingsPath: `{"trustedWorkspaces": ["{root}/user/work", "/elsewhere"]}`, git: ""}, work)
	if got := s.value(facts.KindProjectUnassessed, "", "path"); got != "/elsewhere" {
		t.Errorf("unassessed %q", got)
	}
}

func TestExtensions(t *testing.T) {
	s := run(t, files{
		settingsPath: `{"agentMode": "", ` + trusted + `, "statusLine": {"command": "status --token CANARY"}, "title": true,
			"sandboxProxy": {"http": {"password": "CANARY"}}, "permissions": {"allow": ["mcp(notes/list)", "mcp(helper_tool/*)"], "ask": ["mcp(asked/*)", "mcp(both/x)"]}}`,
		git: "",
		shared + "mcp_config.json": `{"mcpServers": {
			"notes": {"command": "npx", "args": ["-y", "notes@latest", "--token", "CANARY"], "env": {"API_TOKEN": "CANARY"}},
			"asked": {"serverUrl": "http://u:CANARY@asked.example.com/x?key=CANARY", "headers": {"Authorization": "Bearer CANARY"}},
			"local": {"url": "http://127.0.0.1:9/x"}, "off": {"command": "x", "disabled": true}, "both": {"command": "x"},
			"odd": {"command": 1}, "neither": {}, "secret": {"url": "https://s.example.com", "oauth": {"clientSecret": "CANARY"}}}}`,
		"user/work/.agents/mcp_config.json":                       `{"mcpServers": {"both": {"command": "y"}}}`,
		shared + "config.json":                                    `{"plugins": {"off": {"enabled": false}}}`,
		shared + "hooks.json":                                     `{"g": {"PreToolUse": [{"matcher": "*", "hooks": [{"type": "command", "command": "check CANARY"}]}], "Stop": [{"type": "new"}]}, "h": {"enabled": false, "Stop": [{"command": "x"}]}}`,
		shared + "plugins/helper/.antigravity-plugin/plugin.json": `{"name": "helper", "version": "1.0.0"}`,
		shared + "plugins/helper/mcp_config.json":                 `{"mcpServers": {"tool": {"command": "x"}}}`,
		shared + "plugins/helper/rules/AGENTS.md":                 "x",
		shared + "plugins/off/plugin.json":                        `{}`,
		shared + "plugins/off/hooks.json":                         `{"g": {"Stop": [{"command": "x"}]}}`,
		shared + "plugins/other/plugin.json":                      `{"$schema": "https://agent-plugins.org/schemas/1.0.0/plugin.json"}`,
		shared + "plugins/no-manifest/hooks.json":                 `{"g": {"Stop": [{"command": "x"}]}}`,
	}, work)
	s.clean(t)
	for name, want := range map[string]string{
		"notes": "yes stdio no yes", "asked": "yes http yes no", "local": "yes http no no", "off": "no stdio no no",
		"both@": "unknown stdio no no", "odd": "yes unknown unknown unknown", "neither": "yes unknown unknown unknown",
		"secret": "yes http no no", "plugins/helper:tool": "yes stdio no yes", "file:": "unknown  unknown unknown",
	} {
		var got []string
		for _, attr := range []string{"applies", "transport", "plainHTTP", "unprompted"} {
			got = append(got, s.value(facts.KindMCPServer, name, attr))
		}
		if strings.Join(got, " ") != want {
			t.Errorf("server %s: %q, want %q", name, got, want)
		}
	}
	if s.value(facts.KindPlugin, "plugins/off", "applies") != "no" || s.value(facts.KindPlugin, "plugins/helper", "version") != "1.0.0" || s.value(facts.KindPlugin, "no-manifest", "name") != "" {
		t.Error("plugins")
	}
	for subject, applies := range map[string]string{"g.PreToolUse[0]": "yes", "g.Stop[1]": "unknown", "h.Stop[2]": "no", "statusLine": "yes", "plugins/off/": "no", "no-manifest": "", "title": ""} {
		if got := s.value(facts.KindHook, subject, "applies"); got != applies {
			t.Errorf("hook %s: %q, want %q", subject, got, applies)
		}
	}
	var literals []string
	for _, f := range s.result.Facts {
		if f.Kind == facts.KindCredentialLiteral {
			literals = append(literals, f.Attrs["owner"].(string)+" "+f.Attrs["name"].(string))
		}
	}
	slices.Sort(literals)
	if want := []string{"asked headers.Authorization", "asked serverUrl", "notes args", "notes env.API_TOKEN", "secret oauth.clientSecret", "settings sandboxProxy.http.password", "statusLine command"}; !slices.Equal(literals, want) {
		t.Errorf("literals %q", literals)
	}
	if s.value(facts.KindPackageRunner, "notes", "result") != "yes" {
		t.Error("package runner")
	}
}

func TestInstructions(t *testing.T) {
	s := run(t, files{
		settingsPath: `{` + trusted + `}`, git: "",
		"user/.gemini/GEMINI.md": "x", shared + "AGENTS.md": "x",
		shared + "rules/always.md":                         "---\ntrigger: always_on\n---\nx",
		shared + "rules/glob.md":                           "---\r\ntrigger: glob\r\nglobs: \"*.go\"\r\n---\r\nx",
		shared + "rules/none.md":                           "x",
		shared + "rules/broken.md":                         "---\ntrigger: [\n---\nx",
		shared + "skills/one/SKILL.md":                     "a\xe2\x80\x8bb",
		shared + "skills/pack/1.0.0/SKILL.md":              "x",
		shared + "skills/pack/2.0.0/SKILL.md":              "x",
		shared + "skills/single/1.0.0/SKILL.md":            "x",
		shared + "skills/not/a/SKILL.md":                   "x",
		shared + "skills.json":                             "{}",
		shared + "agents/dir/agent.md":                     "---\nmcpServers: {a: {command: x}}\nhooks: {Stop: []}\n---\nx",
		"user/.agents/skills/two/SKILL.md":                 "x",
		"user/.gemini/antigravity-cli/skills/cli/SKILL.md": "x",
		"user/work/_agent/rules/old.md":                    "---\ntrigger: manual\n---\n",
		"user/work/sub/GEMINI.md":                          "x",
		"user/work/AGENTS.md":                              "x",
		"user/work/.gemini/config.json":                    `{"personal_customization_dir": "me"}`,
		"user/AGENTS.md":                                   "x",
	}, setup{projects: []string{"user/work/sub"}})
	got := map[string]string{}
	for _, f := range s.result.Facts {
		if f.Kind == facts.KindInstruction {
			got[strings.TrimPrefix(f.Attrs["path"].(string), "~/")] = f.Attrs["applies"].(string)
			if f.Attrs["contentIdentity"] == "" {
				t.Errorf("%s has no identity state", f.Subject)
			}
		}
	}
	want := map[string]string{
		".gemini/GEMINI.md": "yes", ".gemini/config/AGENTS.md": "yes", ".gemini/config/rules/always.md": "yes", ".gemini/config/rules/glob.md": "conditional",
		".gemini/config/rules/none.md": "no", ".gemini/config/rules/broken.md": "unknown", ".gemini/config/skills/one/SKILL.md": "yes",
		".gemini/config/skills/pack/1.0.0/SKILL.md": "unknown", ".gemini/config/skills/pack/2.0.0/SKILL.md": "unknown", ".gemini/config/skills/single/1.0.0/SKILL.md": "yes",
		".gemini/config/skills.json": "unknown", ".gemini/config/agents/dir/agent.md": "yes", ".agents/skills/two/SKILL.md": "yes",
		".gemini/antigravity-cli/skills/cli/SKILL.md": "yes", "work/_agent/rules/old.md": "conditional", "work/sub/GEMINI.md": "yes", "work/AGENTS.md": "yes",
		"work/.gemini/config.json": "unknown",
	}
	if !maps.Equal(got, want) {
		t.Errorf("\n got %v\nwant %v", got, want)
	}
	if s.value(facts.KindInstructionHidden, "one/SKILL.md", "hidden") != "yes" {
		t.Error("the hidden character was not found")
	}
	if s.value(facts.KindMCPServer, "agent.md", "applies") != "unknown" || s.value(facts.KindHook, "agent.md", "applies") != "unknown" {
		t.Error("what the agent file brings is not listed")
	}
}

// No name, link or second name of a file leads to a credential, a conversation or a transcript.
func TestPrivateFilesAreNotOpened(t *testing.T) {
	private := []string{
		"user/.gemini/oauth_creds.json", "user/.gemini/google_accounts.json", "user/.gemini/antigravity/mcp_oauth_tokens.json",
		"user/.gemini/antigravity-cli/brain/1/transcript.md", "user/.gemini/antigravity-cli/history.jsonl", "user/.gemini/antigravity-cli/settings.json.corrupted.1",
		"user/.gemini/config/fallback-token", "user/.codex/auth.json", "user/.ssh/id_rsa", "user/work/.env",
	}
	tree := files{settingsPath: `{` + trusted + `}`, git: ""}
	for _, p := range private {
		tree[p] = "CANARY"
	}
	run(t, tree, work).clean(t, private...)
	for _, p := range private {
		for _, link := range []string{"user/.gemini/GEMINI.md", "user/work/AGENTS.md", shared + "mcp_config.json", shared + "skills/a/SKILL.md"} {
			target, err := filepath.Rel(filepath.Dir(link), p)
			if err != nil {
				t.Fatal(err)
			}
			s := run(t, tree, setup{projects: work.projects, links: map[string]string{link: target}})
			s.clean(t, private...)
			if got := s.source(t, strings.TrimPrefix(link, "user/")); got.State != facts.StateUnknown {
				t.Errorf("%s to %s: %+v", link, p, got)
			}
		}
		s := run(t, tree, setup{projects: work.projects, change: func(place func(string) string) {
			if err := os.Link(place(p), place("user/work/GEMINI.md")); err != nil {
				t.Fatal(err)
			}
		}})
		s.clean(t, append(slices.Clone(private), "user/work/GEMINI.md")...)
		if got := s.source(t, "work/GEMINI.md"); got.Reason != facts.ReasonHardLinked {
			t.Errorf("hard link to %s: %+v", p, got)
		}
	}
}

// With the home folder as the project, a link in it can lead anywhere below: a backup copy of an agent's
// folder is as private as the folder, and so is a Codex home that only CODEX_HOME names.
func TestPrivateCopiesAreNotOpened(t *testing.T) {
	for _, p := range []string{"user/.gemini.bak/antigravity-cli/brain/t.md", "user/.gemini copy/antigravity-cli/history.md", "user/.codex.bak/sessions/s.md", "user/codex-home/secrets/other.md"} {
		s := run(t, files{settingsPath: `{}`, p: "CANARY"}, setup{
			projects: []string{"user"}, env: map[string]string{"CODEX_HOME": "{root}/user/codex-home"},
			links: map[string]string{"user/AGENTS.md": strings.TrimPrefix(p, "user/")},
		})
		s.clean(t, p)
		if got := s.source(t, "~/AGENTS.md"); got.Reason != facts.ReasonProtectedTarget {
			t.Errorf("%s: %+v", p, got)
		}
	}
}

// Links that leave a folder, a plugin that is a link and a folder with too many entries are unknown.
func TestLimits(t *testing.T) {
	tree := files{settingsPath: `{}`, "elsewhere/plugin.json": "{}", "elsewhere/SKILL.md": "x"}
	for i := range maxEntries + 1 {
		tree[shared+"rules/"+strings.Repeat("a", i%200+1)+string(rune('a'+i/200))+".md"] = "x"
	}
	s := run(t, tree, setup{links: map[string]string{shared + "plugins/p": "../../../../elsewhere", shared + "skills/s": "../../../../elsewhere"}})
	if s.source(t, "/rules").Reason != facts.ReasonOverLimit || s.source(t, "/plugins/p").Reason != facts.ReasonOutsideScope || s.source(t, "/skills/s/SKILL.md").Reason != facts.ReasonOutsideScope {
		t.Errorf("sources %+v", s.result.Sources)
	}
	for _, p := range s.opened {
		if strings.Contains(p, "elsewhere") {
			t.Errorf("opened %s", p)
		}
	}
}

func FuzzDecode(f *testing.F) {
	f.Add([]byte(`{"permissions": {"allow": ["command(git)"]}, "statusLine": {"command": "x"}}`))
	f.Add([]byte(`{"mcpServers": {"a": {"command": "npx", "args": ["x"]}}, "g": {"Stop": [{"command": "x"}]}}`))
	f.Add([]byte(`{"permissions": {"deny": ["command( )", "command(regex:)", "read_url(https://)", "mcp(a/*)"]}, "title": true}`))
	f.Fuzz(func(_ *testing.T, data []byte) {
		c := &collector{names: []string{"*TOKEN*"}, runners: []string{"npx"}, readers: []string{"cat"}}
		_, _ = c.settings(data)
		_, _ = c.servers(data)
		_, _ = c.hooks(data)
		_, _, _ = c.config(data)
	})
}

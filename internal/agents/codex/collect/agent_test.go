package collect

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/volodymyrdovhan/abri/internal/facts"
	"github.com/volodymyrdovhan/abri/internal/platform"
	"github.com/volodymyrdovhan/abri/internal/platform/fake"
	"github.com/volodymyrdovhan/abri/internal/safefs"
)

// scan lays files below a temporary platform root and scans them. In a path, "home" is the user's
// home; in a file's content {root} is the root.
type scan struct {
	root   string
	result facts.AgentResult
	opened []string
}

func run(t *testing.T, files map[string]string, projects []string, env map[string]string, links map[string]string, notOwned ...string) scan {
	t.Helper()
	return runWith(t, files, projects, env, links, nil, notOwned...)
}

// runWith is run with a last change of the tree, given where each path was placed.
func runWith(t *testing.T, files map[string]string, projects []string, env map[string]string, links map[string]string, change func(place func(string) string), notOwned ...string) scan {
	t.Helper()
	root, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	place := func(p string) string {
		if rest, ok := strings.CutPrefix(p, "home/"); ok {
			p = "user/" + rest
		}
		return filepath.Join(root, filepath.FromSlash(p))
	}
	must := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	must(os.MkdirAll(place("home"), 0o755))
	for name, content := range files {
		full := place(name)
		if strings.HasSuffix(name, "/") {
			must(os.MkdirAll(full, 0o755))
			continue
		}
		must(os.MkdirAll(filepath.Dir(full), 0o755))
		must(os.WriteFile(full, []byte(strings.ReplaceAll(content, "{root}", root)), 0o600))
	}
	for link, target := range links {
		must(os.MkdirAll(filepath.Dir(place(link)), 0o755))
		must(os.Symlink(target, place(link)))
	}
	if change != nil {
		change(place)
	}
	s := scan{root: root}
	anchors := fake.New(root, platform.MacOS)
	anchors.NotOwned = notOwned
	agent := Agent{Anchors: anchors, Observe: func(op safefs.Op, p string) {
		if op == safefs.OpOpen || op == safefs.OpReadDir {
			s.opened = append(s.opened, p)
		}
	}}
	req := facts.ScanRequest{Env: map[string]string{}, Now: time.Date(2026, 12, 22, 9, 0, 0, 0, time.UTC)}
	for k, v := range env {
		req.Env[k] = strings.ReplaceAll(v, "{root}", root)
	}
	for _, p := range projects {
		req.Projects = append(req.Projects, place(p))
	}
	req.Data.SensitiveLocations = []facts.SensitiveLocation{
		{Category: "ssh", Label: "SSH private keys", Anchor: "home", Path: ".ssh/id_rsa", Kind: "file"},
		{Category: "tokens", Label: "Docker credentials", Anchor: "home", Path: ".docker/config.json", Kind: "file"},
	}
	req.Data.CredentialNames = []string{"*TOKEN*", "*API_KEY*", "*SECRET*", "*PASSWORD*"}
	res, err := agent.Scan(t.Context(), req)
	must(err)
	s.result = res
	return s
}

// attr is an attribute of the first fact of a kind in the context of a project ("" for the
// account) and profile.
func (s scan) attr(t *testing.T, project, profile, kind, name string) string {
	t.Helper()
	for _, c := range s.result.Contexts {
		if filepath.Base(c.Project) != filepath.Base(project) && (project != "" || c.Project != "") || c.Profile != profile {
			continue
		}
		for _, f := range s.result.Facts {
			if f.Context == c.ID && f.Kind == kind {
				v, _ := f.Attrs[name].(string)
				return v
			}
		}
	}
	return ""
}

const (
	userConfig = "home/.codex/config.toml"
	trusted    = "[projects.\"{root}/user/work\"]\ntrust_level = \"trusted\"\n"
	untrusted  = "[projects.\"{root}/user/work\"]\ntrust_level = \"untrusted\"\n"
	gitDir     = "home/work/.git/HEAD"
	projectCfg = "home/work/.codex/config.toml"
	wide       = "sandbox_mode = \"danger-full-access\"\napproval_policy = \"never\"\n"
)

func TestPolicyByTrustAndLayers(t *testing.T) {
	work := []string{"home/work"}
	tests := []struct {
		name                                string
		files                               map[string]string
		projects                            []string
		approval, mode, unprompted, network string
	}{
		{"no configuration, no project", map[string]string{"home/.codex/auth.json": "{}"}, nil, "on-request", "read-only", "sandboxed", "denied"},
		{"no trust entry", map[string]string{userConfig: "", gitDir: "", projectCfg: wide}, work, "on-request", "read-only", "sandboxed", "denied"},
		{"trusted default", map[string]string{userConfig: trusted, gitDir: ""}, work, "on-request", "workspace-write", "sandboxed", "denied"},
		{"untrusted ignores the project", map[string]string{userConfig: untrusted, gitDir: "", projectCfg: wide}, work, "untrusted", "workspace-write", "none", "denied"},
		{"trusted project widens", map[string]string{userConfig: "sandbox_mode = \"read-only\"\n" + trusted, gitDir: "", projectCfg: wide}, work, "never", "danger-full-access", "any", "allowed"},
		{"trusted project narrows", map[string]string{userConfig: wide + trusted, gitDir: "", projectCfg: "sandbox_mode = \"read-only\"\n"}, work, "never", "read-only", "sandboxed", "denied"},
		{"network in the workspace", map[string]string{userConfig: trusted + "[sandbox_workspace_write]\nnetwork_access = true\n", gitDir: ""}, work, "on-request", "workspace-write", "sandboxed", "allowed"},
		{"built-in profile", map[string]string{userConfig: "default_permissions = \":danger-full-access\"\n"}, nil, "on-request", "danger-full-access", "any", "allowed"},
		{"profile beside the mode in one file", map[string]string{userConfig: "approval_policy = \"never\"\nsandbox_mode = \"read-only\"\ndefault_permissions = \":danger-full-access\"\n"}, nil, "never", "danger-full-access", "any", "allowed"},
		{"narrow profile beside full access", map[string]string{userConfig: wide + "default_permissions = \":read-only\"\n"}, nil, "never", "read-only", "sandboxed", "denied"},
		{"custom profile beside the mode", map[string]string{userConfig: "sandbox_mode = \"read-only\"\ndefault_permissions = \"mine\"\n[permissions.mine]\n"}, nil, "on-request", "unknown", "unknown", "unknown"},
		{"mode above a profile", map[string]string{userConfig: "default_permissions = \":read-only\"\n" + trusted, gitDir: "", projectCfg: wide}, work, "never", "danger-full-access", "any", "allowed"},
		{"profile above a mode", map[string]string{userConfig: "sandbox_mode = \"read-only\"\napproval_policy = \"never\"\n" + trusted, gitDir: "", projectCfg: "default_permissions = \":danger-full-access\"\n"}, work, "never", "danger-full-access", "any", "allowed"},
		{"profile in the user file above the system's mode", map[string]string{userConfig: "default_permissions = \":danger-full-access\"\n", "private/etc/codex/config.toml": "sandbox_mode = \"read-only\"\n"}, nil, "on-request", "danger-full-access", "any", "allowed"},
		{"profile of a project of unknown trust", map[string]string{userConfig: "sandbox_mode = \"read-only\"\n", "home/work/.git": "gitdir: elsewhere\n", projectCfg: "default_permissions = \":danger-full-access\"\n"}, work, "unknown", "unknown", "unknown", "unknown"},
		{"managed mode above a profile", map[string]string{userConfig: "default_permissions = \":danger-full-access\"\n", "private/etc/codex/managed_config.toml": "sandbox_mode = \"read-only\"\n"}, nil, "on-request", "read-only", "sandboxed", "denied"},
		{"managed profile its own mode disallows", map[string]string{userConfig: "", "private/etc/codex/managed_config.toml": "sandbox_mode = \"workspace-write\"\ndefault_permissions = \":danger-full-access\"\n"}, nil, "on-request", "unknown", "unknown", "unknown"},
		{"workspace profile ignores the workspace settings", map[string]string{userConfig: "default_permissions = \":workspace\"\n[sandbox_workspace_write]\nnetwork_access = true\nwritable_roots = [\"/x\"]\n"}, nil, "on-request", "workspace-write", "sandboxed", "denied"},
		{"custom profile", map[string]string{userConfig: "default_permissions = \"mine\"\n[permissions.mine]\n"}, nil, "on-request", "unknown", "unknown", "unknown"},
		{"malformed user file", map[string]string{userConfig: "sandbox_mode = "}, nil, "unknown", "unknown", "unknown", "unknown"},
		{"wrong type", map[string]string{userConfig: "sandbox_mode = 3"}, nil, "unknown", "unknown", "unknown", "unknown"},
		{"removed policy", map[string]string{userConfig: "approval_policy = \"untrusted\""}, nil, "unknown", "read-only", "unknown", "denied"},
		{"granular table", map[string]string{userConfig: "approval_policy = { granular = { rules = true } }"}, nil, "granular", "read-only", "sandboxed", "denied"},
		{"managed file overrides", map[string]string{userConfig: wide, "private/etc/codex/managed_config.toml": "sandbox_mode = \"read-only\"\n"}, nil, "never", "read-only", "sandboxed", "denied"},
		{"system file is below the user", map[string]string{userConfig: "sandbox_mode = \"read-only\"", "private/etc/codex/config.toml": wide}, nil, "never", "read-only", "sandboxed", "denied"},
		{"requirements disallow", map[string]string{userConfig: wide, "private/etc/codex/requirements.toml": "allowed_sandbox_modes = [\"read-only\"]\n"}, nil, "never", "unknown", "unknown", "unknown"},
		{"requirements allow", map[string]string{userConfig: wide, "private/etc/codex/requirements.toml": "allowed_sandbox_modes = [\"danger-full-access\"]\n"}, nil, "never", "danger-full-access", "any", "allowed"},
		{"managed preference", map[string]string{userConfig: wide, "managed-prefs/com.openai.codex.plist": "x"}, nil, "unknown", "unknown", "unknown", "unknown"},
		{"worktree without an entry", map[string]string{userConfig: "", "home/work/.git": "gitdir: elsewhere\n", projectCfg: wide}, work, "unknown", "unknown", "unknown", "unknown"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			s := run(t, tt.files, tt.projects, nil, nil)
			project := ""
			if tt.projects != nil {
				project = tt.projects[0]
			}
			got := []string{
				s.attr(t, project, "", facts.KindPermissionMode, "approval"), s.attr(t, project, "", facts.KindSandbox, "mode"),
				s.attr(t, project, "", facts.KindCapabilityShell, "unprompted"), s.attr(t, project, "", facts.KindCapabilityNetwork, "result"),
			}
			want := []string{tt.approval, tt.mode, tt.unprompted, tt.network}
			for i := range want {
				if got[i] != want[i] {
					t.Fatalf("got %v, want %v", got, want)
				}
			}
		})
	}
}

func TestProfileIsAnAlternative(t *testing.T) {
	s := run(t, map[string]string{userConfig: "sandbox_mode = \"read-only\"", "home/.codex/yolo.config.toml": wide}, nil, nil, nil)
	if got := s.attr(t, "", "", facts.KindSandbox, "mode"); got != "read-only" {
		t.Errorf("default context: %s", got)
	}
	if got := s.attr(t, "", "yolo", facts.KindSandbox, "mode"); got != "danger-full-access" {
		t.Errorf("profile context: %s", got)
	}
}

func TestPresenceAndHomes(t *testing.T) {
	if s := run(t, map[string]string{"home/work/AGENTS.md": "x"}, []string{"home/work"}, nil, nil); s.result.State != facts.StateNotFound || len(s.result.Facts) != 0 {
		t.Errorf("a project file alone: %s, %d facts", s.result.State, len(s.result.Facts))
	}
	// CODEX_HOME replaces the default home, which is then not read.
	s := run(t, map[string]string{userConfig: wide, "elsewhere/config.toml": "sandbox_mode = \"read-only\""}, nil, map[string]string{"CODEX_HOME": "{root}/elsewhere"}, nil)
	if got := s.attr(t, "", "", facts.KindSandbox, "mode"); got != "read-only" || len(s.result.Homes) != 1 {
		t.Errorf("CODEX_HOME: mode %s, %d homes", got, len(s.result.Homes))
	}
	for _, p := range s.opened {
		if strings.Contains(p, "/.codex/") {
			t.Errorf("opened the unselected home: %s", p)
		}
	}
}

func TestStandaloneVersion(t *testing.T) {
	release := "home/.codex/packages/standalone/releases/0.179.0-aarch64-apple-darwin/bin/codex"
	s := run(t, map[string]string{userConfig: "", release: "x"}, nil, nil, map[string]string{
		"home/.codex/packages/standalone/current": "releases/0.179.0-aarch64-apple-darwin",
		"home/.local/bin/codex":                   "../../.codex/packages/standalone/current/bin/codex",
	})
	if s.result.Version != "0.179.0" {
		t.Errorf("version %q (%s)", s.result.Version, s.result.VersionReason)
	}
	if s := run(t, map[string]string{userConfig: "", "home/.local/bin/codex": "x"}, nil, nil, nil); s.result.Version != "" || s.result.VersionReason != facts.ReasonLauncherUnmapped {
		t.Errorf("unmapped: %q %s", s.result.Version, s.result.VersionReason)
	}
}

func TestCommandRulesAndCredentials(t *testing.T) {
	rules := `# comment
prefix_rule(pattern = ["git", ["push", "fetch"]], decision = "allow")
prefix_rule(pattern = ["git", "push"], decision = "forbidden", justification = "no", match = [["git", "push"]])
prefix_rule(pattern = ["curl", "--header", "Authorization: Bearer canaryRULE123456"])
`
	s := run(t, map[string]string{
		"home/.codex/rules/default.rules": rules, "home/.ssh/id_rsa": "canary-key",
		userConfig: trusted, gitDir: "", "home/work/.codex/rules/p.rules": "prefix_rule(pattern=[\"rm\"])",
	}, []string{"home/work"}, nil, nil)
	effective := map[string]string{}
	for _, f := range s.result.Facts {
		if f.Kind == facts.KindCommandRule {
			effective[f.Attrs["prefix"].(string)+"/"+f.Attrs["decision"].(string)] = f.Attrs["effective"].(string)
		}
		for _, v := range f.Attrs {
			if text, ok := v.(string); ok && strings.Contains(text, "canary") {
				t.Errorf("a secret reached a fact: %s", text)
			}
		}
	}
	for key, want := range map[string]string{
		"git push/allow": "forbidden", "git fetch/allow": "allow", "git push/forbidden": "forbidden",
		"curl --header <reduced>/allow": "allow", "rm/allow": "allow",
	} {
		if effective[key] != want {
			t.Errorf("%s: effective %q, want %q (%v)", key, effective[key], want, effective)
		}
	}
	if got := s.attr(t, "home/work", "", facts.KindResourceSensitive, "reachable"); got != "yes" {
		t.Errorf("ssh key reach: %q", got)
	}
	for _, p := range s.opened {
		if strings.HasSuffix(p, "id_rsa") || strings.HasSuffix(p, "auth.json") {
			t.Errorf("opened a credential: %s", p)
		}
	}
}

// Codex's token file is never opened, however a configuration path reaches it.
func TestAuthFileNeverOpened(t *testing.T) {
	s := run(t, map[string]string{"home/.codex/auth.json": "{\"token\":\"canary\"}"}, nil, nil,
		map[string]string{userConfig: "auth.json", "home/.codex/rules/a.rules": "../auth.json"})
	for _, p := range s.opened {
		if strings.HasSuffix(p, "auth.json") {
			t.Errorf("opened %s", p)
		}
	}
	if s.result.State != facts.StatePresent {
		t.Errorf("state %s", s.result.State)
	}
}

// Codex looks a project's trust up under the path as written too: missing that entry would report
// a narrower sandbox than Codex uses.
func TestTrustByTheNamedPath(t *testing.T) {
	s := run(t, map[string]string{userConfig: "[projects.\"{root}/user/link\"]\ntrust_level = \"trusted\"\n", gitDir: ""},
		[]string{"home/link"}, nil, map[string]string{"home/link": "work"})
	if got := s.attr(t, "home/work", "", facts.KindSandbox, "mode"); got != "workspace-write" {
		t.Errorf("mode %q", got)
	}
}

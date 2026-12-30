package collect

import (
	"testing"

	"github.com/volodymyrdovhan/abri/internal/facts"
)

// first is the first fact of a kind with a subject that the test accepts.
func (s scan) first(t *testing.T, kind string, match func(facts.Fact) bool) facts.Fact {
	t.Helper()
	for _, f := range s.result.Facts {
		if f.Kind == kind && (match == nil || match(f)) {
			return f
		}
	}
	t.Fatalf("no %s fact", kind)
	return facts.Fact{}
}

func TestNotify(t *testing.T) {
	const config = `notify = ["/Applications/Some App.app/bin/notifier", "--token", "CANARY"]` + "\n"
	s := run(t, map[string]string{"home/.codex/config.toml": config}, nil, nil, nil)
	f := s.first(t, facts.KindHook, nil)
	if f.Attrs["event"] != "notify" || f.Attrs["command"] != "notifier" || f.Attrs["applies"] != "yes" {
		t.Errorf("notify hook %v", f.Attrs)
	}
	s.first(t, facts.KindCredentialLiteral, nil)
	// A project's file cannot set it.
	s = run(t, map[string]string{
		"home/.codex/config.toml": "[projects.\"{root}/work\"]\ntrust_level = \"trusted\"\n",
		"work/.codex/config.toml": config,
	}, []string{"work"}, nil, nil)
	for _, f := range s.result.Facts {
		if f.Kind == facts.KindHook {
			t.Errorf("a project's notify is reported: %v", f.Attrs)
		}
	}
}

func TestVersionFromNPMPackage(t *testing.T) {
	const pkg = "home/.nvm/versions/node/v22.1.0/lib/node_modules/@openai/codex/"
	s := run(t, map[string]string{
		"home/.codex/config.toml": "",
		pkg + "package.json":      `{"name":"@openai/codex","version":"0.178.0"}`,
		pkg + "bin/codex.js":      "",
	}, nil, map[string]string{"PATH": "{root}/user/.nvm/versions/node/v22.1.0/bin"}, map[string]string{
		"home/.nvm/versions/node/v22.1.0/bin/codex": "../lib/node_modules/@openai/codex/bin/codex.js",
	})
	if s.result.Version != "0.178.0" || s.result.VersionSource != "package-metadata" {
		t.Errorf("version %q from %q (%s)", s.result.Version, s.result.VersionSource, s.result.VersionReason)
	}
}

func TestExtensionSurfaces(t *testing.T) {
	s := run(t, map[string]string{"home/.codex/config.toml": "[mcp_servers.a]\nurl = \"https://mcp.example.com/x\"\n" +
		"[marketplaces.m]\nsource_type = \"local\"\nsource = \"/x\"\n"}, nil, nil, nil)
	if f := s.first(t, facts.KindExtensionRoute, nil); f.Attrs["host"] != "mcp.example.com" || f.Attrs["kind"] != "mcp-endpoint" {
		t.Errorf("route %v", f.Attrs)
	}
	if f := s.first(t, facts.KindExtensionCapability, nil); f.Attrs["capability"] != "remote-endpoint" {
		t.Errorf("capability %v", f.Attrs)
	}
	if f := s.first(t, facts.KindMCPServer, nil); f.Attrs["reason"] != string(facts.ReasonToolAnnotations) {
		t.Errorf("an undecided server gives no reason: %v", f.Attrs)
	}
	if f := s.first(t, facts.KindMarketplace, nil); f.Attrs["kind"] != "local" {
		t.Errorf("marketplace %v", f.Attrs)
	}
}

func TestLiteralsOutsideServers(t *testing.T) {
	config := "[model_providers.x]\nexperimental_bearer_token = \"CANARY\"\n[model_providers.x.http_headers]\nAuthorization = \"Bearer CANARY\"\n" +
		"[shell_environment_policy.set]\nAPI_TOKEN = \"CANARY\"\nREF_TOKEN = \"$TOKEN\"\nPLAIN = \"x\"\n" +
		"[otel.exporter.otlp-http]\nendpoint = \"https://o.example.com\"\n[otel.exporter.otlp-http.headers]\napi-key = \"CANARY\"\n"
	s := run(t, map[string]string{"home/.codex/config.toml": config}, nil, nil, nil)
	got := map[string]int{}
	for _, f := range s.result.Facts {
		if f.Kind == facts.KindCredentialLiteral {
			owner, _ := f.Attrs["owner"].(string)
			got[owner]++
		}
	}
	if got["model_providers.x"] != 2 || got["shell_environment_policy"] != 1 || got["otel.exporter"] != 1 {
		t.Errorf("literals %v", got)
	}
}

// A rule or a writable folder of a project whose trust cannot be told applies only maybe.
func TestConditionalProjectLayer(t *testing.T) {
	s := run(t, map[string]string{
		"home/.codex/config.toml":   "[projects.\"{root}/work\"]\ntrust_level = \"sometimes\"\n",
		"work/.codex/config.toml":   "sandbox_mode = \"workspace-write\"\n[sandbox_workspace_write]\nwritable_roots = [\"/opt/x\"]\n",
		"work/.codex/rules/a.rules": `prefix_rule(pattern=["gh"])`,
	}, []string{"work"}, nil, nil)
	if f := s.first(t, facts.KindCommandRule, nil); f.Attrs["applies"] != "unknown" || f.Evidence.State != facts.EvidenceUnknown {
		t.Errorf("command rule %v %s", f.Attrs, f.Evidence.State)
	}
}

// Two rules whose words are not kept may or may not be about the same command.
func TestReducedPrefixesAreNotCompared(t *testing.T) {
	s := run(t, map[string]string{
		"home/.codex/rules/a.rules": "prefix_rule(pattern=[\"bash\", \"a b\"], decision=\"forbidden\")\nprefix_rule(pattern=[\"bash\", \"c d\"])\n",
	}, nil, nil, nil)
	f := s.first(t, facts.KindCommandRule, func(f facts.Fact) bool { return f.Attrs["decision"] == "allow" })
	if f.Attrs["effective"] != "unknown" {
		t.Errorf("effective %v", f.Attrs["effective"])
	}
}

// A rule file that was not read could be stricter than the ones that were, and one that Codex cannot
// parse makes it drop the rules of every file.
func TestUnreadRuleFileLeavesDecisionsOpen(t *testing.T) {
	const read = "prefix_rule(pattern=[\"gh\"])\nprefix_rule(pattern=[\"git\"], decision=\"prompt\")\nprefix_rule(pattern=[\"rm\"], decision=\"forbidden\")\n"
	s := run(t, map[string]string{
		"home/.codex/rules/a.rules": read,
		"home/.codex/rules/b.rules": `load("x")`,
	}, nil, nil, nil)
	for decision, want := range map[string]string{"allow": "unknown", "prompt": "unknown", "forbidden": "unknown", "unknown": "unknown"} {
		f := s.first(t, facts.KindCommandRule, func(f facts.Fact) bool { return f.Attrs["decision"] == decision })
		if f.Attrs["effective"] != want {
			t.Errorf("%s: effective %v, want %s", decision, f.Attrs["effective"], want)
		}
	}
}

func TestSkippedHomeOfAnotherUser(t *testing.T) {
	s := run(t, map[string]string{"home/shared/config.toml": "sandbox_mode = \"danger-full-access\"\n"},
		nil, map[string]string{"CODEX_HOME": "{root}/user/shared"}, nil, "shared")
	if len(s.result.Homes) != 1 || s.result.Homes[0].Assessed || s.result.Homes[0].Note != facts.HomeNotOwned {
		t.Errorf("homes %+v", s.result.Homes)
	}
}

func TestUnassessedProjects(t *testing.T) {
	s := run(t, map[string]string{
		"home/.codex/config.toml": "[projects.\"{root}/work\"]\ntrust_level = \"trusted\"\n[projects.\"{root}/other\"]\ntrust_level = \"trusted\"\n",
		"work/a":                  "x",
	}, []string{"work"}, nil, nil)
	f := s.first(t, facts.KindProjectUnassessed, nil)
	if path, _ := f.Attrs["path"].(string); path != "/other" {
		t.Errorf("unassessed %v", f.Attrs)
	}
}

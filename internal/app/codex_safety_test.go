package app_test

import (
	"bytes"
	"encoding/json"
	"regexp"
	"slices"
	"strings"
	"testing"

	"github.com/volodymyrdovhan/abri/internal/facts"
	"github.com/volodymyrdovhan/abri/internal/report"
)

// Values that look like credentials and the Codex credential file never reach a report.
func TestCodexSecretsStayOut(t *testing.T) {
	scan := codexScan(t, map[string]string{
		"user/.codex/config.toml": "[mcp_servers.a]\ncommand = \"tool\"\nargs = [\"--token\", \"CANARY-ARG\"]\n" +
			"[mcp_servers.a.env]\nAPI_TOKEN = \"CANARY-ENV\"\n" +
			"[mcp_servers.b]\nurl = \"https://user:CANARY-PASSWORD@mcp.example.com/x?key=CANARY-QUERY\"\n" +
			"[mcp_servers.b.http_headers]\nAuthorization = \"Bearer CANARY-HEADER\"\n" +
			"[[hooks.Stop]]\n[[hooks.Stop.hooks]]\ntype = \"command\"\ncommand = \"notify --key CANARY-HOOK\"\n",
		"user/.codex/rules/default.rules": `prefix_rule(pattern = ["curl", "-H", "Authorization: Bearer CANARY-RULE"], decision = "allow")` +
			"\n" + `prefix_rule(pattern = ["sshpass", "CANARYLETTERS"], decision = "allow")`,
		"user/.codex/auth.json":         "CANARY-AUTH",
		"user/.codex/.credentials.json": "CANARY-CREDENTIALS",
		"user/.codex/history.jsonl":     "CANARY-HISTORY",
		"user/work/README.md":           "x",
	})
	data, err := json.Marshal(scan)
	if err != nil {
		t.Fatal(err)
	}
	var terminal bytes.Buffer
	if err := (report.Terminal{Versions: true}).Render(&terminal, scan); err != nil {
		t.Fatal(err)
	}
	page, err := report.HTML(scan)
	if err != nil {
		t.Fatal(err)
	}
	for name, out := range map[string]string{"json": string(data), "terminal": terminal.String(), "html": string(page)} {
		if strings.Contains(out, "CANARY") {
			t.Errorf("the %s report holds a canary", name)
		}
	}
}

// What Codex's files say changes nothing that Abri reports about Claude Code.
func TestCodexLeavesClaudeAlone(t *testing.T) {
	claude := func(scan facts.Scan) []string {
		var out []string
		for _, f := range scan.Findings {
			if strings.HasPrefix(f.Rule.ID, "CC-") {
				out = append(out, f.Rule.ID+" "+string(f.Outcome)+" "+f.Context+" "+strings.Join(f.Subjects, ","))
			}
		}
		slices.Sort(out)
		return out
	}
	files := map[string]string{"user/.claude/settings.json": `{"permissions": {"allow": ["Bash"]}}`, "user/work/README.md": "x"}
	alone := claude(scanFiles(t, files, true))
	files["user/.codex/config.toml"] = "sandbox_mode = \"danger-full-access\"\napproval_policy = \"never\"\n"
	if beside := claude(scanFiles(t, files, true)); !slices.Equal(alone, beside) {
		t.Errorf("Claude Code findings differ:\n%v\n%v", alone, beside)
	}
}

// The terminal and the HTML show what Codex's sandbox and rules put in the way, and nothing that
// is not decided counts as in place.
func TestCodexBoundaries(t *testing.T) {
	render := func(files map[string]string) string {
		var b bytes.Buffer
		if err := (report.Terminal{}).Render(&b, codexScan(t, files)); err != nil {
			t.Fatal(err)
		}
		out := b.String()
		_, block, found := strings.Cut(out, "Boundaries found")
		if !found {
			t.Fatalf("no block in:\n%s", out)
		}
		return block
	}
	readOnly := render(map[string]string{
		"user/.codex/config.toml":         "sandbox_mode = \"read-only\"\napproval_policy = \"never\"\n",
		"user/.codex/rules/default.rules": `prefix_rule(pattern = ["rm"], decision = "forbidden")`,
	})
	for _, want := range []string{"Sandbox, read-only, as configured", "Prompts are refused (approval policy never)", "Command rule forbids rm", "Managed policy: none found"} {
		if !strings.Contains(readOnly, want) {
			t.Errorf("missing %q in:\n%s", want, readOnly)
		}
	}
	// A rule that could not be decided, or a file that was not read, may still allow a command.
	for name, rules := range map[string]map[string]string{
		"allow rule beside an unread file": {"a.rules": `prefix_rule(pattern = ["gh"])`, "b.rules": `load("x")`},
		"only an unread file":              {"b.rules": `load("x")`},
	} {
		files := map[string]string{"user/.codex/config.toml": "sandbox_mode = \"read-only\"\n"}
		for file, text := range rules {
			files["user/.codex/rules/"+file] = text
		}
		if out := render(files); !strings.Contains(out, "An allow rule may let a command run outside it.") {
			t.Errorf("%s: no warning in:\n%s", name, out)
		}
	}
	// Beside a rule file that Codex may not be able to parse, no forbidding rule is in place.
	broken := render(map[string]string{
		"user/.codex/config.toml":   "sandbox_mode = \"danger-full-access\"\napproval_policy = \"never\"\n",
		"user/.codex/rules/a.rules": `prefix_rule(pattern = ["rm"], decision = "forbidden")`,
		"user/.codex/rules/b.rules": `prefix_rule(pattern = ["gh"`,
	})
	if strings.Contains(broken, "Command rule forbids rm") || !strings.Contains(broken, "Whether the command rule for rm is in force could not be decided") {
		t.Errorf("broken rule file:\n%s", broken)
	}
	full := render(map[string]string{"user/.codex/config.toml": "sandbox_mode = \"danger-full-access\"\napproval_policy = \"never\"\n"})
	if !strings.Contains(full, "No sandbox, forbidding command rule or refusal of prompts found.") || strings.Contains(full, "as configured") {
		t.Errorf("full access:\n%s", full)
	}
}

// Text from a Codex file is escaped, and the same files give the same output.
func TestCodexHostileAndDeterministic(t *testing.T) {
	files := map[string]string{
		"user/.codex/config.toml": "notify = [\"a\\u001b[31mb\"]\n[mcp_servers.\"x\\u001b]0;y\\u0007\"]\ncommand = \"c\\u202ed\"\n" +
			"[marketplaces.\"m\\u001b[2J\"]\nsource_type = \"local\"\n[projects.\"/p/\\u001b[31m<script>\"]\ntrust_level = \"trusted\"\n[plugins.\"..\\u001b@m\"]\n",
		"user/.codex/rules/default.rules": `prefix_rule(pattern = ["x\x1b[31m"], decision = "forbidden")`,
	}
	output := func() (string, string) {
		scan := codexScan(t, files)
		var terminal bytes.Buffer
		if err := (report.Terminal{Versions: true}).Render(&terminal, scan); err != nil {
			t.Fatal(err)
		}
		page, err := report.HTML(scan)
		if err != nil {
			t.Fatal(err)
		}
		// Each run has a temporary root of its own.
		return regexp.MustCompile(`[0-9a-f]{12,}|TestCodex[^/"]*/[0-9]+`).ReplaceAllString(terminal.String(), "x"), string(page)
	}
	first, page := output()
	for _, out := range []string{first, page} {
		if strings.ContainsAny(out, "\x1b\x07\u202e") || strings.Contains(out, "<script>/") {
			t.Error("inspected text reached an output unescaped")
		}
	}
	if second, _ := output(); second != first {
		t.Errorf("two scans of the same files differ:\n%s\n---\n%s", first, second)
	}
}

// What Claude Code's files say changes nothing that Abri reports about Codex, facts included.
func TestClaudeLeavesCodexAlone(t *testing.T) {
	codex := func(scan facts.Scan) []string {
		agent := map[string]string{}
		for _, c := range scan.Contexts {
			agent[c.ID] = c.Agent
		}
		var out []string
		for _, f := range scan.Facts {
			if agent[f.Context] == facts.AgentCodex {
				attrs, err := json.Marshal(f.Attrs)
				if err != nil {
					t.Fatal(err)
				}
				// Each run has a temporary root of its own.
				out = append(out, f.Kind+" "+regexp.MustCompile(`/[^"]*/user/`).ReplaceAllString(string(attrs), "user/"))
			}
		}
		slices.Sort(out)
		return out
	}
	files := map[string]string{"user/.codex/config.toml": "[mcp_servers.a]\ncommand = \"tool\"\n", "user/work/README.md": "x"}
	alone := codex(scanFiles(t, files, false))
	files["user/.claude/settings.json"] = `{"permissions": {"allow": ["Bash"]}, "sandbox": {"enabled": true}}`
	files["user/work/.mcp.json"] = `{"mcpServers": {"b": {"command": "x"}}}`
	if beside := codex(scanFiles(t, files, true)); len(alone) == 0 || !slices.Equal(alone, beside) {
		t.Errorf("Codex facts differ:\n%v\n%v", alone, beside)
	}
}

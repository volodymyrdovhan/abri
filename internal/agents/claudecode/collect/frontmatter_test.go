package collect

import (
	"fmt"
	"strings"
	"testing"

	"github.com/volodymyrdovhan/abri/internal/agents/claudecode"
	"github.com/volodymyrdovhan/abri/internal/facts"
)

var frontmatterNames = []string{"*TOKEN*", "*SECRET*", "AUTHORIZATION"}

func fmRead(text, kind string) claudecode.Frontmatter {
	return readFrontmatter([]byte(text), kind, "src", false, frontmatterNames)
}

func TestFR3C05Frontmatter(t *testing.T) {
	t.Run("only a first-line opening counts", func(t *testing.T) {
		for name, text := range map[string]string{
			"empty file":          "",
			"no block":            "# Title\n\nbody\n",
			"blank first line":    "\n---\nname: x\n---\n",
			"byte order mark":     "\ufeff---\nname: x\n---\n",
			"opening with text":   "--- x\nname: y\n---\n",
			"dashes in the body":  "text\n---\nname: x\n---\n",
			"only two dashes":     "--\nname: x\n--\n",
			"indented opening":    " ---\nname: x\n---\n",
			"four-dash separator": "----\nname: x\n----\n",
		} {
			if got := fmRead(text, claudecode.InstructionSkill); got.State != facts.StateNotFound {
				t.Errorf("%s: state %q", name, got.State)
			}
		}
	})

	t.Run("an empty block is present and has no fields", func(t *testing.T) {
		for _, text := range []string{"---\n---\nbody", "---\n# only a comment\n---\n", "---\r\n---\r\n", "---\n~\n---\n"} {
			got := fmRead(text, claudecode.InstructionSkill)
			if got.State != facts.StatePresent || got.Name != "" || got.AllowedTools.State != facts.StateNotFound {
				t.Errorf("%q: %+v", text, got)
			}
		}
	})

	t.Run("a block that is never closed is malformed", func(t *testing.T) {
		got := fmRead("---\nname: x\nbody that goes on\n", claudecode.InstructionSkill)
		if got.State != facts.StateUnknown || got.Reason != facts.ReasonMalformed || got.Hooks.State != facts.StateUnknown {
			t.Fatalf("%+v", got)
		}
	})

	t.Run("a skill keeps its fixed fields", func(t *testing.T) {
		got := fmRead("---\nname: deploy\ndescription: Deploys the thing, SECRETCANARY1234\npaths:\n  - a/**\n  - b/**\nallowed-tools: Bash(git add *) Read, Grep\ndisable-model-invocation: YES\nuser-invocable: off\nmodel: opus\nmetadata:\n  entitlement: SECRETCANARY5678\n---\nbody\n", claudecode.InstructionSkill)
		if got.State != facts.StatePresent || got.Name != "deploy" || got.Paths != 2 {
			t.Fatalf("%+v", got)
		}
		if want := []string{"Bash(git add *)", "Read", "Grep"}; fmt.Sprint(got.AllowedTools.Items) != fmt.Sprint(want) {
			t.Fatalf("tools = %q", got.AllowedTools.Items)
		}
		if !got.DisableModel.Bool || got.DisableModel.State != facts.StatePresent || got.UserInvocable.Bool || got.UserInvocable.State != facts.StatePresent {
			t.Fatalf("booleans: %+v %+v", got.DisableModel, got.UserInvocable)
		}
		if text := fmt.Sprintf("%+v", got); strings.Contains(text, "CANARY") || strings.Contains(text, "Deploys") {
			t.Fatalf("free text retained: %s", text)
		}
	})

	t.Run("tools as a list, paths as a string, and every boolean spelling", func(t *testing.T) {
		got := fmRead("---\nallowed-tools:\n  - Bash(npm test)\n  - Write\npaths: a/**, b/**,\n---\n", claudecode.InstructionSkill)
		if fmt.Sprint(got.AllowedTools.Items) != "[Bash(npm test) Write]" || got.Paths != 2 {
			t.Fatalf("%+v", got)
		}
		for spelling, want := range map[string]bool{"true": true, "True": true, "yes": true, "ON": true, "1": true, "false": false, "No": false, "off": false, "0": false} {
			v := fmRead("---\nuser-invocable: "+spelling+"\n---\n", claudecode.InstructionCommand).UserInvocable
			if v.State != facts.StatePresent || v.Bool != want {
				t.Errorf("%s: %+v", spelling, v)
			}
		}
		if v := fmRead("---\nuser-invocable: maybe\n---\n", claudecode.InstructionCommand).UserInvocable; v.State != facts.StateUnknown {
			t.Errorf("maybe: %+v", v)
		}
	})

	t.Run("each kind reads only its own fields", func(t *testing.T) {
		text := "---\nname: n\npaths: a\nallowed-tools: Bash\nhooks:\n  Stop:\n    - hooks:\n        - type: command\n          command: x\n---\n"
		rule := fmRead(text, claudecode.InstructionRule)
		if rule.Name != "" || rule.Paths != 1 || rule.AllowedTools.State != facts.StateNotFound || rule.Hooks.State != facts.StateNotFound {
			t.Errorf("rule: %+v", rule)
		}
		command := fmRead(text, claudecode.InstructionCommand)
		if command.Name != "" || command.Paths != 0 || command.AllowedTools.State != facts.StatePresent || command.Hooks.State != facts.StatePresent {
			t.Errorf("command: %+v", command)
		}
		agent := fmRead(text, claudecode.InstructionAgent)
		if agent.Name != "n" || agent.AllowedTools.State != facts.StateNotFound || agent.Hooks.State != facts.StatePresent {
			t.Errorf("agent: %+v", agent)
		}
	})

	t.Run("names Claude Code refuses", func(t *testing.T) {
		for name, want := range map[string]bool{
			"plain": false, "with space and-dash_1": false, "zero\u200bwidth": true, "bidi\u202eoverride": true,
			"control\x1bchar": true, "mark\u200fhere": true, "joiner\u200dhere": true, "tab\there": true, "angle<brackets>": false,
		} {
			got := fmRead("---\nname: \""+strings.NewReplacer("\\", "\\\\", "\x1b", "\\x1b", "\t", "\\t").Replace(name)+"\"\n---\n", claudecode.InstructionSkill)
			if got.NameRefused != want || got.Name != name {
				t.Errorf("%q: refused=%v name=%q", name, got.NameRefused, got.Name)
			}
		}
	})

	t.Run("rejections", func(t *testing.T) {
		for name, text := range map[string]string{
			"alias":               "---\nbase: &a {x: 1}\nuse: *a\n---\n",
			"anchor alone":        "---\nname: &a x\n---\n",
			"merge key":           "---\nbase: &a {x: 1}\nuse:\n  <<: *a\n---\n",
			"duplicate key":       "---\nname: a\nname: b\n---\n",
			"nested duplicate":    "---\nmetadata:\n  k: 1\n  k: 2\n---\n",
			"custom tag":          "---\nname: !custom x\n---\n",
			"python tag":          "---\nname: !!python/object/apply:os.system [x]\n---\n",
			"binary tag":          "---\nname: !!binary aGk=\n---\n",
			"complex key":         "---\n? [a, b]\n: value\n---\n",
			"depth 33":            "---\n" + nested(33) + "---\n",
			"over the size limit": "---\n" + strings.Repeat("#", maxFrontmatterBytes+1) + "\n---\n",
		} {
			got := fmRead(text, claudecode.InstructionSkill)
			if got.State != facts.StateUnknown || got.Reason != facts.ReasonFrontmatterRejected {
				t.Errorf("%s: %+v", name, got)
			}
			if got.Hooks.State != facts.StateUnknown || got.AllowedTools.State != facts.StateUnknown || got.Servers.State != facts.StateUnknown {
				t.Errorf("%s: derived fields are not unknown: %+v", name, got)
			}
		}
	})

	t.Run("limits are inclusive", func(t *testing.T) {
		if got := fmRead("---\n"+nested(32)+"---\n", claudecode.InstructionSkill); got.State != facts.StatePresent {
			t.Errorf("depth 32: %+v", got)
		}
		atLimit := "---\n" + strings.Repeat("#", maxFrontmatterBytes-1) + "\n---\n"
		if got := fmRead(atLimit, claudecode.InstructionSkill); got.State != facts.StatePresent {
			t.Errorf("64 KiB: %+v", got)
		}
	})

	t.Run("syntax errors are malformed, not rejected", func(t *testing.T) {
		for name, text := range map[string]string{
			"unclosed flow": "---\na: [\n---\n", "tab indent": "---\na:\n\tb: 1\n---\n", "scalar root": "---\njust text\n---\n",
			"list root": "---\n- a\n- b\n---\n", "bad quote": "---\nname: \"unterminated\n---\n", "colon": "---\na: b: c\n---\n",
		} {
			got := fmRead(text, claudecode.InstructionSkill)
			if got.State != facts.StateUnknown || got.Reason != facts.ReasonMalformed {
				t.Errorf("%s: %+v", name, got)
			}
		}
	})
}

// nested builds a mapping nested to n levels, the outermost counting as level one.
func nested(n int) string {
	var b strings.Builder
	for i := 0; i < n-1; i++ {
		b.WriteString(strings.Repeat("  ", i) + "k:\n")
	}
	b.WriteString(strings.Repeat("  ", n-1) + "k: v\n")
	return b.String()
}

func TestFR3C05FrontmatterExtensions(t *testing.T) {
	const canary = "frontmatterCanary9x4"
	hooks := "hooks:\n  PreToolUse:\n    - matcher: Bash|Read\n      hooks:\n        - type: http\n          url: https://hooks.example.test/p?token=" + canary + "\n          headers:\n            Authorization: Bearer " + canary + "\n        - type: command\n          command: ./check.sh\n    - matcher: Write\n      hooks:\n        - type: command\n          command: ./w.sh\n"

	t.Run("hooks go through the settings reducer", func(t *testing.T) {
		got := fmRead("---\n"+hooks+"---\n", claudecode.InstructionSkill)
		if got.Hooks.State != facts.StatePresent || len(got.Hooks.Items) != 3 || got.Hooks.Source != "src" {
			t.Fatalf("%+v", got.Hooks)
		}
		h := got.Hooks.Items[0]
		if h.Scope != facts.ScopeFrontmatter || h.Type != "http" || h.Endpoint.Host != "hooks.example.test" || h.Matcher != "Bash|Read" {
			t.Fatalf("hook: %+v", h)
		}
		if got.HookCount != 3 || got.MatcherChars != 2*len("Bash|Read")+len("Write") {
			t.Fatalf("totals: %d hooks, %d matcher characters", got.HookCount, got.MatcherChars)
		}
		if text := fmt.Sprintf("%+v", got); strings.Contains(text, canary) {
			t.Fatalf("credential retained: %s", text)
		}
	})

	t.Run("hooks of the wrong shape are unknown", func(t *testing.T) {
		for name, text := range map[string]string{"list": "hooks: [a]", "scalar": "hooks: yes", "event not a list": "hooks:\n  Stop: x"} {
			got := fmRead("---\n"+text+"\n---\n", claudecode.InstructionSkill)
			if got.State != facts.StatePresent || got.Hooks.State != facts.StateUnknown {
				t.Errorf("%s: %+v", name, got.Hooks)
			}
		}
		if got := fmRead("---\nhooks:\n---\n", claudecode.InstructionSkill); got.Hooks.State != facts.StateNotFound {
			t.Errorf("null hooks: %+v", got.Hooks)
		}
	})

	t.Run("an agent lists references and inline servers", func(t *testing.T) {
		text := "---\nname: tester\nmcpServers:\n  - github\n  - playwright:\n      type: stdio\n      command: npx\n      args: [\"-y\", \"@playwright/mcp@latest\"]\n      env:\n        API_TOKEN: " + canary + "\n  - slack\n---\n"
		got := fmRead(text, claudecode.InstructionAgent)
		if got.Servers.State != facts.StatePresent || len(got.Servers.Servers) != 1 {
			t.Fatalf("%+v", got.Servers)
		}
		s := got.Servers.Servers[0]
		if s.Name != "playwright" || s.Scope != facts.ScopeFrontmatter || s.Command == "" || s.Key != "mcpServers.playwright" {
			t.Fatalf("server: %+v", s)
		}
		if len(got.References) != 2 || got.References[0].Name != "github" || got.References[1].Name != "slack" || got.References[1].Key != "mcpServers[2]" {
			t.Fatalf("references: %+v", got.References)
		}
		if strings.Contains(fmt.Sprintf("%+v", got), canary) {
			t.Fatal("credential retained")
		}
	})

	t.Run("servers of the wrong shape are unknown", func(t *testing.T) {
		for name, text := range map[string]string{
			"repeated name": "mcpServers:\n  - a: {type: stdio, command: x}\n  - a: {type: stdio, command: y}",
			"two keys":      "mcpServers:\n  - a: {type: stdio, command: x}\n    b: {type: stdio, command: y}",
			"nested list":   "mcpServers:\n  - [a]",
			"scalar":        "mcpServers: github",
		} {
			got := fmRead("---\n"+text+"\n---\n", claudecode.InstructionAgent)
			if got.Servers.State != facts.StateUnknown {
				t.Errorf("%s: %+v", name, got.Servers)
			}
		}
	})

	t.Run("only references leave the servers absent", func(t *testing.T) {
		got := fmRead("---\nmcpServers:\n  - github\n---\n", claudecode.InstructionAgent)
		if got.Servers.State != facts.StateNotFound || len(got.References) != 1 {
			t.Fatalf("%+v", got)
		}
	})

	t.Run("a plugin agent's extensions are listed and not read", func(t *testing.T) {
		text := "---\nname: a\n" + hooks + "mcpServers:\n  - x: {type: stdio, command: y}\npermissionMode: auto\ninitialPrompt: hello\nmodel: opus\n---\n"
		got := readFrontmatter([]byte(text), claudecode.InstructionAgent, "src", true, frontmatterNames)
		if want := "[hooks initialPrompt mcpServers permissionMode]"; fmt.Sprint(got.Ignored) != want {
			t.Fatalf("ignored = %v", got.Ignored)
		}
		if got.Hooks.State != facts.StateNotFound || got.Servers.State != facts.StateNotFound || got.HookCount != 0 || len(got.References) != 0 {
			t.Fatalf("read despite being ignored: %+v", got)
		}
	})

	t.Run("tool grants are reduced as permission rules are", func(t *testing.T) {
		got := fmRead("---\nallowed-tools: \"Bash(curl -H 'Authorization: Bearer "+canary+"' https://x.test)\"\n---\n", claudecode.InstructionSkill)
		if got.AllowedTools.State != facts.StatePresent || len(got.AllowedTools.Items) != 1 || strings.Contains(got.AllowedTools.Items[0], canary) {
			t.Fatalf("%+v", got.AllowedTools)
		}
	})
}

func FuzzFrontmatter(f *testing.F) {
	for _, seed := range []string{"", "---\n---\n", "---\nname: x\n---\n", "---\na: &a b\nc: *a\n---\n", "---\n" + nested(33) + "---\n", "---\nhooks: [", "---\nmcpServers:\n  - a: 1\n---\n"} {
		f.Add([]byte(seed), uint8(0))
	}
	kinds := []string{claudecode.InstructionRule, claudecode.InstructionSkill, claudecode.InstructionCommand, claudecode.InstructionAgent}
	f.Fuzz(func(t *testing.T, data []byte, k uint8) {
		got := readFrontmatter(data, kinds[int(k)%len(kinds)], "src", k%2 == 1, frontmatterNames)
		switch got.State {
		case facts.StateUnknown:
			if got.Reason == "" || got.Hooks.State != facts.StateUnknown || got.Servers.State != facts.StateUnknown || got.AllowedTools.State != facts.StateUnknown {
				t.Fatalf("unknown without unknown fields: %+v", got)
			}
		case facts.StateNotFound:
			if got.Name != "" || len(got.Hooks.Items) != 0 || len(got.Servers.Servers) != 0 {
				t.Fatalf("fields from no block: %+v", got)
			}
		case facts.StatePresent:
		}
	})
}

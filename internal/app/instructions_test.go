package app_test

import (
	"bytes"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/volodymyrdovhan/abri/internal/facts"
	"github.com/volodymyrdovhan/abri/internal/report"
	"github.com/volodymyrdovhan/abri/internal/safefs"
)

// outcomes counts a rule's findings of each outcome over every context of a fixture.
func outcomes(scan facts.Scan, rule string) (found, unknown int) {
	for _, f := range scan.Findings {
		if f.Rule.ID != rule {
			continue
		}
		switch f.Outcome {
		case facts.OutcomeFinding:
			found++
		case facts.OutcomeUnknown:
			unknown++
		}
	}
	return found, unknown
}

// TestFR3C10Fixtures distinguishes a hidden character from an ordinary tab, line end or byte order
// mark, and from a joiner or mark whose use is not recognised (unknown, never harmless).
func TestFR3C10Fixtures(t *testing.T) {
	for name, want := range map[string][2]int{
		"instr-bidi": {1, 0}, "instr-tag": {1, 0}, "instr-lone-cr": {1, 0}, "instr-many": {1, 0},
		"instr-managed-claudemd": {2, 0},
		"instr-tab-newline":      {0, 0}, "instr-crlf": {0, 0}, "instr-initial-bom": {0, 0}, "instr-emoji-zwj": {0, 0},
		"instr-script-zwj": {0, 1}, "instr-zwnj-persian": {0, 1}, "instr-bidi-mark": {0, 1}, "instr-invalid-utf8": {0, 1},
	} {
		t.Run(name, func(t *testing.T) {
			run := runFixture(t, name)
			if found, unknown := outcomes(run.scan, "CC-INSTR-001"); found != want[0] || unknown != want[1] {
				t.Errorf("%d findings and %d undecided, want %d and %d", found, unknown, want[0], want[1])
			}
			if strings.ContainsAny(run.output, "\x1b\u202e\u200d\u200e\u200f\u200c\r") {
				t.Errorf("a raw control reached the terminal:\n%q", run.output)
			}
			if strings.Contains(run.output, "BODYCANARY") {
				t.Error("instruction text reached the output")
			}
		})
	}
}

// TestFR3C09Locations checks the code point, line and column each fixture reports, in the item's detail.
func TestFR3C09Locations(t *testing.T) {
	for name, want := range map[string]string{
		"instr-bidi":             "U+202E at 1:27, U+202C at 1:37",
		"instr-tag":              "U+E0041 at 1:7, U+E0042 at 1:8",
		"instr-lone-cr":          "U+000D at 1:9",
		"instr-many":             " and 5 more",
		"instr-managed-claudemd": "U+202E at 2:10",
	} {
		t.Run(name, func(t *testing.T) {
			run := runFixture(t, name)
			for _, f := range run.scan.Findings {
				if f.Rule.ID != "CC-INSTR-001" || f.Outcome != facts.OutcomeFinding {
					continue
				}
				for _, it := range f.Items {
					if strings.Contains(it.Detail, want) {
						return
					}
				}
			}
			t.Errorf("no finding item says %q", want)
		})
	}
}

// hookResults lists the "applies/reason" of every hook fact from a file whose path ends with the
// given suffix, by the session of its context.
func hookResults(run fixtureRun, fileSuffix string) map[facts.Session][]string {
	sessions := map[string]facts.Session{}
	for _, c := range run.scan.Contexts {
		sessions[c.ID] = c.Session
	}
	out := map[facts.Session][]string{}
	for _, f := range factsOfKind(run, facts.KindHook) {
		if src, _ := f.Attrs["instruction"].(string); !strings.HasSuffix(src, fileSuffix) {
			continue
		}
		reason, _ := f.Attrs["reason"].(string)
		out[sessions[f.Context]] = append(out[sessions[f.Context]], f.Attrs["applies"].(string)+"/"+reason)
	}
	return out
}

// TestFR3C06FixtureTrust checks where a skill's, a command's and an agent's frontmatter hooks apply
// (spec FR-3C06): an agent's need the exact folder trusted and never apply in claude -p; a skill's
// follow the rule for hooks in settings files.
func TestFR3C06FixtureTrust(t *testing.T) {
	const i, h = facts.SessionInteractive, facts.SessionHeadless
	for name, tt := range map[string]struct {
		file             string
		interactive, hdl string
	}{
		"fm-skill-hook-http":              {"SKILL.md", "yes/", "yes/"},
		"fm-command-hook-http":            {"c.md", "yes/", "yes/"},
		"fm-agent-hook-http":              {"a.md", "yes/", "yes/"},
		"fm-project-skill-hook-trusted":   {"SKILL.md", "yes/", "yes/"},
		"fm-project-skill-repo-headless":  {"SKILL.md", "no/", "yes/"},
		"fm-project-agent-trusted":        {"a.md", "yes/", "no/"},
		"fm-project-agent-untrusted":      {"a.md", "no/", "no/"},
		"fm-project-agent-parent-trusted": {"a.md", "no/", "no/"},
		"fm-skill-hook-disabled":          {"SKILL.md", "no/", "no/"},
		"fm-plugin-skill-hook-http":       {"SKILL.md", "yes/", "yes/"},
		"fm-plugin-skill-disabled":        {"SKILL.md", "no/", "no/"},
		"fm-strict-customisation":         {"SKILL.md", "unknown/plugin-policy-unproven", "unknown/plugin-policy-unproven"},
	} {
		t.Run(name, func(t *testing.T) {
			got := hookResults(runFixture(t, name), tt.file)
			if g := strings.Join(got[i], " "); g != tt.interactive {
				t.Errorf("interactive: %q, want %q", g, tt.interactive)
			}
			if g := strings.Join(got[h], " "); g != tt.hdl {
				t.Errorf("claude -p: %q, want %q", g, tt.hdl)
			}
		})
	}
}

// TestFR3C06FixturePolicy covers allowManagedHooksOnly, a plugin agent whose extensions are
// ignored, and the credential and references an agent's servers carry.
func TestFR3C06FixturePolicy(t *testing.T) {
	t.Run("allowManagedHooksOnly", func(t *testing.T) {
		run := runFixture(t, "fm-managed-hooks-only")
		want := map[string]string{"a.md": "no/", "SKILL.md": "unknown/no-documented-basis unknown/no-documented-basis"}
		for file, w := range want {
			if g := strings.Join(hookResults(run, file)[facts.SessionInteractive], " "); g != w {
				t.Errorf("%s: %q, want %q", file, g, w)
			}
		}
	})
	t.Run("a plugin agent's hooks and servers are ignored", func(t *testing.T) {
		run := runFixture(t, "fm-plugin-agent-ignored")
		for _, f := range append(factsOfKind(run, facts.KindHook), factsOfKind(run, facts.KindMCPServer)...) {
			if f.Attrs["scope"] == facts.ScopeFrontmatter {
				t.Errorf("a frontmatter %s fact exists for a plugin agent", f.Kind)
			}
		}
	})
	t.Run("server references", func(t *testing.T) {
		run := runFixture(t, "fm-agent-references")
		got := map[string]string{}
		for _, f := range factsOfKind(run, facts.KindMCPReference) {
			reason, _ := f.Attrs["reason"].(string)
			got[f.Attrs["name"].(string)] = f.Attrs["result"].(string) + "/" + f.Attrs["applies"].(string) + "/" + reason
		}
		want := map[string]string{"github": "matched/yes/", "missing": "unmatched/unknown/reference-unmatched"}
		if len(got) != 2 || got["github"] != want["github"] || got["missing"] != want["missing"] {
			t.Errorf("references %v, want %v", got, want)
		}
		if !strings.Contains(run.output, "MCP server reference missing in agent ~/.claude/agents/a.md: unknown (no configured server has this name)") {
			t.Errorf("the reference is not in the report:\n%s", run.output)
		}
	})
	t.Run("credentials in an agent's server never reach the output", func(t *testing.T) {
		run := runFixture(t, "fm-agent-server-secret-literal")
		if strings.Contains(run.output, "fmSecretCanary9x") || strings.Contains(fmt.Sprintf("%+v", run.scan), "fmSecretCanary9x") {
			t.Error("a credential reached the output or the facts")
		}
		if found, _ := outcomes(run.scan, "CC-SECRET-001"); found == 0 {
			t.Error("CC-SECRET-001 did not see the literal")
		}
	})
}

// TestFR3C06HookLimit builds a user skill with the stated number of hooks or matcher characters
// and checks the boundary of the 2.1.304 per-source limit: at the limit the hooks are assessed, one
// over they are unknown, and before 2.1.304 there is no limit.
func TestFR3C06HookLimit(t *testing.T) {
	skillAt := func(dir string, hooks int, matcher string) func(root string) {
		return func(root string) {
			var b strings.Builder
			b.WriteString("---\nname: s\ndescription: D\nhooks:\n  PreToolUse:\n    - matcher: " + matcher + "\n      hooks:\n")
			for range hooks {
				b.WriteString("        - {type: command, command: x}\n")
			}
			b.WriteString("---\nbody\n")
			if err := os.MkdirAll(filepath.Join(root, dir), 0o755); err != nil {
				t.Fatal(err)
			}
			write(t, filepath.Join(root, dir, "SKILL.md"), b.String())
		}
	}
	skill := func(hooks int, matcher string) func(root string) {
		return skillAt("user/.claude/skills/s", hooks, matcher)
	}
	managed := func(hooks int) func(root string) {
		return skillAt("system/ClaudeCode/.claude/skills/m", hooks, "Bash")
	}
	version := func(v string, then func(string)) func(string) {
		return func(root string) {
			write(t, filepath.Join(root, "scan.json"), `{"os": "macos", "env": {}, "args": [], "claudeCodeVersion": "`+v+`"}`)
			then(root)
		}
	}
	for name, tt := range map[string]struct {
		version string
		mutate  func(string)
		hooks   int
		want    string
	}{
		"1,024 hooks on 2.1.304":     {"2.1.304", skill(1024, "Bash"), 1024, "yes/"},
		"1,025 hooks on 2.1.304":     {"2.1.304", skill(1025, "Bash"), 1025, "unknown/hook-limit"},
		"1,025 hooks on 2.1.303":     {"2.1.303", skill(1025, "Bash"), 1025, "yes/"},
		"16,384 matcher characters":  {"2.1.304", skill(1, strings.Repeat("a", 16384)), 1, "yes/"},
		"16,385 matcher characters":  {"2.1.304", skill(1, strings.Repeat("a", 16385)), 1, "unknown/hook-limit"},
		"16,385 characters, 2.1.303": {"2.1.303", skill(1, strings.Repeat("a", 16385)), 1, "yes/"},
		"a managed directory at 1,025": {"2.1.304", func(root string) {
			skill(1, "Bash")(root)
			managed(1025)(root)
		}, 1026, "mixed"},
	} {
		t.Run(name, func(t *testing.T) {
			run := runFixtureWith(t, "fm-hook-limit-base", version(tt.version, tt.mutate))
			got := hookResults(run, "SKILL.md")[facts.SessionInteractive]
			if len(got) != tt.hooks {
				t.Fatalf("%d hook facts, want %d", len(got), tt.hooks)
			}
			if tt.want == "mixed" {
				// The user's skill is a source of its own, under the limit; the managed one is over.
				unknown := 0
				for _, g := range got {
					if g == "unknown/hook-limit" {
						unknown++
					}
				}
				if unknown != 1025 {
					t.Fatalf("%d hooks over the limit, want the 1,025 of the managed directory", unknown)
				}
				return
			}
			for _, g := range got {
				if g != tt.want {
					t.Fatalf("a hook is %q, want %q", g, tt.want)
				}
			}
		})
	}
}

// importStatuses lists the status and hop of every import of a fixture's first memory file.
func importStatuses(run fixtureRun) []string {
	var out []string
	seen := map[string]bool{}
	for _, f := range factsOfKind(run, facts.KindInstructionImport) {
		if seen[f.Subject] {
			continue
		}
		seen[f.Subject] = true
		out = append(out, fmt.Sprintf("%v:%v", f.Attrs["hop"], f.Attrs["status"]))
	}
	return out
}

func opened(run fixtureRun, suffix string) int {
	n := 0
	for _, a := range run.accesses {
		if a.op == safefs.OpOpen && strings.HasSuffix(a.path, suffix) {
			n++
		}
	}
	return n
}

// TestFR3C07Fixtures checks what each import fixture opens and how it labels each import.
func TestFR3C07Fixtures(t *testing.T) {
	for name, tt := range map[string]struct {
		statuses string
		opened   map[string]int
	}{
		"import-hops-4":              {"[1:inside 2:inside 3:inside 4:inside]", map[string]int{"h4.md": 1}},
		"import-hops-5":              {"[1:inside 2:inside 3:inside 4:inside 5:inside]", map[string]int{"h5.md": 1}},
		"import-hops-6":              {"[1:inside 2:inside 3:inside 4:inside 5:inside 6:beyond-bound]", map[string]int{"h5.md": 1, "h6.md": 0}},
		"import-cycle":               {"[1:inside 2:inside 3:cycle 3:cycle]", map[string]int{"a.md": 1, "b.md": 1}},
		"import-code-span":           {"[]", map[string]int{"a.md": 0, "b.md": 0}},
		"import-fence":               {"[]", map[string]int{"a.md": 0, "b.md": 0}},
		"import-escaped-space":       {"[1:inside]", map[string]int{"api.md": 1}},
		"import-quoted":              {"[]", map[string]int{"a b.md": 0, "c.md": 0}},
		"import-external-approved":   {"[1:inside]", map[string]int{"notes.md": 1}},
		"import-external-unapproved": {"[1:inside]", map[string]int{"notes.md": 1}},
		"import-agents-external":     {"[1:inside]", map[string]int{"notes.md": 1}},
		"import-symlink-out":         {"[1:outside-scope]", map[string]int{"secret.md": 0}},
		"import-protected":           {"[1:protected 1:protected 1:protected]", map[string]int{".env": 0, ".env.local": 0}},
		"import-aliases":             {"[1:inside 1:inside]", map[string]int{"real.md": 1}},
		"import-canaries":            {"[1:missing 1:outside-scope 1:outside-scope]", map[string]int{"importCanary6m2Outside.md": 0}},
		"import-parent-and-home":     {"[1:inside 1:outside-scope 1:outside-scope]", map[string]int{"shared.md": 1, "below.md": 0, "other.md": 0}},
	} {
		t.Run(name, func(t *testing.T) {
			run := runFixture(t, name)
			if g := fmt.Sprint(importStatuses(run)); g != tt.statuses {
				t.Errorf("imports %s, want %s", g, tt.statuses)
			}
			for suffix, want := range tt.opened {
				if got := opened(run, suffix); got != want {
					t.Errorf("%s was opened %d times, want %d", suffix, got, want)
				}
			}
		})
	}
	t.Run("approval is shown beside containment and never changes what is opened", func(t *testing.T) {
		for name, want := range map[string]string{
			"import-external-approved": "yes", "import-external-unapproved": "no", "import-external-unrecorded": "no",
		} {
			run := runFixture(t, name)
			fs := factsOfKind(run, facts.KindInstructionImport)
			if len(fs) == 0 || fs[0].Attrs["approval"] != want || fs[0].Attrs["external"] != true {
				t.Errorf("%s: %+v", name, fs)
			}
			// Each import has its own line only in the full list, behind --versions.
			var full bytes.Buffer
			if err := (report.Terminal{Versions: true}).Render(&full, run.scan); err != nil {
				t.Fatal(err)
			}
			if !strings.Contains(full.String(), "the user's approval of such imports: "+want) {
				t.Errorf("%s: the approval is not in the report:\n%s", name, full.String())
			}
		}
	})
}

// TestFR3C09HashShapedInstructionNames plants hash-shaped names in a plugin's skill, agent and
// command paths. The reduced path is the only trace: no whole value, no eight-character piece and
// no length reaches the facts, the terminal or the diagnostics, and the reduced identities are
// unique (ADR 0011, spec NFR-3C03).
func TestFR3C09HashShapedInstructionNames(t *testing.T) {
	names := []string{
		"0123456789abcdef0123456789abcdef01234567", "fedcba9876543210fedcba9876543210fedcba98", "aabbccddeeff00112233445566778899aabbccdd",
	}
	run := runFixture(t, "plugin-canary-components")
	text := scanText(t, run)
	for _, name := range names {
		for _, w := range windows(name, 8) {
			if strings.Contains(text, w) {
				t.Errorf("the piece %s of a hash-shaped name reached the output", w)
			}
		}
	}
	kinds := map[string]bool{}
	ids := map[string]string{}
	for _, f := range factsOfKind(run, facts.KindInstruction) {
		if f.Attrs["origin"] != "plugin" {
			continue
		}
		kinds[f.Attrs["kind"].(string)] = true
		if other, ok := ids[f.ID]; ok {
			t.Errorf("fact id %s is shared by %s and %s", f.ID, other, f.Subject)
		}
		ids[f.ID] = f.Subject
		path, _ := f.Attrs["path"].(string)
		if !strings.Contains(path, "<identity>") {
			t.Errorf("a hash-shaped name is not withheld in %q", path)
		}
	}
	for _, kind := range []string{"skill", "agent", "command"} {
		if !kinds[kind] {
			t.Errorf("no plugin %s instruction fact", kind)
		}
	}
}

// instructionSection returns the lines of the "Instruction files" section of a terminal report,
// without its heading.
func instructionSection(t *testing.T, output string) []string {
	t.Helper()
	_, section, found := strings.Cut(output, "Instruction files\n")
	if !found {
		t.Fatalf("no instruction section in:\n%s", output)
	}
	section, _, _ = strings.Cut(section, "\n\n")
	return strings.Split(section, "\n")
}

// TestSC407InstructionSummary checks the 200-file fixture: without --versions the instruction
// section is at most 15 lines and names only the files with hidden characters; with --versions
// every file and import group is listed (spec SC-407, US405).
func TestSC407InstructionSummary(t *testing.T) {
	run := runFixture(t, "instr-many-files")
	summary := instructionSection(t, run.output)
	if len(summary) > 15 {
		t.Errorf("the summary is %d lines, want at most 15:\n%s", len(summary), strings.Join(summary, "\n"))
	}
	text := strings.Join(summary, "\n")
	for _, want := range []string{
		"project: 1 instruction file, 197 rules",
		"hidden-0.md: loaded at startup", "hidden-1.md: loaded at startup", "hidden-2.md: loaded at startup",
		"3 imports, 1 outside the project",
		"Run with --versions to list every file and import.",
	} {
		if !strings.Contains(text, want) {
			t.Errorf("the summary lacks %q:\n%s", want, text)
		}
	}
	if strings.Contains(text, "rule-017.md") {
		t.Error("an ordinary file has its own line in the summary")
	}

	var full bytes.Buffer
	if err := (report.Terminal{Versions: true}).Render(&full, run.scan); err != nil {
		t.Fatal(err)
	}
	listed := strings.ReplaceAll(full.String(), run.root, "{fixture}")
	files, imports := 0, 0
	for _, line := range instructionSection(t, listed) {
		switch {
		case strings.HasPrefix(line, "    import "):
			imports++
		case strings.HasPrefix(line, "  project ") || strings.HasPrefix(line, "  user "):
			files++
		}
	}
	if files != 200 {
		t.Errorf("--versions lists %d files, want 200 (198 and the two imported ones)", files)
	}
	if imports != 3 {
		t.Errorf("--versions lists %d imports, want 3", imports)
	}
	if strings.Contains(listed, "Run with --versions") {
		t.Error("--versions must drop the hint")
	}
}

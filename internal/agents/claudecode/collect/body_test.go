package collect

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/volodymyrdovhan/abri/internal/agents/claudecode"
	"github.com/volodymyrdovhan/abri/internal/agents/protect"
	"github.com/volodymyrdovhan/abri/internal/facts"
	"github.com/volodymyrdovhan/abri/internal/safefs"
)

func bodyTree(t *testing.T) (base string, root *safefs.VerifiedRoot, ops *[]string) {
	t.Helper()
	dir, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(dir, "p"), 0o755); err != nil {
		t.Fatal(err)
	}
	log := &[]string{}
	root, err = safefs.OpenVerifiedRoot(dir, "p", safefs.Options{Observe: func(op safefs.Op, path string) {
		*log = append(*log, string(op)+" "+filepath.Base(path))
	}})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = root.Close() })
	return dir, root, log
}

func put(t *testing.T, path, text string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(text), 0o600); err != nil {
		t.Fatal(err)
	}
}

func opens(ops []string, name string) int {
	n := 0
	for _, o := range ops {
		if o == "open "+name {
			n++
		}
	}
	return n
}

func TestFR3C08OnePass(t *testing.T) {
	const canary = "bodyCanary4k9x"
	skill := "---\nname: deploy\ndescription: " + canary + "\nallowed-tools: Bash\n---\nUse @docs/a.md\nrun !`echo " + canary + "`\nhidden\u202etext " + canary + "\n"

	t.Run("one pass keeps positions and counts, never text", func(t *testing.T) {
		base, root, _ := bodyTree(t)
		put(t, filepath.Join(base, "p", "SKILL.md"), skill)
		got := newBodyReader(nil).read(root, "SKILL.md", bodyRequest{names: frontmatterNames})
		if got.State != facts.StatePresent || got.Frontmatter.Name != "deploy" || len(got.Frontmatter.AllowedTools.Items) != 1 {
			t.Fatalf("%+v", got)
		}
		if len(got.Occurrences) != 1 || got.Occurrences[0].Line != 8 || got.Occurrences[0].Column != 7 {
			t.Fatalf("occurrences: %+v", got.Occurrences)
		}
		if got.Markers.Total != 1 || got.Markers.Markers[0].Line != 7 || got.Markers.Markers[0].Column != 5 {
			t.Fatalf("markers: %+v", got.Markers)
		}
		if len(got.Imports) != 1 || got.Imports[0].Path != "docs/a.md" || got.Imports[0].Ordinal != 1 {
			t.Fatalf("imports: %+v", got.Imports)
		}
		if got.OverLaunchLimit || got.Canonical != filepath.Join(base, "p", "SKILL.md") {
			t.Fatalf("limit %v, canonical %q", got.OverLaunchLimit, got.Canonical)
		}
		kept := got
		kept.Imports = nil
		if text := fmt.Sprintf("%+v", kept); strings.Contains(text, canary) {
			t.Fatalf("text retained: %s", text)
		}
	})

	t.Run("each kind keeps its own part of the one scan", func(t *testing.T) {
		scan := scanBody([]byte("---\nname: x\n---\n@a !`b`\n"), bodyRequest{names: frontmatterNames})
		for kind, want := range map[string][3]bool{
			claudecode.InstructionMemory:  {false, false, true},
			claudecode.InstructionRule:    {true, false, true},
			claudecode.InstructionSkill:   {true, true, true},
			claudecode.InstructionCommand: {true, true, true},
			claudecode.InstructionAgent:   {true, false, false},
		} {
			got := reduceBody(claudecode.Instruction{Kind: kind}, scan)
			if (got.Frontmatter.State == facts.StatePresent) != want[0] || (got.MarkerTotal > 0) != want[1] || (got.ImportTokens > 0) != want[2] {
				t.Errorf("%s: frontmatter %v markers %d imports %d", kind, got.Frontmatter.State, got.MarkerTotal, got.ImportTokens)
			}
		}
	})

	t.Run("the markers of a skill are counted from its body", func(t *testing.T) {
		got := scanBody([]byte("---\na: 1\nb: 2\n---\n!`x`\n"), bodyRequest{})
		if got.Markers.Markers[0].Line != 5 {
			t.Fatalf("line %d", got.Markers.Markers[0].Line)
		}
	})

	t.Run("a file reached by two names is opened once", func(t *testing.T) {
		base, root, ops := bodyTree(t)
		put(t, filepath.Join(base, "p", "real", "a.md"), "text\n")
		if err := os.Symlink("real/a.md", filepath.Join(base, "p", "alias.md")); err != nil {
			t.Fatal(err)
		}
		r := newBodyReader(nil)
		first := r.read(root, "real/a.md", bodyRequest{})
		second := r.read(root, "alias.md", bodyRequest{})
		if opens(*ops, "a.md") != 1 || first.Cached || !second.Cached || first.Canonical != second.Canonical {
			t.Fatalf("opens %d, first cached %v, second cached %v", opens(*ops, "a.md"), first.Cached, second.Cached)
		}
	})

	t.Run("a file with more than one name is not opened", func(t *testing.T) {
		base, root, ops := bodyTree(t)
		put(t, filepath.Join(base, "p", "one.md"), "text\n")
		if err := os.Link(filepath.Join(base, "p", "one.md"), filepath.Join(base, "p", "two.md")); err != nil {
			t.Fatal(err)
		}
		// The other name stands for a credential file that the path check cannot see.
		put(t, filepath.Join(base, "secret", "id_rsa"), "key "+canary+"\n")
		if err := os.Link(filepath.Join(base, "secret", "id_rsa"), filepath.Join(base, "p", "innocent.md")); err != nil {
			t.Fatal(err)
		}
		r := newBodyReader(nil)
		for _, name := range []string{"one.md", "two.md", "innocent.md"} {
			if got := r.read(root, name, bodyRequest{}); got.State != facts.StateUnknown || got.Reason != facts.ReasonHardLinked {
				t.Errorf("%s: %v %v", name, got.State, got.Reason)
			}
		}
		if n := opens(*ops, "one.md") + opens(*ops, "two.md") + opens(*ops, "innocent.md"); n != 0 {
			t.Errorf("opened %d times, want none", n)
		}
	})

	t.Run("a link to a protected file is never opened", func(t *testing.T) {
		base, root, ops := bodyTree(t)
		put(t, filepath.Join(base, "p", ".env"), "SECRET="+canary+"\n")
		put(t, filepath.Join(base, "p", "sub", ".ENV"), "SECRET="+canary+"\n")
		put(t, filepath.Join(base, "p", "home", ".ssh", "other-key"), canary)
		for name, target := range map[string]string{"relative.md": ".env", "upper.md": "sub/.ENV", "absolute.md": filepath.Join(base, "p", ".env"), "key.md": "home/.ssh/other-key"} {
			if err := os.Symlink(target, filepath.Join(base, "p", name)); err != nil {
				t.Fatal(err)
			}
		}
		deny := protect.Matcher(
			[]facts.SensitiveLocation{{Anchor: "project", Path: ".env", Kind: "file"}, {Anchor: "home", Path: ".ssh/id_rsa", Kind: "file"}},
			filepath.Join(base, "p", "home"))
		r := newBodyReader(deny)
		for _, name := range []string{"relative.md", "upper.md", "absolute.md", "key.md", ".env"} {
			got := r.read(root, name, bodyRequest{})
			if got.State != facts.StateUnknown || got.Reason != facts.ReasonProtectedTarget {
				t.Errorf("%s: %+v", name, got)
			}
		}
		for _, o := range *ops {
			if strings.HasPrefix(o, "open ") {
				t.Fatalf("opened a protected file: %v", *ops)
			}
		}
	})

	t.Run("outcomes of a file that cannot be read", func(t *testing.T) {
		base, root, _ := bodyTree(t)
		put(t, filepath.Join(base, "p", "dir", "x"), "")
		put(t, filepath.Join(base, "outside", "o.md"), "")
		if err := os.Symlink(filepath.Join(base, "outside", "o.md"), filepath.Join(base, "p", "escape.md")); err != nil {
			t.Fatal(err)
		}
		big, err := os.Create(filepath.Join(base, "p", "big.md"))
		if err != nil {
			t.Fatal(err)
		}
		if err := big.Truncate(safefs.DefaultLimits.MaxFileBytes + 1); err != nil {
			t.Fatal(err)
		}
		_ = big.Close()
		r := newBodyReader(nil)
		for name, want := range map[string]struct {
			state  facts.State
			reason facts.Reason
		}{
			"missing.md": {facts.StateNotFound, ""}, "dir": {facts.StateUnknown, facts.ReasonUnreadable},
			"escape.md": {facts.StateUnknown, facts.ReasonOutsideScope}, "big.md": {facts.StateUnknown, facts.ReasonOverLimit},
		} {
			if got := r.read(root, name, bodyRequest{}); got.State != want.state || got.Reason != want.reason {
				t.Errorf("%s: %+v", name, got)
			}
		}
	})

	t.Run("four mebibytes is the launch limit", func(t *testing.T) {
		if scanBody(make([]byte, memoryLaunchLimit), bodyRequest{}).OverLaunchLimit {
			t.Error("exactly 4 MiB is over the limit")
		}
		if !scanBody(make([]byte, memoryLaunchLimit+1), bodyRequest{}).OverLaunchLimit {
			t.Error("4 MiB and a byte is not over the limit")
		}
	})
}

func TestProtectedMatcher(t *testing.T) {
	specs := []facts.SensitiveLocation{
		{Anchor: "home", Path: ".ssh/id_rsa", Kind: "file"},
		{Anchor: "home", Path: ".config/gcloud", Kind: "dir"},
		{Anchor: "home", Path: ".npmrc", Kind: "file"},
		{Anchor: "project", Path: ".env", Kind: "file"},
		{Anchor: "project", Path: ".env.local", Kind: "file"},
	}
	deny := protect.Matcher(specs, "/Users/u")
	for path, want := range map[string]bool{
		"/Users/u/.ssh/id_rsa": true, "/Users/u/.ssh/anything": true, "/Users/u/.config/gcloud/creds.json": true,
		"/Users/u/.npmrc": true, "/Users/u/.NPMRC": true, "/work/app/.env": true, "/work/app/.ENV.local": true, "/a/b/c/.env": true,
		"/Users/u/.claude/CLAUDE.md": false, "/work/app/CLAUDE.md": false, "/work/app/env": false, "/Users/u/.config/other": false,
		"/Users/other/.ssh/id_rsa": true,
	} {
		if got := deny(path); got != want {
			t.Errorf("%s = %v, want %v", path, got, want)
		}
	}
}

func TestFR3C08DeniedNames(t *testing.T) {
	deny := protect.Matcher(nil, "/home/u")
	for path, want := range map[string]bool{
		"/p/.env": true, "/p/.ENV.production.local": true, "/p/.envrc": true, "/p/a/.env.ci": true,
		"/home/u/.claude/.credentials.json": true, "/cfg/.claude.json": true, "/p/.npmrc": true,
		"/p/.npmrc.bak": true, "/p/.netrc~": true, "/p/.netrc.swp": true, "/p/..netrc.swp": true, "/home/u/.claude.json.backup.1700000000": true,
		"/home/u/.claude/history.jsonl": true, "/home/u/.claude/projects/p/s.jsonl": true, "/p/notes.md.bak": false, "/p/notes.1": false,
		"/p/.aw\u017f/credentials": true, "/p/.\u00dfh/k.md": true, "/p/a.md": false,
		"/p/.gnupg/pubring.kbx": true, "/p/sub/.ssh/known_hosts": true, "/p/.aws/credentials": true,
		"/p/CLAUDE.md": false, "/p/environment.md": false, "/p/docs/env.md": false, "/p/.claude/rules/a.md": false,
	} {
		if got := deny(path); got != want {
			t.Errorf("%s: denied %v, want %v", path, got, want)
		}
	}
}

// TestFR3C06SharedScanKeepsEachNamesView reads one file as a skill and as a plugin agent from one
// scan: the skill keeps the hook attributed to its own source, and the agent lists the hook as
// ignored, whichever was asked for first.
func TestFR3C06SharedScanKeepsEachNamesView(t *testing.T) {
	scan := scanBody([]byte("---\nname: x\ndescription: d\nhooks:\n  PreToolUse:\n    - matcher: Bash\n      hooks:\n        - type: command\n          command: echo hi\n---\nbody\n"), bodyRequest{names: frontmatterNames})
	skill := reduceBody(claudecode.Instruction{Kind: claudecode.InstructionSkill, Source: "skill-source"}, scan)
	agent := reduceBody(claudecode.Instruction{Kind: claudecode.InstructionAgent, Plugin: "p", Source: "agent-source"}, scan)
	if skill.Frontmatter.Hooks.State != facts.StatePresent || skill.Frontmatter.Hooks.Source != "skill-source" || skill.Frontmatter.Hooks.Items[0].Source != "skill-source" {
		t.Errorf("skill hooks: %+v", skill.Frontmatter.Hooks)
	}
	if agent.Frontmatter.Hooks.State != facts.StateNotFound || fmt.Sprint(agent.Frontmatter.Ignored) != "[hooks]" || !agent.Frontmatter.HasDescription {
		t.Errorf("plugin agent: %+v", agent.Frontmatter)
	}
	if skill.Frontmatter.Ignored != nil {
		t.Errorf("a skill lists ignored fields: %v", skill.Frontmatter.Ignored)
	}
	notRead := bodyResult{State: facts.StateUnknown, Reason: facts.ReasonProtectedTarget}
	for _, c := range []struct {
		name                     string
		in                       claudecode.Instruction
		hooks, servers, grantsOf facts.State
	}{
		{"agent", claudecode.Instruction{Kind: claudecode.InstructionAgent}, facts.StateUnknown, facts.StateUnknown, facts.StateNotFound},
		{"plugin agent", claudecode.Instruction{Kind: claudecode.InstructionAgent, Plugin: "p"}, facts.StateNotFound, facts.StateNotFound, facts.StateNotFound},
		{"skill", claudecode.Instruction{Kind: claudecode.InstructionSkill}, facts.StateUnknown, facts.StateNotFound, facts.StateUnknown},
		{"command", claudecode.Instruction{Kind: claudecode.InstructionCommand}, facts.StateUnknown, facts.StateNotFound, facts.StateUnknown},
		{"rule", claudecode.Instruction{Kind: claudecode.InstructionRule}, facts.StateNotFound, facts.StateNotFound, facts.StateNotFound},
	} {
		fm := reduceBody(c.in, notRead).Frontmatter
		if fm.State != facts.StateUnknown || fm.Hooks.State != c.hooks || fm.Servers.State != c.servers || fm.AllowedTools.State != c.grantsOf {
			t.Errorf("%s: a file that was not read has frontmatter %v hooks %v servers %v tools %v", c.name, fm.State, fm.Hooks.State, fm.Servers.State, fm.AllowedTools.State)
		}
	}
}

func identityOf(text string) facts.Identity { return fileIdentity([]byte(text), testNames) }

func TestFileIdentity(t *testing.T) {
	const skill = "---\nname: deploy\ndescription: ships the build\nenv:\n  API_TOKEN: first-literal\n---\nRun the deploy.\n"
	base := identityOf(skill)
	if base.State() != facts.ContentIdentityObserved || len(base.ContentHash()) != 64 || base.InstallCommit() != "" {
		t.Fatalf("identity = %q hash %q", base.State(), base.ContentHash())
	}
	same := map[string]string{
		"the same file":         skill,
		"description text":      strings.Replace(skill, "ships the build", "does something else", 1),
		"a credential literal":  strings.Replace(skill, "first-literal", "second-literal", 1),
		"quoting in the header": strings.Replace(skill, "name: deploy", "name: \"deploy\"", 1),
	}
	for name, text := range same {
		if got := identityOf(text); got.ContentHash() != base.ContentHash() {
			t.Errorf("%s changed the identity, so it would be visible: it is reduced", name)
		}
	}
	differ := map[string]string{
		"the body":              strings.Replace(skill, "Run the deploy.", "Run the deploy now.", 1),
		"a blank line in body":  skill + "\n",
		"the name":              strings.Replace(skill, "name: deploy", "name: release", 1),
		"a header key":          strings.Replace(skill, "description:", "summary:", 1),
		"a credential form":     strings.Replace(skill, "first-literal", "${API_TOKEN}", 1),
		"the header removed":    "Run the deploy.\n",
		"an empty header added": "---\n---\nRun the deploy.\n",
	}
	for name, text := range differ {
		if got := identityOf(text); got.ContentHash() == base.ContentHash() {
			t.Errorf("%s did not change the identity", name)
		}
	}
}

func TestFileIdentityWithoutFrontmatter(t *testing.T) {
	a, b := identityOf("Use tabs.\n"), identityOf("Use tabs.\n")
	if a.State() != facts.ContentIdentityObserved || a.ContentHash() != b.ContentHash() {
		t.Errorf("a plain file must hash its body alone and deterministically: %q", a.State())
	}
	if a.ContentHash() == identityOf("Use spaces.\n").ContentHash() {
		t.Error("a body change must change the identity")
	}
	if empty := identityOf(""); empty.State() != facts.ContentIdentityObserved || empty.ContentHash() == "" {
		t.Error("an empty file has an identity")
	}
}

func TestFileIdentityNeverFallsBackToARawHash(t *testing.T) {
	for name, text := range map[string]string{
		"an alias":            "---\na: &x one\nb: *x\n---\nbody\n",
		"a duplicate key":     "---\na: 1\na: 2\n---\nbody\n",
		"malformed YAML":      "---\na: [unclosed\n---\nbody\n",
		"a custom tag":        "---\na: !custom v\n---\nbody\n",
		"an ambiguous form":   "---\nAPI_TOKEN: \"a${b\"\n---\nbody\n",
		"a header never shut": "---\nname: x\nbody that never closes the header\n",
		"a list header":       "---\n- one\n- two\n---\nbody\n",
	} {
		id := identityOf(text)
		if id.State() != facts.ContentIdentityUnknown || id.Reason() != facts.IdentityReasonFrontmatter || id.ContentHash() != "" {
			t.Errorf("%s: state %q reason %q hash %q, want unknown with no hash", name, id.State(), id.Reason(), id.ContentHash())
		}
	}
}

func TestFileIdentityCanaryNeverInTheHashInput(t *testing.T) {
	const canary = "CANARY-5c2e8d17-credential"
	text := "---\nname: x\nenv:\n  API_TOKEN: " + canary + "\ndescription: " + canary + "\n---\nbody\n"
	other := strings.ReplaceAll(text, canary, "something-else-entirely")
	if identityOf(text).ContentHash() != identityOf(other).ContentHash() {
		t.Error("a canary in a credential or free-text position changed the identity")
	}
}

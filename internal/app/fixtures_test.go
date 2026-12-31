package app_test

import (
	"encoding/json"
	"fmt"
	"os"
	"path"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"

	"github.com/volodymyrdovhan/abri/internal/agents/claudecode"
	"github.com/volodymyrdovhan/abri/internal/facts"
	"github.com/volodymyrdovhan/abri/internal/safefs"
)

// TestReferenceFixtures compares each fixture's terminal output and exit status with its golden
// files (SC-101). Run with -update to rewrite them, then review every change.
func TestReferenceFixtures(t *testing.T) {
	for _, name := range fixtureNames(t) {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			run := runFixture(t, name)
			if run.spec.Counterexample != "" {
				if hasFinding(run.scan, run.spec.Counterexample) {
					t.Errorf("counterexample: %s fires", run.spec.Counterexample)
				}
			}
			output := strings.ReplaceAll(run.output, run.root, "{fixture}")
			exit := strconv.Itoa(run.exit) + "\n"
			dir := filepath.Join(fixturesDir, name)
			if *update || os.Getenv("ABRI_UPDATE_GOLDENS") == "1" {
				write(t, filepath.Join(dir, "expected.txt"), output)
				write(t, filepath.Join(dir, "expected.exit"), exit)
				// Rescan so the generated expectations are checked in the same
				// invocation, then audit the working-tree differences separately.
				run = runFixture(t, name)
				output = strings.ReplaceAll(run.output, run.root, "{fixture}")
				exit = strconv.Itoa(run.exit) + "\n"
			}
			if want := read(t, filepath.Join(dir, "expected.txt")); output != want {
				t.Errorf("terminal output differs from expected.txt:\n--- got\n%s\n--- want\n%s", output, want)
			}
			if want := read(t, filepath.Join(dir, "expected.exit")); exit != want {
				t.Errorf("exit status %q, want %q", strings.TrimSpace(exit), strings.TrimSpace(want))
			}
			if run.stderr != "" {
				t.Errorf("unexpected diagnostics: %q", run.stderr)
			}
		})
	}
}

// TestFixtureCounts checks how many fixtures there are and how many are counterexamples, from the
// fixtures' scan.json files, so a filtered run of TestReferenceFixtures is not affected (SC-101,
// SC-201).
func TestFixtureCounts(t *testing.T) {
	names := fixtureNames(t)
	counterexamples, phase2, phase2Counterexamples := 0, 0, 0
	phase2b, phase2bCounterexamples := 0, 0
	for _, name := range names {
		var spec fixtureSpec
		readJSON(t, filepath.Join(fixturesDir, name, "scan.json"), &spec)
		if spec.Counterexample != "" {
			counterexamples++
		}
		if isPhase2b(name) {
			phase2b++
			if spec.Counterexample != "" {
				phase2bCounterexamples++
			}
		}
		if isPhase2(name) {
			phase2++
			if spec.Counterexample != "" {
				phase2Counterexamples++
			}
		}
	}
	if len(names) < 12 || counterexamples < 6 {
		t.Errorf("SC-101 needs at least 12 fixtures with 6 counterexamples; have %d with %d", len(names), counterexamples)
	}
	if phase2b < 40 || phase2bCounterexamples < 18 {
		t.Errorf("SC-202 needs at least 40 fixtures of the phase 2b families with 18 counterexamples; have %d with %d", phase2b, phase2bCounterexamples)
	}
	if phase2 < 28 || phase2Counterexamples < 12 {
		t.Errorf("SC-201 needs at least 28 fixtures of the phase 2a families with 12 counterexamples; have %d with %d", phase2, phase2Counterexamples)
	}
}

// phase2Families are the name prefixes of the phase 2a fixtures (SC-201).
var phase2Families = []string{
	"managed-", "trust-", "precedence-", "version-", "update-", "scope-", "mode-auto-", "local-file-",
	"homes-two-", "projects-unnamed-", "canary-managed-", "canary-state-",
}

// phase2bFamilies are the name prefixes of the phase 2b fixtures (SC-202).
var phase2bFamilies = []string{"sandbox-", "edit-", "dirs-", "sensitive-", "reach-", "net-", "exfil-"}

func isPhase2b(name string) bool {
	return slices.ContainsFunc(phase2bFamilies, func(prefix string) bool { return strings.HasPrefix(name, prefix) })
}

func isPhase2(name string) bool {
	return slices.ContainsFunc(phase2Families, func(prefix string) bool { return strings.HasPrefix(name, prefix) })
}

// TestOpenedFiles checks that every scan opens only the files of spec FR-112 and the phase 2a
// additions (SC-205): settings files, the managed documents, the server-managed cache and the
// state file. Each managed document is opened once, the state file once per home, and a launcher
// is only ever checked with lstat and readlink (of an npm install, the package.json is read too)
// and a managed directory only listed. Nothing
// named in a state file but not on the command line is touched.
func TestOpenedFiles(t *testing.T) {
	allowed := map[string]bool{
		"settings.json": true, "settings.local.json": true, "remote-settings.json": true,
		"managed-settings.json": true, ".claude.json": true,
	}
	for _, name := range fixtureNames(t) {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			run := runFixture(t, name)
			extensionFiles := allowedExtensionFiles(run)
			pluginRoot := filepath.Join(run.root, "user", ".claude", "plugins")
			extensionLinks := allowedExtensionLinks(run)
			bases := instructionBasesOf(t, run)
			requested := requestedPaths(run)
			opened := map[string]int{}
			for _, a := range run.accesses {
				base := filepath.Base(a.path)
				switch a.op {
				case safefs.OpOpen:
					opened[a.path]++
					inDropIns := filepath.Base(filepath.Dir(a.path)) == "managed-settings.d" && strings.HasSuffix(base, ".json")
					if !allowed[base] && !inDropIns && !extensionFiles[a.path] && !allowedPluginFile(pluginRoot, a.path) && !bases.allowsOpen(a.path) && !bases.allowsImport(a.path) && !allowedOther(name, a.path) &&
						!strings.HasSuffix(a.path, "/lib/node_modules/@anthropic-ai/claude-code/package.json") {
						t.Errorf("%s: opened %s", name, a.path)
					}
				case safefs.OpReadlink:
					// A launcher is read as a link; so are links inside the managed directory.
					// A path named on the command line or by CLAUDE_CONFIG_DIR is resolved through its own
					// links before it is used, so a link on the way to it is read.
					if base != "claude" && !strings.Contains(a.path, "/ClaudeCode/") && !extensionLinks[a.path] && !within(pluginRoot, a.path) && !bases.contains(a.path) && !onTheWayTo(requested, a.path) {
						t.Errorf("%s: read the link %s", name, a.path)
					}
				case safefs.OpReadDir:
					if base != "managed-settings.d" && !allowedPluginDir(pluginRoot, a.path) && !bases.allowsList(a.path) && !allowedOther(name, a.path) {
						t.Errorf("%s: listed %s", name, a.path)
					}
				case safefs.OpLstat:
				}
				if a.op != safefs.OpLstat && touchesCredentialLocation(a.path) {
					t.Errorf("%s: %s a credential location: %s (only lstat may)", name, a.op, a.path)
				}
				// The test's own temporary folder is named after the fixture, so only the part below the
				// fixture's root counts.
				if within(run.root, a.path) && strings.Contains(strings.TrimPrefix(a.path, run.root), "decoy") {
					t.Errorf("%s: touched %s (%s)", name, a.path, a.op)
				}
			}
			for path, n := range opened {
				if n > 1 {
					t.Errorf("%s: %s opened %d times", name, path, n)
				}
			}
		})
	}
}

// pluginFiles are the file names Abri opens inside an installed plugin or the plugin root (spec
// FR-3B02): the two record files, the manifest and the fixed component definitions. Since phase 3C
// it also opens the Markdown files of a plugin's skills, agents and commands, once each, to scan
// them in memory (allowedPluginFile).
var pluginFiles = []string{
	"installed_plugins.json", "known_marketplaces.json", "marketplace.json", "plugin.json", "hooks.json", ".mcp.json", ".lsp.json", "monitors.json",
}

func within(root, p string) bool {
	rel, err := filepath.Rel(root, p)
	return err == nil && rel != ".." && !strings.HasPrefix(rel, ".."+string(filepath.Separator)) && !filepath.IsAbs(rel)
}

func allowedPluginFile(pluginRoot, p string) bool {
	return within(pluginRoot, p) && (slices.Contains(pluginFiles, filepath.Base(p)) || strings.HasSuffix(p, ".md"))
}

// instructionBase is a directory whose instruction files a scan may open, and which names inside it.
type instructionBase struct {
	dir string
	// prefix is where components sit below dir: "" in a configuration home, ".claude" elsewhere.
	prefix string
	// memory are the memory file names directly inside dir; kinds the component folders read.
	memory, kinds []string
	// importChildren says an import may name only files directly in dir (a parent folder of a
	// project); otherwise any depth below it.
	importChildren bool
}

type instructionBases []instructionBase

// instructionBasesOf lists the directories a scan may read instruction files from (spec FR-3C01): the
// configuration homes, the managed directory, and each named project with its parents up to the
// repository root, or the project alone without a repository. Nothing above the repository root is
// listed, so an open there fails the test.
func instructionBasesOf(t *testing.T, run fixtureRun) instructionBases {
	t.Helper()
	all := []string{"rules", "skills", "agents", "commands"}
	var out instructionBases
	expand := strings.NewReplacer("{home}", filepath.Join(run.root, "user"), "{fixture}", run.root)
	homes := []string{filepath.Join(run.root, "user", ".claude")}
	for i := 0; i+1 < len(run.spec.Args); i += 2 {
		if run.spec.Args[i] == "--config-dir" {
			homes = append(homes, expand.Replace(run.spec.Args[i+1]))
		}
	}
	for _, h := range homes {
		out = append(out, instructionBase{dir: h, memory: []string{"CLAUDE.md"}, kinds: all})
	}
	out = append(out, instructionBase{dir: filepath.Join(run.root, "system", "ClaudeCode"), prefix: ".claude", memory: []string{"CLAUDE.md"}, kinds: []string{"skills", "agents"}})
	for i := 0; i+1 < len(run.spec.Args); i += 2 {
		if run.spec.Args[i] != "--project" {
			continue
		}
		project, err := filepath.EvalSymlinks(expand.Replace(run.spec.Args[i+1]))
		if err != nil {
			continue
		}
		top := project
		for dir := project; within(run.root, dir) && dir != run.root; dir = filepath.Dir(dir) {
			if info, err := os.Lstat(filepath.Join(dir, ".git")); err == nil && (info.IsDir() || info.Mode().IsRegular()) {
				top = dir
				break
			}
		}
		for dir := project; ; dir = filepath.Dir(dir) {
			out = append(out, instructionBase{
				dir: dir, prefix: ".claude", kinds: all, importChildren: dir != project,
				memory: []string{"CLAUDE.md", ".claude/CLAUDE.md", "CLAUDE.local.md", "AGENTS.md", ".claude/AGENTS.md"},
			})
			if dir == top {
				break
			}
		}
	}
	return out
}

func (bs instructionBases) contains(p string) bool {
	return slices.ContainsFunc(bs, func(b instructionBase) bool { return within(b.dir, p) })
}

// allowsOpen permits a file only when it has the name of an instruction file at its place below one
// of the bases.
func (bs instructionBases) allowsOpen(p string) bool {
	return slices.ContainsFunc(bs, func(b instructionBase) bool {
		rel, err := filepath.Rel(b.dir, p)
		if err != nil || !within(b.dir, p) {
			return false
		}
		rel = filepath.ToSlash(rel)
		if slices.Contains(b.memory, rel) {
			return true
		}
		rest := rel
		if b.prefix != "" {
			var ok bool
			if rest, ok = strings.CutPrefix(rel, b.prefix+"/"); !ok {
				return false
			}
		}
		first, tail, _ := strings.Cut(rest, "/")
		switch {
		case !slices.Contains(b.kinds, first):
			return false
		case first == "skills":
			return path.Base(tail) == "SKILL.md"
		}
		return strings.HasSuffix(rest, ".md")
	})
}

// allowsImport permits opening a Markdown file an import may name: below the project, a home or the
// managed directory, or directly in a parent folder of the project.
func (bs instructionBases) allowsImport(p string) bool {
	return strings.HasSuffix(p, ".md") && slices.ContainsFunc(bs, func(b instructionBase) bool {
		rel, err := filepath.Rel(b.dir, p)
		return err == nil && within(b.dir, p) && (!b.importChildren || !strings.Contains(rel, string(filepath.Separator)))
	})
}

// allowsList permits listing the component folders of a base, and folders below them.
func (bs instructionBases) allowsList(p string) bool {
	return slices.ContainsFunc(bs, func(b instructionBase) bool {
		rel, err := filepath.Rel(b.dir, p)
		if err != nil || !within(b.dir, p) {
			return false
		}
		rest := filepath.ToSlash(rel)
		if b.prefix != "" {
			var ok bool
			if rest, ok = strings.CutPrefix(rest, b.prefix+"/"); !ok {
				return false
			}
		}
		first, _, _ := strings.Cut(rest, "/")
		return slices.Contains(b.kinds, first)
	})
}

// allowedPluginDir permits listing the default component directories of an installed plugin.
func allowedPluginDir(pluginRoot, p string) bool {
	return within(pluginRoot, p) && slices.Contains([]string{"skills", "agents", "commands"}, filepath.Base(p))
}

// A selected MCP file may itself be a symlink. Reading that link is allowed;
// opening an out-of-root target remains forbidden by allowedExtensionFiles.
func allowedExtensionLinks(run fixtureRun) map[string]bool {
	allowed := map[string]bool{}
	expand := strings.NewReplacer("{home}", filepath.Join(run.root, "user"), "{fixture}", run.root)
	for i := 0; i+1 < len(run.spec.Args); i += 2 {
		if run.spec.Args[i] != "--project" {
			continue
		}
		root, err := filepath.EvalSymlinks(expand.Replace(run.spec.Args[i+1]))
		if err == nil {
			allowed[filepath.Join(root, ".mcp.json")] = true
		}
	}
	return allowed
}

// allowedExtensionFiles permits only the selected project MCP files and verified managed file.
// An in-root symlink target is included, but an outside target never is.
func allowedExtensionFiles(run fixtureRun) map[string]bool {
	allowed := map[string]bool{}
	add := func(root, name string) {
		root, err := filepath.EvalSymlinks(root)
		if err != nil {
			return
		}
		candidate := filepath.Join(root, name)
		resolved, err := filepath.EvalSymlinks(candidate)
		if err != nil {
			return
		}
		rel, err := filepath.Rel(root, resolved)
		if err == nil && rel != ".." && !strings.HasPrefix(rel, ".."+string(filepath.Separator)) && !filepath.IsAbs(rel) {
			allowed[resolved] = true
		}
	}
	expand := strings.NewReplacer("{home}", filepath.Join(run.root, "user"), "{fixture}", run.root)
	for i := 0; i+1 < len(run.spec.Args); i += 2 {
		if run.spec.Args[i] == "--project" {
			add(expand.Replace(run.spec.Args[i+1]), ".mcp.json")
		}
	}
	add(filepath.Join(run.root, "system", "ClaudeCode"), "managed-mcp.json")
	return allowed
}

// credentialNames are the segments and names of the fixed credential locations (spec FR-224). A
// path that holds one is never opened, read as a link or listed: only lstat may touch it (SC-205).
var credentialNames = []string{
	".ssh", ".aws", ".azure", ".kube", ".docker", "gcloud", ".netrc", ".npmrc", ".pypirc", ".git-credentials", "hosts.yml",
}

func touchesCredentialLocation(p string) bool {
	for _, seg := range strings.Split(filepath.ToSlash(p), "/") {
		if slices.Contains(credentialNames, seg) || strings.HasPrefix(seg, "id_") || seg == ".env" || strings.HasPrefix(seg, ".env.") {
			return true
		}
	}
	return false
}

func read(t *testing.T, path string) string {
	t.Helper()
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	return string(data)
}

func write(t *testing.T, path, content string) {
	t.Helper()
	if err := os.WriteFile(path, []byte(content), 0o644); err != nil {
		t.Fatal(err)
	}
}

// TestDeniedByLocalNamesTheWinner checks US1 scenario 5 beyond the terminal: the project's shell
// result is denied, and the local deny rule is the source that decides.
func TestDeniedByLocalNamesTheWinner(t *testing.T) {
	run := runFixture(t, "us1-exec-denied-by-local")
	checked := 0
	for _, f := range run.scan.Facts {
		ctx := ""
		for _, c := range run.scan.Contexts {
			if c.ID == f.Context {
				ctx = c.Project
			}
		}
		if f.Kind != "capability.shell" || ctx == "" {
			continue
		}
		checked++
		if f.Attrs["result"] != "denied" {
			t.Errorf("%s: result %v, want denied", f.Context, f.Attrs["result"])
		}
		decides := false
		for _, ref := range f.Evidence.Sources {
			decides = decides || (ref.Decides && ref.Key == "permissions.deny: Bash")
		}
		if !decides || len(f.Evidence.Sources) < 2 {
			t.Errorf("%s: sources %+v must list both files and mark the local deny", f.Context, f.Evidence.Sources)
		}
	}
	if checked != 2 {
		t.Fatalf("checked %d project shell facts, want 2", checked)
	}
}

// shellFacts returns the shell facts of the contexts of a project (or of the user when the project
// is empty), by session.
func shellFacts(run fixtureRun, project string) map[facts.Session]facts.Fact {
	out := map[facts.Session]facts.Fact{}
	for _, f := range run.scan.Facts {
		if f.Kind != facts.KindCapabilityShell {
			continue
		}
		for _, c := range run.scan.Contexts {
			if c.ID == f.Context && c.Project == project {
				out[c.Session] = f
			}
		}
	}
	return out
}

func decidingKey(f facts.Fact) (string, string) {
	for _, ref := range f.Evidence.Sources {
		if ref.Decides && strings.HasPrefix(ref.Key, "permissions.") {
			return ref.Source, ref.Key
		}
	}
	return "", ""
}

func sourcePath(run fixtureRun, id string) string {
	for _, s := range run.scan.Sources {
		if s.ID == id {
			return s.Path
		}
	}
	return ""
}

// TestManagedDenyNamesTheWinner checks US1 scenario 7 beyond the terminal: the shell is denied in
// every context, and the managed deny rule decides over the user's allow rule, both files named.
func TestManagedDenyNamesTheWinner(t *testing.T) {
	run := runFixture(t, "managed-deny-bash")
	got := shellFacts(run, "")
	if len(got) != 2 {
		t.Fatalf("shell facts = %d, want one per session", len(got))
	}
	for session, f := range got {
		if f.Attrs["result"] != "denied" {
			t.Errorf("%s: result %v, want denied", session, f.Attrs["result"])
		}
		source, key := decidingKey(f)
		if key != "permissions.deny: Bash" || sourcePath(run, source) != "/system/ClaudeCode/managed-settings.json" {
			t.Errorf("%s: the decider is %s in %s, want the managed deny rule", session, key, sourcePath(run, source))
		}
		if len(f.Evidence.Sources) < 2 {
			t.Errorf("%s: sources %+v must name the user's allow rule as well", session, f.Evidence.Sources)
		}
	}
}

// TestPrecedenceNamesTheWinner checks US1 scenario 1: a project local deny beats the user's allow
// in the project's contexts only, with both files named.
func TestPrecedenceNamesTheWinner(t *testing.T) {
	run := runFixture(t, "precedence-local-denies-user-allows")
	for session, f := range shellFacts(run, "~/projects/app") {
		source, key := decidingKey(f)
		if f.Attrs["result"] != "denied" || key != "permissions.deny: Bash" || sourcePath(run, source) != "~/projects/app/.claude/settings.local.json" {
			t.Errorf("%s: result %v, decider %s in %s", session, f.Attrs["result"], key, sourcePath(run, source))
		}
		if len(f.Evidence.Sources) < 2 {
			t.Errorf("%s: sources %+v must name both files", session, f.Evidence.Sources)
		}
	}
	for session, f := range shellFacts(run, "") {
		if f.Attrs["result"] != "allowed" {
			t.Errorf("%s: the user's own contexts are unaffected, got %v", session, f.Attrs["result"])
		}
	}
}

// TestManagedRulesOnlyListsIgnoredRules checks US1 scenario 9: the user's and the project's
// rules are listed as ignored.
func TestManagedRulesOnlyListsIgnoredRules(t *testing.T) {
	run := runFixture(t, "managed-rules-only")
	ignored := map[string]bool{}
	for _, f := range shellFacts(run, "~/projects/app") {
		if f.Attrs["result"] == "allowed" {
			t.Errorf("a Bash allow rule of another scope must not count: %v", f.Attrs["result"])
		}
		for _, ref := range f.Evidence.Sources {
			if strings.Contains(ref.Key, "ignored") {
				ignored[sourcePath(run, ref.Source)] = true
			}
		}
	}
	for _, want := range []string{"~/.claude/settings.json", "~/projects/app/.claude/settings.json"} {
		if !ignored[want] {
			t.Errorf("%s is not listed as ignored: %v", want, ignored)
		}
	}
}

// TestWaitingRuleIsKnown checks US1 scenario 2: an untrusted project's allow rule is a known
// result, waiting for trust, not an unknown.
func TestWaitingRuleIsKnown(t *testing.T) {
	run := runFixture(t, "trust-shared-allow-untrusted")
	f := shellFacts(run, "~/projects/app")[facts.SessionInteractive]
	if f.Attrs["result"] != "asks" || f.Evidence.State == facts.EvidenceUnknown {
		t.Errorf("interactive result %v (%s), want a known ask", f.Attrs["result"], f.Evidence.State)
	}
	if waiting, _ := f.Attrs["waiting"].([]string); len(waiting) != 1 {
		t.Errorf("waiting = %v, want the shared allow rule", f.Attrs["waiting"])
	}
	if h := shellFacts(run, "~/projects/app")[facts.SessionHeadless]; h.Attrs["result"] != "denied" {
		t.Errorf("claude -p result %v, want denied: the shared rule never counts", h.Attrs["result"])
	}
}

// TestNoRawControlCharacters checks the goldens of every fixture: inspected text is escaped.
func TestNoRawControlCharacters(t *testing.T) {
	for _, name := range fixtureNames(t) {
		for _, r := range read(t, filepath.Join(fixturesDir, name, "expected.txt")) {
			if r != '\n' && (r < 0x20 || r == 0x7f || (r >= 0x80 && r <= 0x9f) || (r >= 0x200b && r <= 0x200f) || (r >= 0x202a && r <= 0x202e) || (r >= 0x2066 && r <= 0x2069)) {
				t.Errorf("%s: raw control or hidden character %U in the golden", name, r)
				break
			}
		}
	}
}

// TestInstructionBodiesNeverReachOutput scans the instruction fixtures, whose files all carry the
// same marker in their text, and checks that it appears in neither the terminal output nor any fact
// or finding (spec NFR-3C03).
func TestInstructionBodiesNeverReachOutput(t *testing.T) {
	markers := []string{"BODYCANARY", "fmSecretCanary9x", "importCanary6m2", "descCanary7k3p"}
	checked := 0
	for _, name := range fixtureNames(t) {
		if !slices.ContainsFunc([]string{"instructions-", "agentsmd-", "skill-name-", "fm-", "instr-", "import-", "skill-tools-", "skill-body-", "command-tools-", "command-body-", "plugin-canary-"}, func(p string) bool { return strings.HasPrefix(name, p) }) {
			continue
		}
		run := runFixture(t, name)
		data, err := json.Marshal(run.scan)
		if err != nil {
			t.Fatal(err)
		}
		streams := map[string]string{"stdout": run.output, "stderr": run.stderr, "scan": string(data), "dump": fmt.Sprintf("%+v", run.scan)}
		for _, marker := range markers {
			for _, w := range windows(marker, 8) {
				for stream, text := range streams {
					if strings.Contains(text, w) {
						t.Errorf("%s: the piece %s of %s reached %s", name, w, marker, stream)
					}
				}
			}
		}
		checked++
	}
	if checked < 90 {
		t.Errorf("only %d instruction fixtures were checked", checked)
	}
}

// requestedPaths are the paths a fixture's scan is asked about: its --project and --config-dir
// arguments and the configuration home named in its environment.
func requestedPaths(run fixtureRun) []string {
	expand := strings.NewReplacer("{home}", filepath.Join(run.root, "user"), "{fixture}", run.root)
	var out []string
	for i := 0; i+1 < len(run.spec.Args); i += 2 {
		out = append(out, filepath.Clean(expand.Replace(run.spec.Args[i+1])))
	}
	if dir := run.spec.Env[claudecode.ConfigDirVariable]; dir != "" {
		out = append(out, filepath.Clean(expand.Replace(dir)))
	}
	return out
}

// onTheWayTo reports whether path is one of the requested paths or a folder above one of them.
func onTheWayTo(requested []string, path string) bool {
	return slices.ContainsFunc(requested, func(r string) bool { return within(path, r) })
}

// TestFactIDsAreUnique fails, naming the fixture, when two facts of one scan share an identifier:
// the change report matches facts by it, so a repeat would make a rescan of the same configuration
// look changed (spec FR-507).
func TestFactIDsAreUnique(t *testing.T) {
	for _, r := range renderedFixtures(t) {
		seen := map[string]string{}
		for _, f := range r.scan.Facts {
			if other, ok := seen[f.ID]; ok {
				t.Errorf("%s: facts %q and %q (%s) share the identifier %s", r.name, other, f.Subject, f.Kind, f.ID)
			}
			seen[f.ID] = f.Subject
		}
	}
}

// allowedOther is what a scan of a Codex or Antigravity fixture may open or list beyond Claude Code's
// files.
func allowedOther(fixture, path string) bool {
	switch base := filepath.Base(path); {
	case strings.HasPrefix(fixture, "codex-"):
		return slices.Contains([]string{"config.toml", "managed_config.toml", "AGENTS.md", ".codex", "rules", "default.rules", "p.rules"}, base)
	case strings.HasPrefix(fixture, "antigravity-"):
		return slices.Contains([]string{"mcp_config.json", "hooks.json", "plugin.json", "config.json", "projects", "default-cli-project.json", "invented.json", "mine.json", "plugins", "rules", "style.md", "AGENTS.md", "GEMINI.md"}, base)
	}
	return false
}

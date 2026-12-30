package main

import (
	"crypto/sha1"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io/fs"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"go.yaml.in/yaml/v3"
)

const (
	appFixtures    = "../../testdata/fixtures"
	canaryManifest = "../../testdata/canaries.yaml"
)

// canaryKinds are the kinds of value FR-602 names; the manifest must cover exactly these.
var canaryKinds = []string{
	"settings-env", "permission-rule", "url-password", "header-argument", "state-file",
	"managed-env", "sandbox-list", "plugin-option", "front-matter", "instruction-body",
}

type canaryEntry struct {
	Fixture string `yaml:"fixture"`
	Kind    string `yaml:"kind"`
	Value   string `yaml:"value"`
}

type canaryManifestFile struct {
	Kinds    []string      `yaml:"kinds"`
	Canaries []canaryEntry `yaml:"canaries"`
}

func loadCanaries(t *testing.T) canaryManifestFile {
	t.Helper()
	data, err := os.ReadFile(canaryManifest)
	if err != nil {
		t.Fatal(err)
	}
	var m canaryManifestFile
	if err := yaml.Unmarshal(data, &m); err != nil {
		t.Fatalf("canaries.yaml: %v", err)
	}
	return m
}

// layFixture lays a fixture of testdata/fixtures into a harness: user/ becomes the home, system/
// the system configuration folder, and any other folder lands under the root, so {home} and
// {fixture} name the same places as in the app harness. It expands both in .json files, applies
// the mkdir and write modes, lays the launcher of the fixture's Claude Code version, sets the
// fixture's environment and returns its scan arguments.
func layFixture(t *testing.T, h *harness, name string) []string {
	t.Helper()
	return layFixtureFrom(t, h, filepath.Join(appFixtures, name))
}

// layFixtureFrom is layFixture for a fixture in any folder.
func layFixtureFrom(t *testing.T, h *harness, src string) []string {
	t.Helper()
	name := filepath.Base(src)
	root := h.d.root
	place := func(rel string) string {
		first, rest, _ := strings.Cut(filepath.ToSlash(rel), "/")
		switch first {
		case "user":
			return filepath.Join(h.home, filepath.FromSlash(rest))
		case "system":
			return filepath.Join(root, "Library", "Application Support", filepath.FromSlash(rest))
		}
		return filepath.Join(root, filepath.FromSlash(rel))
	}
	expand := strings.NewReplacer("{home}", h.home, "{fixture}", root).Replace
	err := filepath.WalkDir(src, func(p string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() {
			return err
		}
		rel, _ := filepath.Rel(src, p)
		if top := strings.Split(filepath.ToSlash(rel), "/")[0]; top == rel {
			return nil // scan.json, modes.json and the expectations stay with the fixture
		}
		data, err := os.ReadFile(p)
		if err != nil {
			return err
		}
		if strings.HasSuffix(p, ".json") {
			data = []byte(expand(string(data)))
		}
		dst := place(rel)
		if err := os.MkdirAll(filepath.Dir(dst), 0o755); err != nil {
			return err
		}
		return os.WriteFile(dst, data, 0o600)
	})
	if err != nil {
		t.Fatal(err)
	}
	var modes struct {
		Mkdir []string          `json:"mkdir"`
		Write map[string]string `json:"write"`
	}
	if data, err := os.ReadFile(filepath.Join(src, "modes.json")); err == nil {
		dec := json.NewDecoder(strings.NewReader(string(data)))
		dec.DisallowUnknownFields()
		if err := dec.Decode(&modes); err != nil {
			t.Fatalf("%s/modes.json: only mkdir and write are supported here: %v", name, err)
		}
	}
	for _, dir := range modes.Mkdir {
		if err := os.MkdirAll(place(dir), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	for rel, content := range modes.Write {
		if err := os.MkdirAll(filepath.Dir(place(rel)), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(place(rel), []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	var spec struct {
		Env     map[string]string `json:"env"`
		Args    []string          `json:"args"`
		Version string            `json:"claudeCodeVersion"`
	}
	data, err := os.ReadFile(filepath.Join(src, "scan.json"))
	if err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(data, &spec); err != nil {
		t.Fatal(err)
	}
	for k, v := range spec.Env {
		h.env[k] = expand(v)
	}
	if spec.Version != "" {
		versions := filepath.Join(h.home, ".local", "share", "claude", "versions")
		bin := filepath.Join(h.home, ".local", "bin")
		for _, dir := range []string{versions, bin} {
			if err := os.MkdirAll(dir, 0o755); err != nil {
				t.Fatal(err)
			}
		}
		if err := os.WriteFile(filepath.Join(versions, spec.Version), []byte("binary"), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink(filepath.Join("..", "share", "claude", "versions", spec.Version), filepath.Join(bin, "claude")); err != nil {
			t.Fatal(err)
		}
		h.env["PATH"] = bin
	}
	args := make([]string, len(spec.Args))
	for i, a := range spec.Args {
		args[i] = expand(a)
	}
	return args
}

// canaryRun is everything one canary fixture's runs produced: each surface by name, the state
// directory files included, and the exit status of every run.
type canaryRun struct {
	fixture string
	root    string
	// out is the folder the report files were written to.
	out      string
	surfaces map[string][]byte
	exits    map[string]int
}

// runCanaryFixture drives one fixture through every surface of FR-602 with one tracked state
// directory: a scan with both files and --debug, a scan to standard output, a second scan after a
// non-secret setting changed, and diff in its three forms; then it reads every state file.
func runCanaryFixture(t *testing.T, name string) canaryRun {
	t.Helper()
	h := newHarness(t)
	h.tracking = true
	scope := layFixture(t, h, name)
	out := t.TempDir()
	run := canaryRun{fixture: name, root: h.d.root, out: out, surfaces: map[string][]byte{}, exits: map[string]int{}}
	day := 1
	step := func(label string, files map[string]string, args ...string) {
		at := time.Date(2026, 11, day, 9, 0, 0, 0, time.UTC)
		h.d.now = func() time.Time { return at }
		day++
		code, stdout, stderr := h.run(append(args, scope...)...)
		run.exits[label] = code
		run.surfaces[label+".stdout"] = []byte(stdout)
		run.surfaces[label+".stderr"] = []byte(stderr)
		for kind, path := range files {
			data, err := os.ReadFile(path)
			if err != nil {
				t.Fatalf("%s: %s was not written: %v", label, kind, err)
			}
			run.surfaces[label+"."+kind] = data
		}
	}
	files := func(label string) (map[string]string, string, string) {
		j, x := filepath.Join(out, label+".json"), filepath.Join(out, label+".html")
		return map[string]string{"json": j, "html": x}, j, x
	}
	f1, j1, x1 := files("scan1")
	step("scan1", f1, "scan", "--json", j1, "--html", x1, "--debug")
	step("scan2", nil, "scan", "--json", "-", "--no-snapshot")
	changeSetting(t, h)
	f3, j3, x3 := files("scan3")
	step("scan3", f3, "scan", "--json", j3, "--html", x3, "--debug")
	step("diff1", nil, "diff", "--debug")
	step("diff2", nil, "diff", "--json", "-")
	f4, j4, x4 := files("diff3")
	step("diff3", f4, "diff", "--json", j4, "--html", x4)

	state := filepath.Join(h.home, "Library", "Application Support", "abri")
	err := filepath.WalkDir(state, func(p string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() {
			return err
		}
		data, err := os.ReadFile(p)
		if err != nil {
			return err
		}
		rel, _ := filepath.Rel(state, p)
		run.surfaces["state:"+filepath.ToSlash(rel)] = data
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	return run
}

// changeSetting adds one allow rule with no secret in it to the user's settings, so the second
// scan has a change report.
func changeSetting(t *testing.T, h *harness) {
	t.Helper()
	path := filepath.Join(h.home, ".claude", "settings.json")
	settings := map[string]any{}
	if data, err := os.ReadFile(path); err == nil {
		if err := json.Unmarshal(data, &settings); err != nil {
			t.Fatal(err)
		}
	}
	perms, _ := settings["permissions"].(map[string]any)
	if perms == nil {
		perms = map[string]any{}
	}
	allow, _ := perms["allow"].([]any)
	perms["allow"] = append(allow, "WebFetch(domain:docs.example.invalid)")
	settings["permissions"] = perms
	data, err := json.Marshal(settings)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, data, 0o600); err != nil {
		t.Fatal(err)
	}
}

// digestForms are the forms a leak of data could take besides the data itself: its SHA-1 and
// SHA-256 in hex, and its base64 in the standard and URL alphabets.
func digestForms(data []byte) []string {
	s1, s256 := sha1.Sum(data), sha256.Sum256(data)
	return []string{
		hex.EncodeToString(s1[:]), hex.EncodeToString(s256[:]),
		base64.StdEncoding.EncodeToString(data), base64.URLEncoding.EncodeToString(data),
		base64.RawStdEncoding.EncodeToString(data), base64.RawURLEncoding.EncodeToString(data),
	}
}

// canaryForms are the value, every 8-character substring of it and its digest forms.
func canaryForms(v string) []string {
	forms := []string{v}
	for i := 0; i+8 <= len(v); i++ {
		forms = append(forms, v[i:i+8])
	}
	return append(forms, digestForms([]byte(v))...)
}

// plantedFile is the file of a fixture that holds a value, with its path relative to the home.
func plantedFile(t *testing.T, fixture, value string) (string, []byte) {
	t.Helper()
	var rel string
	var content []byte
	err := filepath.WalkDir(filepath.Join(appFixtures, fixture, "user"), func(p string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() {
			return err
		}
		data, err := os.ReadFile(p)
		if err == nil && strings.Contains(string(data), value) {
			rel, _ = filepath.Rel(filepath.Join(appFixtures, fixture, "user"), p)
			content = data
		}
		return err
	})
	if err != nil || content == nil {
		t.Fatalf("%s: no file holds an instruction body canary: %v", fixture, err)
	}
	return filepath.ToSlash(rel), content
}

// withoutIdentity blanks, in a parsed copy of a snapshot, the content identity of the facts whose
// path is the planted file: the one place a digest of the whole file may appear (ADR 0018).
func withoutIdentity(data []byte, rel string) []byte {
	var doc map[string]any
	if json.Unmarshal(data, &doc) != nil {
		return data
	}
	scan, _ := doc["scan"].(map[string]any)
	ids, _ := doc["identities"].(map[string]any)
	factsList, _ := scan["facts"].([]any)
	for _, f := range factsList {
		fact, _ := f.(map[string]any)
		attrs, _ := fact["attrs"].(map[string]any)
		path, _ := attrs["path"].(string)
		id, _ := fact["id"].(string)
		if path != "" && strings.HasSuffix(path, "/"+rel) {
			if identity, ok := ids[id].(map[string]any); ok {
				identity["contentHash"] = ""
			}
		}
	}
	out, err := json.Marshal(doc)
	if err != nil {
		return data
	}
	return out
}

// leaks searches every surface of a run for every form of every canary planted in its fixture and
// returns one line per leak, naming the surface, the canary and the form in %q form only.
func leaks(t *testing.T, run canaryRun, planted []canaryEntry) []string {
	t.Helper()
	var found []string
	names := namesOf(run)
	type fileForms struct {
		rel   string
		forms []string
	}
	var bodies []fileForms
	for _, c := range planted {
		if c.Kind == "instruction-body" {
			rel, content := plantedFile(t, run.fixture, c.Value)
			bodies = append(bodies, fileForms{rel, digestForms(content)})
		}
	}
	for _, name := range names {
		data := run.surfaces[name]
		for _, c := range planted {
			for _, form := range canaryForms(c.Value) {
				if strings.Contains(string(data), form) {
					found = append(found, fmt.Sprintf("%s holds %q of canary %q", name, form, c.Value))
				}
			}
		}
		for _, b := range bodies {
			text := data
			if strings.HasPrefix(name, "state:") && strings.HasSuffix(name, ".json") {
				text = withoutIdentity(data, b.rel)
			}
			for _, form := range b.forms {
				if strings.Contains(string(text), form) {
					found = append(found, fmt.Sprintf("%s holds %q, a form of the whole file %q", name, form, b.rel))
				}
			}
		}
	}
	return found
}

// canaryEvidence is what each fixture's first JSON report must still hold, so a scan that dropped
// the facts around the canaries would not pass the leak check.
var canaryEvidence = map[string][]string{
	"canary-settings-env":     {`"credential.literal"`},
	"canary-state-file":       {"workspace trust: trusted"},
	"canary-managed-env":      {"managed-settings.json"},
	"canary-sandbox":          {"plain.example", "host.example", "~/plain-folder"},
	"canary-3a-config":        {`"extension.hook"`, `"credential.literal"`},
	"canary-3a-state":         {`"extension.mcp-server"`},
	"canary-3a-project":       {`"extension.mcp-server"`},
	"canary-3a-managed":       {`"extension.mcp-server"`, "allowedMcpServers", "deniedMcpServers", "allowedHttpHookUrls"},
	"canary-plugin-options":   {`"credential.literal"`, "pluginConfigs.tool@market.options.api_token"},
	"canary-front-matter":     {`"extension.mcp-server"`, `"extension.hook"`},
	"canary-instruction-body": {`"instruction.file"`, "CLAUDE.md", "style.md"},
}

// produceCanaries runs every canary fixture of the manifest, uncached.
func produceCanaries(t *testing.T, m canaryManifestFile) []canaryRun {
	t.Helper()
	var fixtures []string
	for _, c := range m.Canaries {
		if !slices.Contains(fixtures, c.Fixture) {
			fixtures = append(fixtures, c.Fixture)
		}
	}
	runs := make([]canaryRun, len(fixtures))
	forEachParallel(t, len(fixtures), func(t *testing.T, i int) { runs[i] = runCanaryFixture(t, fixtures[i]) })
	return runs
}

var (
	canaryOnce sync.Once
	canaryRuns []canaryRun
)

// cachedCanaries is produceCanaries run once per test binary, shared by the canary suite and the
// schema ledger, which both only read the outputs.
func cachedCanaries(t *testing.T) []canaryRun {
	t.Helper()
	canaryOnce.Do(func() { canaryRuns = produceCanaries(t, loadCanaries(t)) })
	return canaryRuns
}

// TestSC003Canaries (spec FR-602, SC-602): no canary, no 8-character piece of one and no digest
// form of one reaches any output, report file, error stream or state file.
func TestSC003Canaries(t *testing.T) {
	m := loadCanaries(t)
	t.Run("manifest", func(t *testing.T) {
		kinds := map[string]bool{}
		seen := map[string]bool{}
		for _, c := range m.Canaries {
			kinds[c.Kind] = true
			if seen[c.Value] {
				t.Errorf("canary %q is listed twice", c.Value)
			}
			seen[c.Value] = true
			if !slices.Contains(canaryKinds, c.Kind) {
				t.Errorf("canary %q has the kind %q, which FR-602 does not name", c.Value, c.Kind)
			}
			if _, err := os.Stat(filepath.Join(appFixtures, c.Fixture)); err != nil {
				t.Errorf("canary %q names the missing fixture %s", c.Value, c.Fixture)
			}
		}
		for _, k := range canaryKinds {
			if !kinds[k] {
				t.Errorf("no canary of the kind %s", k)
			}
		}
		if !slices.Equal(m.Kinds, canaryKinds) {
			t.Errorf("the manifest lists the kinds %v, want %v", m.Kinds, canaryKinds)
		}
		for i, a := range m.Canaries {
			for _, b := range m.Canaries[i+1:] {
				if strings.Contains(a.Value, b.Value) || strings.Contains(b.Value, a.Value) {
					t.Errorf("canaries %q and %q overlap", a.Value, b.Value)
				}
			}
		}
	})

	// The runs are shared with the schema ledger; the determinism test runs the producer itself.
	runs := cachedCanaries(t)
	for _, run := range runs {
		t.Run(run.fixture, func(t *testing.T) {
			var planted []canaryEntry
			for _, c := range m.Canaries {
				if c.Fixture == run.fixture {
					planted = append(planted, c)
				}
			}
			for label, code := range run.exits {
				if code == exitFailed || code == exitUsage {
					t.Errorf("%s exited %d", label, code)
				}
			}
			for _, leak := range leaks(t, run, planted) {
				t.Error(leak)
			}
			reported := string(run.surfaces["scan1.json"]) + string(run.surfaces["scan1.stdout"])
			for _, want := range canaryEvidence[run.fixture] {
				if !strings.Contains(reported, want) {
					t.Errorf("the first report lost %q beside the canaries", want)
				}
			}
			if !strings.Contains(string(run.surfaces["scan3.json"]), `"comparable": "yes"`) || !strings.Contains(string(run.surfaces["diff2.stdout"]), `"comparable": "yes"`) {
				t.Error("the second scan or diff did not compare two snapshots, so the change report was not searched")
			}
			if !slices.ContainsFunc(namesOf(run), func(n string) bool { return strings.HasPrefix(n, "state:snapshots/") }) {
				t.Error("no snapshot was saved, so the state directory was not searched")
			}
		})
	}

	// The search must report a canary put into each kind of surface (SC-602 "a planted canary
	// fails").
	t.Run("planted", func(t *testing.T) {
		if len(runs) == 0 {
			t.Fatal("no run to plant into")
		}
		run := runs[0]
		var planted []canaryEntry
		for _, c := range m.Canaries {
			if c.Fixture == run.fixture {
				planted = append(planted, c)
			}
		}
		var snapshot string
		for _, n := range namesOf(run) {
			if strings.HasPrefix(n, "state:snapshots/") {
				snapshot = n
			}
		}
		for _, surface := range []string{"scan1.stdout", "scan1.stderr", "scan1.json", "scan1.html", snapshot} {
			t.Run(surface, func(t *testing.T) {
				copied := canaryRun{fixture: run.fixture, surfaces: map[string][]byte{}}
				for k, v := range run.surfaces {
					copied.surfaces[k] = slices.Clone(v)
				}
				copied.surfaces[surface] = append(copied.surfaces[surface], []byte(planted[0].Value[2:10])...)
				found := leaks(t, copied, planted)
				if !slices.ContainsFunc(found, func(l string) bool { return strings.HasPrefix(l, surface+" ") }) {
					t.Errorf("a canary piece put into %s was not reported", surface)
				}
			})
		}
	})
}

// namesOf lists a run's surfaces in name order.
func namesOf(run canaryRun) []string { return slices.Sorted(maps.Keys(run.surfaces)) }

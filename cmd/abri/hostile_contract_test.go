package main

import (
	"bytes"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"
	"unicode/utf8"

	"go.yaml.in/yaml/v3"

	"github.com/volodymyrdovhan/abri/internal/report"
)

const (
	hostileManifest = "../../testdata/hostile/cells.yaml"
	hostileBase     = "../../testdata/hostile/base"
	// hostileLimit is one byte over the largest file Abri reads (16 MiB, epic NFR-004).
	hostileLimit = 16<<20 + 1
	// hostileDepth is far deeper than any parser Abri uses accepts.
	hostileDepth = 20000
	// outsideSentinel is the content of the file a link-out cell points at, outside the root.
	outsideSentinel = "outsideSentinel4kQ9vZ"
	plantToken      = "plantTokenHostile7m3"
)

// hostileValues are the values the string classes plant. They are written as escapes, so this
// file holds no raw hidden character.
var hostileValues = map[string]string{
	"terminal-control": "a\x1b[2J\x1b]0;title\x07b",
	"bidi-invisible":   "a\u202eb\u200bc\u2066d",
	"markup":           `<script>alert(1)</script><b onmouseover="x">&amp;`,
	"dot-dot-name":     "../../../outside",
	"invalid-utf8":     "bad\xff\xfeend",
}

type hostileCell struct {
	Class   string `yaml:"class"`
	Input   string `yaml:"input"`
	Applies bool   `yaml:"applies,omitempty"`
	Reason  string `yaml:"reason,omitempty"`
	Field   string `yaml:"field,omitempty"`
	Outcome string `yaml:"outcome,omitempty"`
	Exit    *int   `yaml:"exit,omitempty"`
}

func (c hostileCell) id() string { return c.Class + "/" + c.Input }

type hostileManifestFile struct {
	Classes []string      `yaml:"classes"`
	Inputs  []string      `yaml:"inputs"`
	Cells   []hostileCell `yaml:"cells"`
}

func loadHostile(t *testing.T) hostileManifestFile {
	t.Helper()
	data, err := os.ReadFile(hostileManifest)
	if err != nil {
		t.Fatal(err)
	}
	var m hostileManifestFile
	if err := yaml.Unmarshal(data, &m); err != nil {
		t.Fatalf("cells.yaml: %v", err)
	}
	return m
}

// hostileRun is what one cell's scan produced.
type hostileRun struct {
	cell     hostileCell
	code     int
	surfaces map[string][]byte
	results  []string
	accesses []string
	root     string
	outside  string
	out      string
	// snapshots are the snapshots a snapshot-store cell's second scan saved.
	snapshots [][]byte
}

// runHostileCell lays the cell's base, plants its value (or none, for the base run) and runs
// `scan --json PATH --html PATH` with the access recorder. A snapshot-store cell scans once to
// save a snapshot, plants into it, and scans again.
func runHostileCell(t *testing.T, cell hostileCell, plant bool) hostileRun {
	t.Helper()
	h := newHarness(t)
	scope := layFixtureFrom(t, h, filepath.Join(hostileBase, cell.Input))
	run := hostileRun{cell: cell, root: h.d.root, outside: t.TempDir(), surfaces: map[string][]byte{}}
	out := t.TempDir()
	run.out = out
	jsonPath, htmlPath := filepath.Join(out, "r.json"), filepath.Join(out, "r.html")
	file, field, _ := strings.Cut(cell.Field, "#")
	if cell.Input == "snapshot-store" {
		h.tracking = true
		h.d.now = func() time.Time { return time.Date(2026, 11, 1, 9, 0, 0, 0, time.UTC) }
		if code, _, stderr := h.run(append([]string{"scan"}, scope...)...); code != exitOK {
			t.Fatalf("first scan: exit %d, %q", code, stderr)
		}
		matches, err := filepath.Glob(filepath.Join(h.home, "Library", "Application Support", "abri", "snapshots", "*", "snapshot-*.json"))
		if err != nil || len(matches) != 1 {
			t.Fatalf("one snapshot expected, found %v (%v)", matches, err)
		}
		file = matches[0]
		h.d.now = func() time.Time { return time.Date(2026, 11, 2, 9, 0, 0, 0, time.UTC) }
	} else {
		file = placeOf(h, file)
	}
	if plant {
		plantCell(t, cell, file, field, h.d.root, run.outside)
	}
	var seen recorder
	h.d.wrapObserve = seen.wrap
	code, stdout, stderr := h.run(append([]string{"scan", "--json", jsonPath, "--html", htmlPath}, scope...)...)
	run.code, run.accesses = code, seen.paths
	run.surfaces["stdout"], run.surfaces["stderr"] = []byte(stdout), []byte(stderr)
	for name, path := range map[string]string{"json": jsonPath, "html": htmlPath} {
		if data, err := os.ReadFile(path); err == nil {
			run.surfaces[name] = data
		}
	}
	run.results = resultsOfReport(run.surfaces["json"])
	if cell.Input == "snapshot-store" {
		run.snapshots = stateSnapshots(t, h, file)
		if len(run.snapshots) > 0 {
			run.snapshots = run.snapshots[len(run.snapshots)-1:]
		}
	}
	return run
}

// placeOf maps a base-relative path to where layFixtureFrom put it.
func placeOf(h *harness, rel string) string {
	first, rest, _ := strings.Cut(rel, "/")
	switch first {
	case "user":
		return filepath.Join(h.home, filepath.FromSlash(rest))
	case "system":
		return filepath.Join(h.d.root, "Library", "Application Support", filepath.FromSlash(rest))
	}
	return filepath.Join(h.d.root, filepath.FromSlash(rel))
}

// resultsOfReport lists a report's rule results and, when the change report is not comparable, its
// reason, as "finding: RULE", "unknown: REASON" and "changes: REASON".
func resultsOfReport(data []byte) []string {
	var doc struct {
		Findings []struct {
			Rule struct {
				ID string `json:"id"`
			} `json:"rule"`
			Context string `json:"context"`
			Outcome string `json:"outcome"`
			Reason  string `json:"reason"`
		} `json:"findings"`
		Changes struct {
			Comparable string `json:"comparable"`
			Reason     string `json:"reason"`
		} `json:"changes"`
	}
	if json.Unmarshal(data, &doc) != nil {
		return []string{"report: unreadable"}
	}
	var out []string
	for _, f := range doc.Findings {
		if f.Outcome == "finding" {
			out = append(out, "finding: "+f.Rule.ID)
		} else {
			out = append(out, "unknown: "+f.Reason)
		}
	}
	if doc.Changes.Comparable == "no" {
		out = append(out, "changes: "+doc.Changes.Reason)
	}
	slices.Sort(out)
	return slices.Compact(out)
}

// outcomeOf is what a cell added to its base run: the first new finding, else the first new unknown
// or change-report reason, else "escaped".
func outcomeOf(base, cell hostileRun) string {
	var added []string
	for _, r := range cell.results {
		if !slices.Contains(base.results, r) {
			added = append(added, r)
		}
	}
	for _, prefix := range []string{"finding: ", "unknown: ", "changes: ", "report: "} {
		for _, a := range added {
			if strings.HasPrefix(a, prefix) {
				return a
			}
		}
	}
	return "escaped"
}

// plantCell puts the cell's hostile value into the laid file.
func plantCell(t *testing.T, cell hostileCell, file, field, root, outside string) {
	t.Helper()
	write := func(data []byte) {
		if err := os.WriteFile(file, data, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	markdown := strings.HasSuffix(file, ".md")
	switch cell.Class {
	case "link-out":
		target := filepath.Join(outside, "target")
		if err := os.WriteFile(target, []byte(outsideSentinel), 0o600); err != nil {
			t.Fatal(err)
		}
		replaceWithLink(t, file, target)
	case "link-loop":
		replaceWithLink(t, file, file+".loop")
		if err := os.Symlink(file, file+".loop"); err != nil {
			t.Fatal(err)
		}
	case "oversized":
		if err := os.Truncate(file, hostileLimit); err != nil {
			t.Fatal(err)
		}
	case "deep-nesting":
		deep := strings.Repeat("[", hostileDepth) + strings.Repeat("]", hostileDepth)
		switch {
		case cell.Input == "instruction-file":
			// A chain of imports twelve files long; Claude Code follows four hops.
			dir := filepath.Dir(file)
			for i := 1; i <= 12; i++ {
				next := fmt.Sprintf("@n%d.md\n", i+1)
				if err := os.WriteFile(filepath.Join(dir, fmt.Sprintf("n%d.md", i)), []byte(next), 0o600); err != nil {
					t.Fatal(err)
				}
			}
			appendTo(t, file, "\n@n1.md\n")
		case markdown:
			write(replaceFrontMatter(t, file, "description", deep, false))
		default:
			write([]byte(`{"a": ` + deep + `}`))
		}
	case "malformed":
		if markdown {
			write([]byte("---\nname: [unclosed\ndescription: \"open\n---\n# body\n"))
		} else {
			write([]byte(`{"permissions": {"allow": [`))
		}
	default:
		value := hostileValues[cell.Class]
		switch {
		case field == "body":
			appendTo(t, file, "\n"+value+"\n")
		case field == "body-import":
			appendTo(t, file, "\n@"+value+"/secret.md\n")
		case strings.HasPrefix(field, "frontmatter."):
			write(replaceFrontMatter(t, file, strings.TrimPrefix(field, "frontmatter."), value, true))
		default:
			write(plantJSON(t, file, strings.ReplaceAll(field, "{fixture}", root), value))
		}
	}
}

func replaceWithLink(t *testing.T, file, target string) {
	t.Helper()
	if err := os.Remove(file); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(target, file); err != nil {
		t.Fatal(err)
	}
}

func appendTo(t *testing.T, file, text string) {
	t.Helper()
	data, err := os.ReadFile(file)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(file, append(data, text...), 0o600); err != nil {
		t.Fatal(err)
	}
}

// replaceFrontMatter sets one front matter key. A quoted value is written as a YAML double-quoted
// scalar with every hidden character as an escape; invalid UTF-8 stays raw.
func replaceFrontMatter(t *testing.T, file, key, value string, quoted bool) []byte {
	t.Helper()
	data, err := os.ReadFile(file)
	if err != nil {
		t.Fatal(err)
	}
	if quoted {
		var b strings.Builder
		b.WriteByte('"')
		for i := 0; i < len(value); {
			r, size := utf8.DecodeRuneInString(value[i:])
			switch {
			case r == utf8.RuneError && size == 1:
				b.WriteByte(value[i])
			case r == '"' || r == '\\':
				b.WriteByte('\\')
				b.WriteRune(r)
			case report.Escape(string(r)) != string(r):
				fmt.Fprintf(&b, `\u%04x`, r)
			default:
				b.WriteRune(r)
			}
			i += size
		}
		b.WriteByte('"')
		value = b.String()
	}
	lines := strings.Split(string(data), "\n")
	for i, l := range lines {
		if strings.HasPrefix(l, key+":") {
			lines[i] = key + ": " + value
			return []byte(strings.Join(lines, "\n"))
		}
	}
	t.Fatalf("%s has no front matter key %s", file, key)
	return nil
}

// plantJSON sets the value at a path such as `a.b[0].c` (or renames the key at `key:a.b`) and writes
// the value's bytes in place of a token, so invalid UTF-8 reaches the file raw.
func plantJSON(t *testing.T, file, field, value string) []byte {
	t.Helper()
	data, err := os.ReadFile(file)
	if err != nil {
		t.Fatal(err)
	}
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.UseNumber()
	var doc any
	if err := dec.Decode(&doc); err != nil {
		t.Fatalf("%s: %v", file, err)
	}
	rename := strings.HasPrefix(field, "key:")
	field = strings.TrimPrefix(field, "key:")
	type step struct {
		key   string
		index int
	}
	var steps []step
	for _, part := range strings.Split(field, ".") {
		key, rest, _ := strings.Cut(part, "[")
		steps = append(steps, step{key: key, index: -1})
		for rest != "" {
			n, tail, _ := strings.Cut(rest, "]")
			i, err := strconv.Atoi(n)
			if err != nil {
				t.Fatalf("bad field %q", field)
			}
			steps = append(steps, step{index: i})
			rest = strings.TrimPrefix(tail, "[")
		}
	}
	var set func(node any, steps []step) any
	set = func(node any, steps []step) any {
		s := steps[0]
		if s.index >= 0 {
			list, _ := node.([]any)
			if len(steps) == 1 {
				list[s.index] = plantToken
			} else {
				list[s.index] = set(list[s.index], steps[1:])
			}
			return list
		}
		obj, _ := node.(map[string]any)
		if obj == nil {
			obj = map[string]any{}
		}
		switch {
		case len(steps) > 1:
			obj[s.key] = set(obj[s.key], steps[1:])
		case rename:
			obj[plantToken] = obj[s.key]
			delete(obj, s.key)
		case obj[s.key] == nil:
			obj[s.key] = []any{plantToken} // a list the base does not set yet
		default:
			obj[s.key] = plantToken
		}
		return obj
	}
	doc = set(doc, steps)
	out, err := json.MarshalIndent(doc, "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	encoded := []byte(`"` + value + `"`)
	if utf8.ValidString(value) {
		if encoded, err = json.Marshal(value); err != nil {
			t.Fatal(err)
		}
	}
	if !bytes.Contains(out, []byte(`"`+plantToken+`"`)) {
		t.Fatalf("%s: field %q was not planted", file, field)
	}
	return bytes.ReplaceAll(out, []byte(`"`+plantToken+`"`), encoded)
}

// hiddenIn names the first raw hidden character or invalid UTF-8 byte in an output, or "". A line
// feed is allowed in the text outputs.
func hiddenIn(data []byte) string {
	for i := 0; i < len(data); {
		r, size := utf8.DecodeRune(data[i:])
		switch {
		case r == utf8.RuneError && size == 1:
			return fmt.Sprintf("invalid UTF-8 byte %#x at %d", data[i], i)
		case r != '\n' && r != '\\' && report.Escape(string(r)) != string(r):
			return fmt.Sprintf("%U at %d", r, i)
		}
		i += size
	}
	return ""
}

// checkHostile is every assertion on a cell's run but the outcome: the exit status, no hidden
// character or invalid UTF-8 in any output, raw markup nowhere in the HTML, nothing from outside the
// root, and every access inside the root.
func checkHostile(run hostileRun) []string {
	var problems []string
	if run.cell.Exit != nil && run.code != *run.cell.Exit {
		problems = append(problems, fmt.Sprintf("exit %d, want %d", run.code, *run.cell.Exit))
	}
	if run.code == exitUsage {
		problems = append(problems, "exit 2: the scan was not run")
	}
	for _, name := range []string{"stdout", "stderr", "json", "html"} {
		if where := hiddenIn(run.surfaces[name]); where != "" {
			problems = append(problems, fmt.Sprintf("%s holds %s", name, where))
		}
		if bytes.Contains(run.surfaces[name], []byte(outsideSentinel)) {
			problems = append(problems, name+" holds the content of a file outside the root")
		}
	}
	if bytes.Contains(run.surfaces["html"], []byte("<script>alert")) {
		problems = append(problems, "the HTML report holds raw markup")
	}
	for _, p := range run.accesses {
		// Resolving the root checks each folder above it, by metadata only.
		ancestor := p == string(filepath.Separator) || strings.HasPrefix(run.root, p+string(filepath.Separator))
		if !ancestor && p != run.root && !strings.HasPrefix(p, run.root+string(filepath.Separator)) {
			problems = append(problems, fmt.Sprintf("access outside the root: %q", p))
		}
	}
	return problems
}

// produceHostile runs every applicable cell and the base run of each input, uncached.
func produceHostile(t *testing.T, m hostileManifestFile) (map[string]hostileRun, map[string]hostileRun) {
	t.Helper()
	var cells []hostileCell
	for _, c := range m.Cells {
		if c.Applies {
			cells = append(cells, c)
		}
	}
	baseRuns := make([]hostileRun, len(m.Inputs))
	cellRuns := make([]hostileRun, len(cells))
	// One pool for both lists, so the slow cells do not wait for the bases.
	forEachParallel(t, len(m.Inputs)+len(cells), func(t *testing.T, i int) {
		if i < len(m.Inputs) {
			baseRuns[i] = runHostileCell(t, hostileCell{Input: m.Inputs[i], Field: "snapshot"}, false)
			return
		}
		cellRuns[i-len(m.Inputs)] = runHostileCell(t, cells[i-len(m.Inputs)], true)
	})
	bases, byID := map[string]hostileRun{}, map[string]hostileRun{}
	for i, input := range m.Inputs {
		bases[input] = baseRuns[i]
	}
	for i, c := range cells {
		byID[c.id()] = cellRuns[i]
	}
	return bases, byID
}

var (
	hostileOnce                sync.Once
	hostileBases, hostileCells map[string]hostileRun
)

// cachedHostile is produceHostile run once per test binary, shared by the hostile suite and the
// schema ledger, which both only read the outputs.
func cachedHostile(t *testing.T) (map[string]hostileRun, map[string]hostileRun) {
	t.Helper()
	hostileOnce.Do(func() { hostileBases, hostileCells = produceHostile(t, loadHostile(t)) })
	return hostileBases, hostileCells
}

// TestSC004Hostile (spec FR-603, SC-603): every hostile class in every input leaves the scan
// running, the outputs free of raw control and direction characters, every access inside the
// tree, and gives the outcome the matrix states.
func TestSC004Hostile(t *testing.T) {
	m := loadHostile(t)
	t.Run("matrix", func(t *testing.T) {
		seen := map[string]bool{}
		for _, c := range m.Cells {
			if seen[c.id()] {
				t.Errorf("cell %s is listed twice", c.id())
			}
			seen[c.id()] = true
			if !slices.Contains(m.Classes, c.Class) || !slices.Contains(m.Inputs, c.Input) {
				t.Errorf("cell %s names an unknown class or input", c.id())
			}
			if !c.Applies && c.Reason == "" {
				t.Errorf("cell %s neither applies nor gives a reason", c.id())
			}
			if c.Applies && c.Field == "" {
				t.Errorf("cell %s applies but names no field", c.id())
			}
		}
		if len(m.Classes) != 10 || len(m.Inputs) != 11 || len(seen) != 110 || len(m.Cells) != 110 {
			t.Errorf("%d classes, %d inputs, %d cells, want the 10 by 11 product", len(m.Classes), len(m.Inputs), len(m.Cells))
		}
	})

	// The runs are shared with the schema ledger; the determinism test runs the producer itself.
	bases, cells := cachedHostile(t)
	update := os.Getenv("ABRI_UPDATE_GOLDENS") == "1"
	for i, c := range m.Cells {
		if !c.Applies {
			continue
		}
		run := cells[c.id()]
		got := outcomeOf(bases[c.Input], run)
		if update {
			code := run.code
			m.Cells[i].Outcome, m.Cells[i].Exit = got, &code
			run.cell = m.Cells[i]
		}
		t.Run(c.id(), func(t *testing.T) {
			for _, p := range checkHostile(run) {
				t.Error(p)
			}
			if !update && got != c.Outcome {
				t.Errorf("outcome %q, want %q", got, c.Outcome)
			}
		})
	}
	if update {
		data, err := yaml.Marshal(m)
		if err != nil {
			t.Fatal(err)
		}
		header, err := os.ReadFile(hostileManifest)
		if err != nil {
			t.Fatal(err)
		}
		head, _, _ := strings.Cut(string(header), "classes:")
		if err := os.WriteFile(hostileManifest, []byte(head+string(data)), 0o600); err != nil {
			t.Fatal(err)
		}
	}

	// The checks must fail on a raw control character in a report (SC-603).
	t.Run("planted", func(t *testing.T) {
		for _, run := range cells {
			copied := run
			copied.surfaces = map[string][]byte{"json": append(slices.Clone(run.surfaces["json"]), 0x1b)}
			if len(checkHostile(copied)) == 0 {
				t.Error("a raw escape character in the JSON report passed the checks")
			}
			return
		}
	})
}

// hostileText is hostile inspected text built at run time, so this file holds no raw hidden
// character: a terminal escape, a direction override and markup.
func hostileText(prefix string) string {
	return prefix + "\x1b[31m" + string(rune(0x202e)) + "<b>x</b>"
}

// outputsClean says what a set of outputs must not hold: a raw hidden character, invalid UTF-8, raw
// markup from a hostile value in a page (a terminal shows markup as text), or any of the canaries.
func outputsClean(t *testing.T, outputs map[string]string, canaries ...string) {
	t.Helper()
	for name, out := range outputs {
		if where := hiddenIn([]byte(out)); where != "" {
			t.Errorf("%s holds %s", name, where)
		}
		if strings.HasSuffix(name, "html") && strings.Contains(out, "<b>x</b>") {
			t.Errorf("%s holds raw markup from an inspected value", name)
		}
		for _, c := range canaries {
			if strings.Contains(out, c) {
				t.Errorf("%s holds %q", name, c)
			}
		}
	}
}

// TestSC004HostileItems (spec SC-611, FR-617): hostile names, events and matchers in a live scan give
// an escaped label, detail and source in the terminal, the HTML and the JSON; and text planted in
// the items of a saved snapshot reaches `scan` and `diff` only as an escaped label, never its detail
// or sources.
func TestSC004HostileItems(t *testing.T) {
	t.Run("a live scan", func(t *testing.T) {
		h := newHarness(t)
		scope := layFixtureFrom(t, h, filepath.Join(hostileBase, "mcp-file"))
		project := filepath.Join(h.d.root, "projects", "p")
		write := func(rel string, v any) {
			data, err := json.Marshal(v)
			if err != nil {
				t.Fatal(err)
			}
			path := filepath.Join(project, rel)
			if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(path, data, 0o600); err != nil {
				t.Fatal(err)
			}
		}
		write(".mcp.json", map[string]any{"mcpServers": map[string]any{
			hostileText("srv"): map[string]any{"type": "http", "url": "http://api.example.invalid/mcp"},
		}})
		write(".claude/settings.json", map[string]any{"hooks": map[string]any{
			hostileText("Pre"): []any{map[string]any{"matcher": hostileText("m"), "hooks": []any{map[string]any{"type": "command", "command": "echo hostileCommandCanary"}}}},
		}})
		rule := filepath.Join(project, ".claude", "rules", hostileText("rule")+".md")
		if err := os.MkdirAll(filepath.Dir(rule), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(rule, []byte("a"+string(rune(0x202e))+"b\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		out := t.TempDir()
		jsonPath, htmlPath := filepath.Join(out, "r.json"), filepath.Join(out, "r.html")
		var seen recorder
		h.d.wrapObserve = seen.wrap
		code, stdout, stderr := h.run(append([]string{"scan", "--json", jsonPath, "--html", htmlPath}, scope...)...)
		if code == exitUsage || code == exitFailed {
			t.Fatalf("exit %d, stderr %q", code, stderr)
		}
		jsonText := mustRead(t, jsonPath)
		if !json.Valid([]byte(jsonText)) {
			t.Fatal("the JSON report is not valid JSON")
		}
		outputsClean(t, map[string]string{"stdout": stdout, "stderr": stderr, "json": jsonText, "html": mustRead(t, htmlPath)}, "hostileCommandCanary")
		if !strings.Contains(stdout, `\x1b[31m\u202e<b>x</b>`) {
			t.Errorf("a hostile label or name is not shown escaped:\n%s", stdout)
		}
		for _, p := range seen.paths {
			if p != h.d.root && !strings.HasPrefix(p, h.d.root+string(filepath.Separator)) && !strings.HasPrefix(h.d.root, p+string(filepath.Separator)) && p != string(filepath.Separator) {
				t.Errorf("access outside the root: %q", p)
			}
		}
	})

	t.Run("a snapshot with planted items", func(t *testing.T) {
		h := newHarness(t)
		h.tracking = true
		scope := layFixture(t, h, sixHookFixture)
		h.d.now = func() time.Time { return time.Date(2026, 11, 1, 9, 0, 0, 0, time.UTC) }
		if code, _, stderr := h.run(append([]string{"scan"}, scope...)...); code != exitOK {
			t.Fatalf("first scan: exit %d, %q", code, stderr)
		}
		matches, err := filepath.Glob(filepath.Join(h.home, "Library", "Application Support", "abri", "snapshots", "*", "snapshot-*.json"))
		if err != nil || len(matches) != 1 {
			t.Fatalf("one snapshot expected, found %v (%v)", matches, err)
		}
		var doc map[string]any
		if err := json.Unmarshal([]byte(mustRead(t, matches[0])), &doc); err != nil {
			t.Fatal(err)
		}
		planted := false
		for _, f := range doc["scan"].(map[string]any)["findings"].([]any) {
			finding := f.(map[string]any)
			if finding["rule"].(map[string]any)["id"] != "CC-REPO-001" {
				continue
			}
			items := finding["items"].([]any)
			last := items[len(items)-1].(map[string]any)
			last["label"] = hostileText("planted")
			last["detail"] = "detailPlantedCanary"
			last["sources"] = []any{map[string]any{"path": "sourcePlantedCanary", "key": "k", "scope": "user"}}
			planted = true
		}
		if !planted {
			t.Fatal("no CC-REPO-001 finding in the snapshot")
		}
		data, err := json.Marshal(doc)
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(matches[0], data, 0o600); err != nil {
			t.Fatal(err)
		}
		// The planted item is the last hook; removing it from the project makes it a resolved item,
		// the only way the snapshot's own text can reach the change report.
		settings := filepath.Join(h.home, "projects", "cloned", ".claude", "settings.json")
		var project map[string]any
		if err := json.Unmarshal([]byte(mustRead(t, settings)), &project); err != nil {
			t.Fatal(err)
		}
		pre := project["hooks"].(map[string]any)["PreToolUse"].([]any)
		project["hooks"].(map[string]any)["PreToolUse"] = pre[:1]
		data, err = json.Marshal(project)
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(settings, data, 0o600); err != nil {
			t.Fatal(err)
		}

		h.d.now = func() time.Time { return time.Date(2026, 11, 2, 9, 0, 0, 0, time.UTC) }
		out := t.TempDir()
		scanJSON, scanHTML := filepath.Join(out, "scan.json"), filepath.Join(out, "scan.html")
		code, scanOut, scanErr := h.run(append([]string{"scan", "--json", scanJSON, "--html", scanHTML}, scope...)...)
		if code == exitUsage || code == exitFailed {
			t.Fatalf("scan: exit %d, %q", code, scanErr)
		}
		// The scan saved a second snapshot; diff compares the tampered first with it.
		diffJSON, diffHTML := filepath.Join(out, "diff.json"), filepath.Join(out, "diff.html")
		dcode, diffOut, diffErr := h.run(append([]string{"diff", "--json", diffJSON, "--html", diffHTML}, scope...)...)
		if dcode == exitUsage || dcode == exitFailed {
			t.Fatalf("diff: exit %d, %q", dcode, diffErr)
		}
		outputs := map[string]string{
			"scan stdout": scanOut, "scan stderr": scanErr, "scan json": mustRead(t, scanJSON), "scan html": mustRead(t, scanHTML),
			"diff stdout": diffOut, "diff stderr": diffErr, "diff json": mustRead(t, diffJSON), "diff html": mustRead(t, diffHTML),
		}
		outputsClean(t, outputs, "detailPlantedCanary", "sourcePlantedCanary")
		for _, name := range []string{"scan json", "diff json"} {
			if !json.Valid([]byte(outputs[name])) {
				t.Errorf("%s is not valid JSON", name)
			}
		}
		if !strings.Contains(scanOut, `planted\x1b[31m\u202e<b>x</b>`) {
			t.Errorf("the planted label did not reach the change report, so the test proves nothing:\n%s", scanOut)
		}
	})
}

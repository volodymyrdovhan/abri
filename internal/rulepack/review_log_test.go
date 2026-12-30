package rulepack

import (
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"testing"

	rulefiles "github.com/volodymyrdovhan/abri/rules"
)

// The record-bearing documents of the manual reviews (phase 6c spec FR-6C05, FR-6C07, NFR-6C02).
const (
	specDir          = "../../docs/spec"
	reviewLogPath    = "../../docs/spec/v0.1-0-passive-claude-code-scanner/validation-log.md"
	freshAccountPath = "../../docs/spec/v0.1-6c-release-candidate-reviews/fresh-account-check.md"
)

// specDocsPresent reports whether the maintainer's private spec documents are in the checkout. A
// public snapshot does not carry them, so the tests that read them skip or run only their fixture
// checks there (phase 7 spec FR-715); in the private repository a missing file is still a failure.
func specDocsPresent() bool {
	_, err := os.Stat(specDir)
	return !errors.Is(err, fs.ErrNotExist)
}

// recordForbidden are the patterns that must never appear where review results are recorded: a
// path, an e-mail address, a local network host name or a link. Names, project and extension names
// and copied report text cannot be caught by a pattern; the redaction checklist and the judge
// cover those.
var recordForbidden = []struct {
	what string
	re   *regexp.Regexp
}{
	{"a home or volume path", regexp.MustCompile(`/(Users|home|Volumes|private|tmp)/`)},
	{"a home-relative path", regexp.MustCompile(`~/`)},
	{"an e-mail address", regexp.MustCompile(`[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}`)},
	{"a local host name", regexp.MustCompile(`(?i)\b[a-z0-9-]+\.(local|lan|home|internal)\b`)},
	{"a link", regexp.MustCompile(`(?i)\b(https?|file|ssh)://`)},
}

// entryFields are the fields of a log entry, in the template's order.
var entryFields = []string{
	"Month", "Candidate", "Claude Code", "macOS", "Processor", "Scope", "Consent", "Comparison",
	"Counted", "Card 1", "Card 2", "Card 3", "Removal", "Redaction checklist",
}

// entryValues are the forms each field of a log entry may take; a card names a rule of the pack.
var entryValues = map[string]*regexp.Regexp{
	"Month":               regexp.MustCompile(`^\d{4}-(0[1-9]|1[0-2])$`),
	"Candidate":           regexp.MustCompile(`^0\.1\.0-rc\.\d+\+[0-9a-f]{12}$`),
	"Claude Code":         regexp.MustCompile(`^(\d+\.\d+\.\d+|unknown)$`),
	"macOS":               regexp.MustCompile(`^\d{2}$`),
	"Processor":           regexp.MustCompile(`^(arm64|amd64)$`),
	"Scope":               regexp.MustCompile(`^user and one project$`),
	"Consent":             regexp.MustCompile(`^yes$`),
	"Comparison":          regexp.MustCompile(`^(done|not done)$`),
	"Counted":             regexp.MustCompile(`^(yes|no \(no findings\))$`),
	"Card 1":              regexp.MustCompile(`^((CC-[A-Z]+-\d{3}): what [01], why [01], where [01]|none)$`),
	"Card 2":              regexp.MustCompile(`^((CC-[A-Z]+-\d{3}): what [01], why [01], where [01]|none)$`),
	"Card 3":              regexp.MustCompile(`^((CC-[A-Z]+-\d{3}): what [01], why [01], where [01]|none)$`),
	"Removal":             regexp.MustCompile(`^done$`),
	"Redaction checklist": regexp.MustCompile(`^complete$`),
}

var (
	reviewerHeading = regexp.MustCompile(`^### Reviewer (.*)$`)
	issueTriage     = regexp.MustCompile(`^(blocking|change|later: .+|no action: .+)$`)
	ruleID          = regexp.MustCompile(`^CC-[A-Z]+-\d{3}$`)
)

// section returns the lines of the level-2 section with the given heading, up to the next one.
func section(text, heading string) ([]string, bool) {
	var out []string
	in, found := false, false
	for _, line := range strings.Split(text, "\n") {
		if strings.HasPrefix(line, "## ") {
			in = strings.TrimSpace(strings.TrimPrefix(line, "## ")) == heading
			found = found || in
			continue
		}
		if in {
			out = append(out, line)
		}
	}
	return out, found
}

// tableRows returns the cells of each data row of the Markdown tables in lines, without the header
// and separator rows.
func tableRows(lines []string) [][]string {
	var rows [][]string
	header := true
	for _, line := range lines {
		line = strings.TrimSpace(line)
		if !strings.HasPrefix(line, "|") {
			header = true
			continue
		}
		if header {
			header = false
			continue
		}
		if strings.HasPrefix(line, "| ---") {
			continue
		}
		cells := strings.Split(strings.TrimSuffix(strings.TrimPrefix(line, "|"), "|"), "|")
		for i := range cells {
			cells[i] = strings.Trim(strings.TrimSpace(cells[i]), "`")
		}
		rows = append(rows, cells)
	}
	return rows
}

// forbiddenIn lists every forbidden pattern found in the lines.
func forbiddenIn(where string, lines []string) []string {
	var problems []string
	for i, line := range lines {
		for _, f := range recordForbidden {
			if f.re.MatchString(line) {
				problems = append(problems, where+": line "+strconv.Itoa(i+1)+" holds "+f.what)
			}
		}
	}
	return problems
}

// checkReviewLog checks the validation log's entries against its template (spec FR-6C07, SC-6C07).
func checkReviewLog(text string, rules []string) []string {
	template, ok := section(text, "Template")
	if !ok {
		return []string{"the log has no Template section"}
	}
	var fields []string
	for _, row := range tableRows(template) {
		fields = append(fields, row[0])
	}
	if !slices.Equal(fields, entryFields) {
		return []string{"the template's fields are not the checked ones"}
	}
	entries, ok := section(text, "Entries")
	if !ok {
		return []string{"the log has no Entries section"}
	}
	problems := forbiddenIn("Entries", entries)
	type entry struct {
		label string
		lines []string
	}
	var list []entry
	for _, line := range entries {
		if m := reviewerHeading.FindStringSubmatch(line); m != nil {
			list = append(list, entry{label: m[1]})
			continue
		}
		if len(list) > 0 {
			list[len(list)-1].lines = append(list[len(list)-1].lines, line)
		}
	}
	seen := map[string]bool{}
	for _, e := range list {
		where := "reviewer " + e.label
		if len(e.label) != 1 || e.label[0] < 'A' || e.label[0] > 'Z' {
			problems = append(problems, where+": the label is not one capital letter")
		}
		if seen[e.label] {
			problems = append(problems, where+": the label is used twice")
		}
		seen[e.label] = true
		for _, line := range e.lines {
			if trimmed := strings.TrimSpace(line); trimmed != "" && !strings.HasPrefix(trimmed, "|") {
				problems = append(problems, where+": a line outside the entry's tables")
			}
		}
		var got []string
		issues := false
		for _, row := range tableRows(e.lines) {
			switch {
			case len(row) == 2 && !issues:
				got = append(got, row[0])
				re, known := entryValues[row[0]]
				if !known {
					problems = append(problems, where+": field "+row[0]+" is not in the template")
					continue
				}
				if !re.MatchString(row[1]) {
					problems = append(problems, where+": field "+row[0]+" has a value of the wrong form")
				}
				if strings.HasPrefix(row[0], "Card ") && row[1] != "none" {
					if id, _, _ := strings.Cut(row[1], ":"); !slices.Contains(rules, id) {
						problems = append(problems, where+": "+row[0]+" names a rule the pack does not hold")
					}
				}
			case len(row) == 4:
				issues = true
				if !strings.HasPrefix(row[0], e.label) {
					problems = append(problems, where+": issue "+row[0]+" does not carry the reviewer's letter")
				}
				if ruleID.MatchString(row[1]) && !slices.Contains(rules, row[1]) {
					problems = append(problems, where+": issue "+row[0]+" names a rule the pack does not hold")
				}
				if !issueTriage.MatchString(row[3]) {
					problems = append(problems, where+": issue "+row[0]+" has no valid triage")
				}
			default:
				problems = append(problems, where+": a table row has an unexpected shape")
			}
		}
		if !slices.Equal(got, fields) {
			problems = append(problems, where+": the fields differ from the template's")
		}
		values := map[string]string{}
		for _, row := range tableRows(e.lines) {
			if len(row) == 2 {
				values[row[0]] = row[1]
			}
		}
		switch counted := values["Counted"]; {
		case counted == "yes" && values["Card 1"] == "none":
			problems = append(problems, where+": a counted review has no scored card")
		case counted != "yes" && (values["Card 1"] != "none" || values["Card 2"] != "none" || values["Card 3"] != "none"):
			problems = append(problems, where+": a review that does not count has a scored card")
		}
	}
	return problems
}

// checkFreshRecord checks the record of the fresh-account check for forbidden patterns.
func checkFreshRecord(text string) []string {
	record, ok := section(text, "Record")
	if !ok {
		return []string{"the fresh-account check has no Record section"}
	}
	return forbiddenIn("Record", record)
}

func packRuleIDs(t *testing.T) []string {
	t.Helper()
	pack, err := Loader{FS: rulefiles.Files}.Load()
	if err != nil {
		t.Fatal(err)
	}
	var ids []string
	for _, d := range pack.Rules {
		ids = append(ids, d.ID)
	}
	return ids
}

// TestReviewLogPrivacy checks the shipped review records (phase 6c SC-6C07) and the checks
// themselves on fixtures: a clean entry passes, each forbidden pattern inside an entry fails, the
// same tokens in an instruction section pass, and a missing field, an extra field and an unticked
// checklist fail.
func TestReviewLogPrivacy(t *testing.T) {
	rules := packRuleIDs(t)
	if specDocsPresent() {
		logText, err := os.ReadFile(reviewLogPath)
		if err != nil {
			t.Fatal(err)
		}
		if problems := checkReviewLog(string(logText), rules); len(problems) > 0 {
			t.Errorf("validation-log.md: %v", problems)
		}
		fresh, err := os.ReadFile(freshAccountPath)
		if err != nil {
			t.Fatal(err)
		}
		if problems := checkFreshRecord(string(fresh)); len(problems) > 0 {
			t.Errorf("fresh-account-check.md: %v", problems)
		}
	} else {
		t.Logf("%s is not part of this checkout; only the checks on fixtures run", specDir)
	}

	template := "## Template\n\n| Field | Value |\n| --- | --- |\n"
	for _, f := range entryFields {
		template += "| " + f + " | x |\n"
	}
	clean := map[string]string{
		"Month": "2026-12", "Candidate": "0.1.0-rc.1+0123456789ab", "Claude Code": "2.1.325", "macOS": "26",
		"Processor": "arm64", "Scope": "user and one project", "Consent": "yes", "Comparison": "not done",
		"Counted": "yes", "Card 1": "CC-GUARD-001: what 1, why 1, where 0", "Card 2": "CC-EXEC-002: what 1, why 1, where 1",
		"Card 3": "none", "Removal": "done", "Redaction checklist": "complete",
	}
	entry := func(label string, values map[string]string, skip, extra string, issue string) string {
		out := "### Reviewer " + label + "\n\n| Field | Value |\n| --- | --- |\n"
		for _, f := range entryFields {
			if f != skip {
				out += "| " + f + " | " + values[f] + " |\n"
			}
		}
		if extra != "" {
			out += "| " + extra + " | x |\n"
		}
		if issue != "" {
			out += "\n| Id | Rule or section | Paraphrase | Triage |\n| --- | --- | --- | --- |\n" + issue + "\n"
		}
		return out
	}
	doc := func(instructions, entries string) string {
		return "# Log\n\n" + instructions + "\n\n" + template + "\n## Entries\n\n" + entries + "\n## Outcome\n"
	}
	with := func(field, value string) map[string]string {
		m := map[string]string{}
		for k, v := range clean {
			m[k] = v
		}
		m[field] = value
		return m
	}
	with3 := func(kv ...string) map[string]string {
		m := with(kv[0], kv[1])
		for i := 2; i+1 < len(kv); i += 2 {
			m[kv[i]] = kv[i+1]
		}
		return m
	}
	tests := []struct {
		name string
		text string
		ok   bool
	}{
		{"a clean entry", doc("", entry("A", clean, "", "", "| A1 | CC-GUARD-001 | the reviewer read prompt as refusal | change |")), true},
		{"a review with no findings", doc("", entry("A", with3("Counted", "no (no findings)", "Card 1", "none", "Card 2", "none"), "", "", "")), true},
		{"a counted review without a scored card", doc("", entry("A", with("Card 1", "none"), "", "", "")), false},
		{"an uncounted review with a scored card", doc("", entry("A", with("Counted", "no (no findings)"), "", "", "")), false},
		{"a stopped review", doc("", entry("A", with("Counted", "no (stopped)"), "", "", "")), false},
		{"a prose line inside an entry", doc("", entry("A", clean, "", "", "")+"Extra reviewer note\n"), false},
		{"no entries yet", doc("", "No reviews recorded yet.\n"), true},
		{"tokens in an instruction section", doc("See ~/Library and /Users/x, mail a@b.example, host mac.local, https://example.com.", entry("A", clean, "", "", "")), true},
		{"a home path in an issue", doc("", entry("A", clean, "", "", "| A1 | CC-FILE-001 | the key at /Users/someone/.ssh was named | change |")), false},
		{"a home-relative path", doc("", entry("A", clean, "", "", "| A1 | CC-FILE-001 | it named ~/.ssh | change |")), false},
		{"an e-mail address", doc("", entry("A", clean, "", "", "| A1 | Scope | ask someone@example.org | no action: n/a |")), false},
		{"a host name", doc("", entry("A", clean, "", "", "| A1 | Scope | the Mac called studio.local | no action: n/a |")), false},
		{"a link", doc("", entry("A", clean, "", "", "| A1 | Scope | see https://example.com | no action: n/a |")), false},
		{"a missing field", doc("", entry("A", clean, "Comparison", "", "")), false},
		{"an extra field", doc("", entry("A", clean, "", "Name", "")), false},
		{"an unticked checklist", doc("", entry("A", with("Redaction checklist", "pending"), "", "", "")), false},
		{"a label that is a name", doc("", entry("Alex", clean, "", "", "")), false},
		{"a rule the pack does not hold", doc("", entry("A", with("Card 1", "CC-NONE-001: what 1, why 1, where 1"), "", "", "")), false},
		{"an issue without the reviewer's letter", doc("", entry("A", clean, "", "", "| B1 | CC-GUARD-001 | unclear | change |")), false},
		{"an issue without a triage", doc("", entry("A", clean, "", "", "| A1 | CC-GUARD-001 | unclear | maybe |")), false},
	}
	dir := t.TempDir()
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			path := filepath.Join(dir, strings.ReplaceAll(tt.name, " ", "-")+".md")
			if err := os.WriteFile(path, []byte(tt.text), 0o600); err != nil {
				t.Fatal(err)
			}
			data, err := os.ReadFile(path)
			if err != nil {
				t.Fatal(err)
			}
			problems := checkReviewLog(string(data), rules)
			if tt.ok && len(problems) > 0 {
				t.Errorf("rejected: %v", problems)
			}
			if !tt.ok && len(problems) == 0 {
				t.Error("accepted")
			}
		})
	}
	for _, record := range []struct {
		text string
		ok   bool
	}{
		{"## Steps\n\nRun ~/Downloads/abri.\n\n## Record\n\n| Step | Prompt or dialog |\n| --- | --- |\n| 3 | none |\n", true},
		{"## Record\n\n| Step | Prompt or dialog |\n| --- | --- |\n| 3 | access to /Users/someone/Documents |\n", false},
	} {
		if got := len(checkFreshRecord(record.text)) == 0; got != record.ok {
			t.Errorf("record %q: accepted %v, want %v", record.text, got, record.ok)
		}
	}
}

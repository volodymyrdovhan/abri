package report

import (
	"bytes"
	"encoding/json"
	"strings"
	"testing"

	"github.com/volodymyrdovhan/abri/internal/facts"
)

// boundaryScan is a scan with two contexts of one home (interactive and claude -p) that hold the same
// boundaries, and a project context that holds none, so the groups can be told apart.
func boundaryScan(rule string) facts.Scan {
	s := coverageScan()
	s.Contexts = []facts.Context{
		{ID: "u", ConfigHome: "~/.claude", Session: facts.SessionInteractive},
		{ID: "uh", ConfigHome: "~/.claude", Session: facts.SessionHeadless},
		{ID: "p", ConfigHome: "~/.claude", Project: "~/p/app", Session: facts.SessionInteractive, Trusted: "true"},
	}
	s.Sources = []facts.Source{
		{ID: "src-user", Path: "~/.claude/settings.json", Scope: facts.ScopeUser},
	}
	entry := func(label string) map[string]any {
		return map[string]any{"kind": "deny-rule", "rule": rule, "source": "src-user", "key": "permissions.deny: " + rule, "label": label}
	}
	cred := func(ctx, label string) facts.Fact {
		return facts.Fact{Kind: facts.KindResourceSensitive, Context: ctx, Subject: label, Attrs: map[string]any{
			"label": label, "blockedBy": []any{entry(label)},
		}}
	}
	sandbox := func(ctx string) facts.Fact {
		return facts.Fact{Kind: facts.KindSandbox, Context: ctx, Subject: "sandbox", Attrs: map[string]any{
			"state": "yes", "failIfUnavailable": "no", "blockReads": "yes", "strictAllowlist": "yes",
		}, Evidence: facts.Evidence{Sources: []facts.SourceRef{{Source: "src-user", Key: "sandbox.enabled"}, {Source: "src-user", Key: "env.HOME"}}}}
	}
	mode := func(ctx string) facts.Fact {
		return facts.Fact{
			Kind: facts.KindPermissionMode, Context: ctx, Subject: "mode", Attrs: map[string]any{"mode": "dontAsk", "promptsRefused": "no"},
			Evidence: facts.Evidence{Sources: []facts.SourceRef{{Source: "src-user", Key: "permissions.defaultMode", Decides: true}}},
		}
	}
	for _, ctx := range []string{"u", "uh"} {
		s.Facts = append(s.Facts, cred(ctx, "SSH private keys"), cred(ctx, "AWS credentials"), sandbox(ctx), mode(ctx))
	}
	return s
}

// TestBoundaries checks the boundaries of a context: a deny rule listed once with every category it
// covers, the sandbox with its failIfUnavailable note and limits and only the sandbox keys as
// sources, dontAsk as refused prompts, and the managed policy; and that two contexts with the same
// boundaries are one group.
func TestBoundaries(t *testing.T) {
	s := boundaryScan("Read(~/.ssh/**)")
	got := newBoundaryIndex(s).of(s.Contexts[0])
	byKind := map[string]Boundary{}
	for _, b := range got {
		byKind[b.Kind] = b
	}
	deny := byKind[boundaryDenyRule]
	if deny.Label != "Deny rule Read(~/.ssh/**)" || deny.State != boundaryInPlace || !strings.HasSuffix(deny.Covers, "for SSH private keys, AWS credentials") {
		t.Errorf("deny boundary = %+v", deny)
	}
	if len(deny.Sources) != 1 || deny.Sources[0].Path != "~/.claude/settings.json" || deny.Sources[0].Key != "permissions.deny: Read(~/.ssh/**)" {
		t.Errorf("deny sources = %+v", deny.Sources)
	}
	sb := byKind[boundarySandbox]
	if sb.Label != "Sandbox, as configured" || !strings.Contains(sb.Covers, "reads outside the working folders are blocked") ||
		!strings.Contains(sb.Covers, "the network is held to the allowed hosts") || !strings.Contains(sb.Note, "failIfUnavailable is not true") {
		t.Errorf("sandbox boundary = %+v", sb)
	}
	if len(sb.Sources) != 1 || sb.Sources[0].Key != "sandbox.enabled" {
		t.Errorf("only the sandbox's own keys are cited: %+v", sb.Sources)
	}
	if p := byKind[boundaryPromptsRefused]; p.Label != "Prompts are refused (dontAsk mode)" || len(p.Sources) != 1 {
		t.Errorf("prompt boundary = %+v", p)
	}
	if m := byKind[boundaryManagedPolicy]; m.State != boundaryNoneSeen || m.Label != "Managed policy: none found" {
		t.Errorf("managed boundary = %+v", m)
	}

	groups := boundaryGroups(s)
	if len(groups) != 2 || groups[0].where != "your account, interactive sessions and claude -p runs" || groups[1].where != "project ~/p/app, interactive sessions" {
		t.Fatalf("groups = %+v, want one for the two contexts of the account and one for the project", groups)
	}
	if !onlyManaged(groups[1].items) || onlyManaged(groups[0].items) {
		t.Errorf("the project context holds only the managed policy line: %+v", groups)
	}
}

// TestBoundaryUnknownIsNeverInPlace checks that undecided inputs are listed as unknown and that no
// other mode is a boundary.
func TestBoundaryUnknownIsNeverInPlace(t *testing.T) {
	s := coverageScan()
	s.Contexts = s.Contexts[:1]
	s.Scope.ConfigHomes[0].Managed = &facts.ManagedPolicy{State: facts.StateUnknown, Reason: facts.ReasonManagedProfile, Supplier: "none"}
	s.Facts = []facts.Fact{
		{Kind: facts.KindSandbox, Context: "u", Attrs: map[string]any{"state": "unknown", "reason": "malformed"}},
		{Kind: facts.KindPermissionMode, Context: "u", Attrs: map[string]any{"mode": "auto", "promptsRefused": "unknown", "promptReason": "malformed"}},
		{Kind: facts.KindDenyRules, Context: "u", Attrs: map[string]any{"denyKnown": false, "reason": "malformed"}},
	}
	got := newBoundaryIndex(s).of(s.Contexts[0])
	kinds := map[string]string{}
	for _, b := range got {
		kinds[b.Kind] = b.State
	}
	for kind, want := range map[string]string{boundarySandbox: boundaryUnknown, boundaryPromptsRefused: boundaryUnknown, boundaryDenyRule: boundaryUnknown, boundaryManagedPolicy: boundaryUnknown} {
		if kinds[kind] != want {
			t.Errorf("%s = %q, want %q (all: %v)", kind, kinds[kind], want, kinds)
		}
	}
	for _, b := range got {
		if b.State == boundaryInPlace {
			t.Errorf("nothing was decided, but %+v is in place", b)
		}
	}
	// Off, and the modes that prompt, are no boundary.
	s.Facts = []facts.Fact{
		{Kind: facts.KindSandbox, Context: "u", Attrs: map[string]any{"state": "no"}},
		{Kind: facts.KindPermissionMode, Context: "u", Attrs: map[string]any{"mode": "acceptEdits", "promptsRefused": "no"}},
	}
	if got := newBoundaryIndex(s).of(s.Contexts[0]); len(got) != 1 || got[0].Kind != boundaryManagedPolicy {
		t.Errorf("only the managed policy is listed for no boundary: %+v", got)
	}
}

// TestBoundaryReviewerNote checks that the note about the automatic reviewer appears wherever it can
// still approve a call: auto mode, and plan mode unless the reviewer is off there.
func TestBoundaryReviewerNote(t *testing.T) {
	s := coverageScan()
	s.Contexts = s.Contexts[:1]
	for name, tt := range map[string]struct {
		attrs map[string]any
		note  bool
	}{
		"auto":                 {map[string]any{"mode": "auto", "promptsRefused": "yes"}, true},
		"plan with the review": {map[string]any{"mode": "plan", "planReview": "yes", "promptsRefused": "yes"}, true},
		"plan, review unknown": {map[string]any{"mode": "plan", "planReview": "unknown", "promptsRefused": "yes"}, true},
		"plan, review off":     {map[string]any{"mode": "plan", "planReview": "no", "promptsRefused": "yes"}, false},
		"default":              {map[string]any{"mode": "default", "planReview": "yes", "promptsRefused": "yes"}, false},
	} {
		s.Facts = []facts.Fact{{Kind: facts.KindPermissionMode, Context: "u", Attrs: tt.attrs}}
		var note string
		for _, b := range newBoundaryIndex(s).of(s.Contexts[0]) {
			if b.Kind == boundaryPromptsRefused {
				note = b.Note
			}
		}
		if (note != "") != tt.note {
			t.Errorf("%s: note %q, want a note: %v", name, note, tt.note)
		}
	}
}

// TestBoundariesRenderEscaped checks the block in the three formats with a hostile deny rule: the
// terminal and the HTML escape it, the JSON stays valid with no raw hidden character, and each
// format carries the closing note.
func TestBoundariesRenderEscaped(t *testing.T) {
	rule := "Read(~/x\u001b[31m\u202e<script>alert(1)</script>)"
	s := htmlScanWithBoundaries(boundaryScan(rule))
	// The settings file path is inspected content too: it comes from the machine, so it is escaped.
	s.Sources[0].Path = "~/.cl\u001b[2Jaude/\u202esettings.json"

	var term bytes.Buffer
	if err := (Terminal{}).Render(&term, s); err != nil {
		t.Fatal(err)
	}
	text := term.String()
	if !strings.Contains(text, "Boundaries found") || !strings.Contains(text, BoundariesNote) {
		t.Errorf("the terminal lacks the block or its note:\n%s", text)
	}
	if strings.ContainsAny(text, "\u001b\u202e") {
		t.Errorf("a hostile rule reached the terminal raw: %q", text)
	}

	html := render(t, s)
	if !strings.Contains(html, `<h2 id="boundaries">Boundaries found</h2>`) || !strings.Contains(html, BoundariesNote) {
		t.Errorf("the HTML lacks the block or its note")
	}
	if strings.Contains(html, "<script>alert(1)") || strings.ContainsAny(html, "\u001b\u202e") {
		t.Errorf("a hostile rule reached the HTML raw")
	}

	data, err := JSON(s)
	if err != nil {
		t.Fatal(err)
	}
	if !json.Valid(data) || bytes.ContainsRune(data, 0x1b) || bytes.Contains(data, []byte("\u202e")) {
		t.Errorf("the JSON must be valid with no raw hidden character")
	}
	var back struct {
		Contexts []struct {
			ID             string     `json:"id"`
			Boundaries     []Boundary `json:"boundaries"`
			BoundariesNote string     `json:"boundariesNote"`
		} `json:"contexts"`
	}
	if err := json.Unmarshal(data, &back); err != nil {
		t.Fatal(err)
	}
	withBoundaries := 0
	for _, c := range back.Contexts {
		if len(c.Boundaries) > 0 {
			withBoundaries++
			if c.BoundariesNote != BoundariesNote {
				t.Errorf("context %s: note = %q", c.ID, c.BoundariesNote)
			}
		} else if c.BoundariesNote != "" {
			t.Errorf("context %s has a note but no boundary", c.ID)
		}
	}
	if withBoundaries != 3 {
		t.Errorf("contexts with boundaries = %d, want 3 (the managed line is in each)", withBoundaries)
	}
}

// TestBoundariesAreNotInTheScan checks that the scan, which the snapshot stores, never carries the
// boundaries: they exist only in the JSON report's view.
func TestBoundariesAreNotInTheScan(t *testing.T) {
	data, err := json.Marshal(boundaryScan("Read(~/.ssh/**)"))
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Contains(data, []byte(`"boundaries":`)) {
		t.Errorf("the scan carries boundaries")
	}
}

// htmlScanWithBoundaries adds to a scan what the HTML needs.
func htmlScanWithBoundaries(s facts.Scan) facts.Scan {
	s.Notices = facts.Notices{Assessment: facts.NoticeAssessment, Sensitive: facts.NoticeSensitive}
	s.Schema = facts.ScanSchema
	return s
}

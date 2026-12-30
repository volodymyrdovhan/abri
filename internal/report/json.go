package report

import (
	"encoding/json"
	"fmt"
	"unicode/utf16"
	"unicode/utf8"

	"github.com/volodymyrdovhan/abri/internal/facts"
)

// JSON renders the scan as the JSON report (spec FR-402). The document is indented with two
// spaces and ends in one newline. Values keep their original characters: a script that decodes a
// string gets what the file held, and must escape it for its own output. So that none of the
// characters of research R11 appears raw in the bytes, each is rewritten as a numeric escape after
// encoding (research R22); a character beyond the basic plane becomes a surrogate pair.
func JSON(scan facts.Scan) ([]byte, error) {
	return marshal(newScanView(scan))
}

// ReportSchema identifies the document that `scan --check-latest` writes.
const ReportSchema = "urn:abri:schema:report:1"

// JSONWithLatest is JSON when latest is nil. Otherwise it renders a report-1 document that holds
// the scan-2 object beside the results of the latest version check (spec v0.1-12 FR-013).
func JSONWithLatest(scan facts.Scan, latest *facts.LatestReport) ([]byte, error) {
	if latest == nil {
		return JSON(scan)
	}
	return marshal(struct {
		Schema string              `json:"schema"`
		Scan   any                 `json:"scan"`
		Latest *facts.LatestReport `json:"latest"`
	}{ReportSchema, newScanView(scan), latest})
}

func marshal(v any) ([]byte, error) {
	data, err := json.MarshalIndent(v, "", "  ")
	if err != nil {
		return nil, fmt.Errorf("encoding the scan: %w", err)
	}
	return escapeHidden(append(data, '\n')), nil
}

// EscapeHiddenJSON rewrites every hidden character in valid UTF-8 JSON text as a numeric escape, as
// the JSON report does, for the other JSON documents Abri writes (spec FR-503, ADR 0016).
func EscapeHiddenJSON(data []byte) []byte { return escapeHidden(data) }

// escapeHidden rewrites every hidden character in valid UTF-8 JSON text as a numeric escape.
// encoding/json already escapes controls below U+0020, the characters that matter in HTML, and the
// line and paragraph separators; what is left is the delete character, the C1 controls and the
// invisible and bidirectional characters. Every such character sits inside a string, so rewriting
// it cannot change the document's structure.
func escapeHidden(data []byte) []byte {
	out := make([]byte, 0, len(data))
	for i := 0; i < len(data); {
		r, size := utf8.DecodeRune(data[i:])
		if r < 0x20 || !hidden(r) {
			out = append(out, data[i:i+size]...)
			i += size
			continue
		}
		if r1, r2 := utf16.EncodeRune(r); r1 != utf8.RuneError {
			out = fmt.Appendf(out, `\u%04x\u%04x`, r1, r2)
		} else {
			out = fmt.Appendf(out, `\u%04x`, r)
		}
		i += size
	}
	return out
}

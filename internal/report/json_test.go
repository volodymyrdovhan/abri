package report

import (
	"bytes"
	"encoding/json"
	"strings"
	"testing"
	"unicode/utf8"

	"github.com/volodymyrdovhan/abri/internal/facts"
)

// hostileScan holds one value per kind of character that research R11 lists, in a field of the scan
// that is free text.
func hostileScan(values ...string) facts.Scan {
	return facts.Scan{
		Schema:      facts.ScanSchema,
		Limitations: values,
		Notices:     facts.Notices{Assessment: facts.NoticeAssessment, Sensitive: facts.NoticeSensitive},
	}
}

func TestJSONRenderer(t *testing.T) {
	data, err := JSON(hostileScan("one"))
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.HasSuffix(data, []byte("}\n")) || bytes.HasSuffix(data, []byte("\n\n")) {
		t.Fatalf("the document must end in exactly one newline: %q", data[len(data)-4:])
	}
	if !bytes.HasPrefix(data, []byte("{\n  \"schema\": ")) {
		t.Fatalf("the document must be indented with two spaces: %.40q", data)
	}
	var back facts.Scan
	if err := json.Unmarshal(data, &back); err != nil {
		t.Fatal(err)
	}
	if back.Notices.Sensitive != facts.NoticeSensitive || back.Notices.Assessment != facts.NoticeAssessment {
		t.Fatalf("notices missing from the document: %+v", back.Notices)
	}
}

func TestJSONEscapesHidden(t *testing.T) {
	cases := []struct {
		name  string
		value string
		want  string
	}{
		{"delete", "a\u007fb", `a\u007fb`},
		{"first C1 control", "a\u0080b", `a\u0080b`},
		{"next line", "a\u0085b", `a\u0085b`},
		{"last C1 control", "a\u009fb", `a\u009fb`},
		{"zero width space", "a\u200bb", `a\u200bb`},
		{"zero width joiner", "a\u200db", `a\u200db`},
		{"left to right mark", "a\u200eb", `a\u200eb`},
		{"right to left mark", "a\u200fb", `a\u200fb`},
		{"word joiner", "a\u2060b", `a\u2060b`},
		{"byte order mark", "a\ufeffb", `a\ufeffb`},
		{"arabic letter mark", "a\u061cb", `a\u061cb`},
		{"embedding", "a\u202ab", `a\u202ab`},
		{"right to left override", "a\u202eb", `a\u202eb`},
		{"isolate", "a\u2066b", `a\u2066b`},
		{"pop isolate", "a\u2069b", `a\u2069b`},
		{"line separator", "a\u2028b", `a\u2028b`},
		{"paragraph separator", "a\u2029b", `a\u2029b`},
		{"tag latin a", "a\U000e0041b", `a\udb40\udc41b`},
		{"tag cancel", "a\U000e007fb", `a\udb40\udc7fb`},
		{"emoji is left alone", "a\U0001f600b", "a\U0001f600b"},
		{"escape text is left alone", `a\u202eb`, `a\\u202eb`},
		{"html characters", "<b>&", `\u003cb\u003e\u0026`},
		{"newline", "a\nb", `a\nb`},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			data, err := JSON(hostileScan(tc.value))
			if err != nil {
				t.Fatal(err)
			}
			if !bytes.Contains(data, []byte(`"`+tc.want+`"`)) {
				t.Fatalf("the document does not hold %q:\n%s", tc.want, data)
			}
			for _, r := range string(data) {
				if r != '\n' && hidden(r) {
					t.Fatalf("raw hidden character %U in the document", r)
				}
			}
			var back facts.Scan
			if err := json.Unmarshal(data, &back); err != nil {
				t.Fatal(err)
			}
			if len(back.Limitations) != 1 || back.Limitations[0] != tc.value {
				t.Fatalf("decoded %q, want the original %q", back.Limitations, tc.value)
			}
		})
	}
}

func TestJSONInvalidUTF8(t *testing.T) {
	data, err := JSON(hostileScan("a\xffb\xc3"))
	if err != nil {
		t.Fatal(err)
	}
	if !utf8.Valid(data) {
		t.Fatal("the document must be valid UTF-8")
	}
	var back facts.Scan
	if err := json.Unmarshal(data, &back); err != nil {
		t.Fatal(err)
	}
	if back.Limitations[0] != "a\ufffdb\ufffd" {
		t.Fatalf("decoded %q, want the replacement character for each invalid byte", back.Limitations[0])
	}
}

func TestJSONKeysAreEscapedToo(t *testing.T) {
	scan := hostileScan()
	scan.Facts = []facts.Fact{{Attrs: map[string]any{"k\u202ey": "v"}}}
	data, err := JSON(scan)
	if err != nil {
		t.Fatal(err)
	}
	if strings.ContainsRune(string(data), '\u202e') || !bytes.Contains(data, []byte(`k\u202ey`)) {
		t.Fatalf("an attribute key must be escaped:\n%s", data)
	}
}

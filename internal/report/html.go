package report

import (
	"bytes"
	"crypto/sha256"
	_ "embed" // the template and the stylesheet are part of the binary
	"encoding/base64"
	"fmt"
	"html/template"
	"strings"

	"github.com/volodymyrdovhan/abri/internal/facts"
)

//go:embed html/report.tmpl
var templateSource string

//go:embed html/report.css
var stylesheet string

// Placeholders of the template source that the stylesheet and its hash replace before parsing.
const (
	stylePlaceholder = "@@STYLE@@"
	hashPlaceholder  = "@@STYLEHASH@@"
)

// reportTemplate is the parsed report. Its source is assembled once from the embedded template and
// stylesheet, both trusted files that ship in the binary: the stylesheet text goes into the style
// element and its SHA-256 into the Content Security Policy, so the policy can never drift from the
// content, and no value is ever converted to an unsafe template type.
var reportTemplate = template.Must(template.New("report").Parse(assembleTemplate(templateSource, stylesheet)))

// styleHash is the Content Security Policy source for the style element.
func styleHash(css string) string {
	sum := sha256.Sum256([]byte(css))
	return "sha256-" + base64.StdEncoding.EncodeToString(sum[:])
}

func assembleTemplate(source, css string) string {
	hash := strings.TrimPrefix(styleHash(css), "sha256-")
	return strings.NewReplacer(stylePlaceholder, css, hashPlaceholder, hash).Replace(source)
}

// HTML renders the scan as one HTML document (spec FR-404 to FR-407): no script, no external
// resource, one stylesheet allowed by its hash. Every inspected string reaches the view model
// through Escape, and html/template escapes it again for the context it lands in.
func HTML(scan facts.Scan) ([]byte, error) {
	return HTMLWithLatest(scan, nil)
}

// HTMLWithLatest adds the results of the latest version check when there are any; with nil it is
// HTML.
func HTMLWithLatest(scan facts.Scan, latest *facts.LatestReport) ([]byte, error) {
	var out bytes.Buffer
	if err := reportTemplate.Execute(&out, newPage(scan).withLatest(latest)); err != nil {
		return nil, fmt.Errorf("rendering the report: %w", err)
	}
	return out.Bytes(), nil
}

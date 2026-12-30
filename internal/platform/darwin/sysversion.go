package darwin

import (
	"bytes"
	"encoding/xml"
	"regexp"
)

var versionPattern = regexp.MustCompile(`^[0-9]+(\.[0-9]+){0,3}$`)

// productVersion reads ProductVersion from an XML property list. It returns "unknown" for a
// file it cannot parse or a value that is not a plain dotted version, so nothing else from the
// file reaches an output.
func productVersion(data []byte) string {
	dec := xml.NewDecoder(bytes.NewReader(data))
	dec.Strict = true
	var lastKey string
	inKey, inString := false, false
	for {
		tok, err := dec.Token()
		if err != nil {
			return "unknown"
		}
		switch t := tok.(type) {
		case xml.StartElement:
			inKey, inString = t.Name.Local == "key", t.Name.Local == "string"
		case xml.EndElement:
			inKey, inString = false, false
		case xml.CharData:
			switch {
			case inKey:
				lastKey = string(t)
			case inString && lastKey == "ProductVersion":
				if v := string(t); versionPattern.MatchString(v) {
					return v
				}
				return "unknown"
			}
		}
	}
}

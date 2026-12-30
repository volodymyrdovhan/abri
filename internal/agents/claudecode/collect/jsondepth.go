package collect

import (
	"bytes"
	"encoding/json"
)

// maxJSONDepth is the deepest nesting of objects and arrays Abri accepts in an inspected
// document (NFR-004). The outermost object is level 1.
const maxJSONDepth = 32

// nestsDeeperThan reports whether a JSON document nests objects or arrays deeper than maxJSONDepth
// levels. A document that is not valid JSON up to the point where the limit is reached is not
// deeper: the decoder reports it as malformed.
func nestsDeeperThan(data []byte) bool {
	dec := json.NewDecoder(bytes.NewReader(data))
	depth := 0
	for {
		tok, err := dec.Token()
		if err != nil {
			return false
		}
		if d, ok := tok.(json.Delim); ok {
			switch d {
			case '{', '[':
				depth++
				if depth > maxJSONDepth {
					return true
				}
			default:
				depth--
			}
		}
	}
}

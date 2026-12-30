package pkgconfig

import (
	"bytes"
	"slices"

	"github.com/pelletier/go-toml/v2/unstable"

	"github.com/volodymyrdovhan/abri/internal/facts"
	"github.com/volodymyrdovhan/abri/internal/latest"
)

// The TOML parser used here hands out slices of the file for every key and value, except for a
// quoted string with an escape, which it copies. A file with a backslash is therefore not parsed,
// and holds PyPI back unread (FR-007, task T-002b).

func parseUV(data []byte, h *latest.Holds) {
	walkTOML(data, h, func(path []string) []string { return path })
}

func parsePyproject(data []byte, h *latest.Holds) {
	// Without these, no key can name uv, so most projects need no parsing.
	if !bytes.Contains(data, []byte("uv")) && !bytes.Contains(data, []byte(`\u`)) && !bytes.Contains(data, []byte(`\U`)) {
		return
	}
	walkTOML(data, h, func(path []string) []string {
		if len(path) >= 2 && path[0] == "tool" && path[1] == "uv" {
			return path[2:]
		}
		return nil
	})
}

// walkTOML checks every setting that within places below uv's configuration.
func walkTOML(data []byte, h *latest.Holds, within func([]string) []string) {
	if bytes.IndexByte(data, '\\') >= 0 {
		h.HoldPyPI(facts.HeldUnreadableConfig)
		return
	}
	var parser unstable.Parser
	parser.Reset(data)
	var table []string
	var visit func(path []string, value *unstable.Node)
	visit = func(path []string, value *unstable.Node) {
		if value.Kind == unstable.InlineTable {
			for it := value.Children(); it.Next(); {
				pair := it.Node()
				visit(append(slices.Clone(path), keyPath(pair)...), pair.Value())
			}
			return
		}
		if value.Kind == unstable.Array {
			for it := value.Children(); it.Next(); {
				if child := it.Node(); child.Kind == unstable.InlineTable {
					visit(path, child)
				}
			}
		}
		if rel := within(path); len(rel) > 0 && !publicSetting(rel, value) {
			h.HoldPyPI(facts.HeldCustomSource)
		}
	}
	for parser.NextExpression() {
		node := parser.Expression()
		switch node.Kind { //nolint:exhaustive // only tables and settings matter here
		case unstable.Table, unstable.ArrayTable:
			table = keyPath(node)
		case unstable.KeyValue:
			visit(append(slices.Clone(table), keyPath(node)...), node.Value())
		}
	}
	if parser.Error() != nil {
		h.HoldPyPI(facts.HeldUnreadableConfig)
	}
}

// keyPath copies the parts of a key; values are never copied.
func keyPath(node *unstable.Node) []string {
	var out []string
	for it := node.Key(); it.Next(); {
		out = append(out, string(it.Node().Data))
	}
	return out
}

// publicSetting says whether a setting leaves the source public: it is no source setting, or its
// value is the public index.
func publicSetting(path []string, value *unstable.Node) bool {
	switch name := path[len(path)-1]; {
	case name == "no-index", name == "find-links":
		return false
	case name == "index-url", name == "extra-index-url", name == "default-index", name == "url" && slices.Contains(path, "index"):
		if value.Kind == unstable.String {
			return isPublic(publicPyPI, value.Data)
		}
		if value.Kind != unstable.Array {
			return false
		}
		for it := value.Children(); it.Next(); {
			if child := it.Node(); child.Kind != unstable.String || !isPublic(publicPyPI, child.Data) {
				return false
			}
		}
		return true
	case name == "index" && value.Kind != unstable.Array:
		return false
	}
	return true
}

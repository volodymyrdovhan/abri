package collect

import (
	"bytes"
	"encoding/binary"
	"encoding/json"
	"io"
	"strings"

	"go.yaml.in/yaml/v3"

	"github.com/volodymyrdovhan/abri/internal/agents/claudecode"
)

// identityScheme is the version of the canonical encoding in this file and of the hash input
// built from it. Any change to what is kept, reduced or dropped bumps it, because identities
// computed under different schemes are never compared (spec FR-510).
const identityScheme = 1

// Node kinds of the canonical tree.
const (
	nodeMap byte = iota + 1
	nodeSeq
	nodeString
	nodeNumber
	nodeBool
	nodeNull
)

// cnode is one value of a front matter block or a JSON file, read once into a shape the encoder
// can walk: mappings keep their source order, and a scalar keeps its text only until the encoder
// has decided what to keep of it.
type cnode struct {
	kind  byte
	text  string
	pairs []cpair
	items []cnode
}

type cpair struct {
	key string
	val cnode
}

// safeStrings are the keys whose string value is kept as written: a name or a version that the
// reports already show. Every other string is opaque.
var safeStrings = map[string]bool{"name": true, "version": true}

// Tokens of the canonical encoding. Every string is length-prefixed, so no value can imitate a
// token.
const (
	tokMap    byte = 'M'
	tokSeq    byte = 'L'
	tokKey    byte = 'k'
	tokOpaque byte = 's'
	tokText   byte = 'v'
	tokNumber byte = 'i'
	tokBool   byte = 'b'
	tokNull   byte = 'n'
	tokForm   byte = 'f'
)

// formStructured stands for a mapping or list found under a credential-named key.
const formStructured = "structured"

// encoder writes the canonical bytes of a tree. Credential-bearing positions become form tokens,
// free text becomes an opaque token, and nothing the file says is written except its structure,
// its booleans and its safe names, so the bytes can be hashed without making a secret guessable
// from the hash (spec FR-309 of phase 3, ADR 0002).
type encoder struct {
	buf   []byte
	names []string
}

func (e *encoder) str(s string) {
	e.buf = binary.AppendUvarint(e.buf, uint64(len(s)))
	e.buf = append(e.buf, s...)
}

// value writes one value. key is the mapping key it sits under, empty in a list or at the root;
// credential is true when that key names a credential. It returns false when a part cannot be
// reduced safely.
func (e *encoder) value(n cnode, key string, credential bool) bool {
	if credential {
		return e.form(n)
	}
	switch n.kind {
	case nodeMap:
		e.buf = append(e.buf, tokMap)
		e.buf = binary.AppendUvarint(e.buf, uint64(len(n.pairs)))
		for _, p := range n.pairs {
			e.buf = append(e.buf, tokKey)
			e.str(p.key)
			if !e.value(p.val, p.key, credentialNamed(normalise(p.key), e.names)) {
				return false
			}
		}
	case nodeSeq:
		e.buf = append(e.buf, tokSeq)
		e.buf = binary.AppendUvarint(e.buf, uint64(len(n.items)))
		for _, item := range n.items {
			if !e.value(item, "", false) {
				return false
			}
		}
	case nodeString:
		if safeStrings[key] {
			e.buf = append(e.buf, tokText)
			e.str(n.text)
		} else {
			e.buf = append(e.buf, tokOpaque)
		}
	case nodeNumber:
		e.buf = append(e.buf, tokNumber)
	case nodeBool:
		e.buf = append(e.buf, tokBool)
		e.str(n.text)
	case nodeNull:
		e.buf = append(e.buf, tokNull)
	default:
		return false
	}
	return true
}

// form writes the form of a value under a credential-named key: whether it is empty, a reference
// to a variable (and which one), a literal, or structured. The value itself and a reference's
// default are never written. A value whose form is ambiguous cannot be reduced safely.
func (e *encoder) form(n cnode) bool {
	form, variable := "", ""
	switch n.kind {
	case nodeString:
		form, variable = valueForm(n.text)
	case nodeNull:
		form = claudecode.FormEmpty
	case nodeMap, nodeSeq:
		form = formStructured
	default:
		form = claudecode.FormLiteral
	}
	if form == claudecode.FormUnknown {
		return false
	}
	e.buf = append(e.buf, tokForm)
	e.str(form)
	e.str(variable)
	return true
}

// encodeTree returns the canonical bytes of a tree, or false when it cannot be reduced safely.
func encodeTree(n cnode, names []string) ([]byte, bool) {
	e := encoder{names: names}
	if !e.value(n, "", false) {
		return nil, false
	}
	return e.buf, true
}

// encodeFrontmatterBlock returns the canonical bytes of a front matter block (the text between
// the two --- lines), or false when it is malformed, not a mapping, or beyond the limits of
// checkNode (aliases, anchors, duplicate keys, custom tags, nesting). An empty block encodes as
// null.
func encodeFrontmatterBlock(block []byte, names []string) ([]byte, bool) {
	var doc yaml.Node
	if err := yaml.Unmarshal(block, &doc); err != nil {
		return nil, false
	}
	if doc.Kind != yaml.DocumentNode || len(doc.Content) != 1 || doc.Content[0].Tag == "!!null" {
		return encodeTree(cnode{kind: nodeNull}, names)
	}
	root := doc.Content[0]
	if root.Kind != yaml.MappingNode || !checkNode(root, 1) {
		return nil, false
	}
	tree, ok := yamlTree(root)
	if !ok {
		return nil, false
	}
	return encodeTree(tree, names)
}

// yamlTree converts a YAML node that checkNode accepted.
func yamlTree(n *yaml.Node) (cnode, bool) {
	switch n.Kind {
	case yaml.MappingNode:
		out := cnode{kind: nodeMap}
		for i := 0; i+1 < len(n.Content); i += 2 {
			val, ok := yamlTree(n.Content[i+1])
			if !ok {
				return cnode{}, false
			}
			out.pairs = append(out.pairs, cpair{key: n.Content[i].Value, val: val})
		}
		return out, true
	case yaml.SequenceNode:
		out := cnode{kind: nodeSeq}
		for _, c := range n.Content {
			item, ok := yamlTree(c)
			if !ok {
				return cnode{}, false
			}
			out.items = append(out.items, item)
		}
		return out, true
	case yaml.ScalarNode:
		switch n.Tag {
		case "!!null":
			return cnode{kind: nodeNull}, true
		case "!!bool":
			return cnode{kind: nodeBool, text: strings.ToLower(n.Value)}, true
		case "!!int", "!!float":
			return cnode{kind: nodeNumber}, true
		default:
			return cnode{kind: nodeString, text: n.Value}, true
		}
	case yaml.DocumentNode, yaml.AliasNode:
		// checkNode refuses aliases, and a document node is never below the root.
	}
	return cnode{}, false
}

// encodeJSON returns the canonical bytes of one JSON document, or false when it is malformed, has
// a repeated key, is nested deeper than maxJSONDepth, or has anything after the document.
func encodeJSON(raw []byte, names []string) ([]byte, bool) {
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	tree, ok := jsonTree(dec, 1)
	if !ok {
		return nil, false
	}
	if _, err := dec.Token(); err != io.EOF {
		return nil, false
	}
	return encodeTree(tree, names)
}

func jsonTree(dec *json.Decoder, depth int) (cnode, bool) {
	tok, err := dec.Token()
	if err != nil {
		return cnode{}, false
	}
	switch t := tok.(type) {
	case json.Delim:
		if depth > maxJSONDepth {
			return cnode{}, false
		}
		if t == '{' {
			return jsonMap(dec, depth)
		}
		return jsonSeq(dec, depth)
	case string:
		return cnode{kind: nodeString, text: t}, true
	case json.Number:
		return cnode{kind: nodeNumber}, true
	case bool:
		text := "false"
		if t {
			text = "true"
		}
		return cnode{kind: nodeBool, text: text}, true
	case nil:
		return cnode{kind: nodeNull}, true
	}
	return cnode{}, false
}

func jsonMap(dec *json.Decoder, depth int) (cnode, bool) {
	out := cnode{kind: nodeMap}
	seen := map[string]bool{}
	for dec.More() {
		keyTok, err := dec.Token()
		key, isString := keyTok.(string)
		if err != nil || !isString || seen[key] {
			return cnode{}, false
		}
		seen[key] = true
		val, ok := jsonTree(dec, depth+1)
		if !ok {
			return cnode{}, false
		}
		out.pairs = append(out.pairs, cpair{key: key, val: val})
	}
	if _, err := dec.Token(); err != nil {
		return cnode{}, false
	}
	return out, true
}

func jsonSeq(dec *json.Decoder, depth int) (cnode, bool) {
	out := cnode{kind: nodeSeq}
	for dec.More() {
		item, ok := jsonTree(dec, depth+1)
		if !ok {
			return cnode{}, false
		}
		out.items = append(out.items, item)
	}
	if _, err := dec.Token(); err != nil {
		return cnode{}, false
	}
	return out, true
}

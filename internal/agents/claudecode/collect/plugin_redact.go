package collect

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"

	"github.com/volodymyrdovhan/abri/internal/agents/claudecode"
)

// protectPluginIdentity removes hash-shaped runs before a value enters ordinary evidence or IDs.
// The same placeholder is used for all values so it does not expose length or equality.
func protectPluginIdentity(value string) string {
	return claudecode.ProtectIdentity(value)
}

// eachPluginField visits object fields in their source order, including duplicate keys. Raw
// values are transient: callers must reduce them before retaining or reporting any value.
func eachPluginField(data []byte, visit func(int, string, json.RawMessage) error) error {
	dec := json.NewDecoder(bytes.NewReader(data))
	token, err := dec.Token()
	if err != nil {
		return err
	}
	if token != json.Delim('{') {
		return errors.New("expected object")
	}
	for position := 0; dec.More(); position++ {
		key, err := dec.Token()
		if err != nil {
			return err
		}
		name, ok := key.(string)
		if !ok {
			return errors.New("expected object key")
		}
		var value json.RawMessage
		if err := dec.Decode(&value); err != nil {
			return err
		}
		if err := visit(position, name, value); err != nil {
			return err
		}
	}
	if _, err := dec.Token(); err != nil {
		return err
	}
	if _, err := dec.Token(); !errors.Is(err, io.EOF) {
		if err == nil {
			return errors.New("trailing data")
		}
		return err
	}
	return nil
}

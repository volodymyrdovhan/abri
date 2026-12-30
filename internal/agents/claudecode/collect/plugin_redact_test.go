package collect

import (
	"encoding/json"
	"reflect"
	"strconv"
	"testing"

	"github.com/volodymyrdovhan/abri/internal/facts"
)

func TestProtectPluginIdentity(t *testing.T) {
	for _, tc := range []struct{ input, want string }{
		{"v1.2.3", "v1.2.3"},
		{"1.1234567", "1.<identity>"},
		{"git/abcdef1/x/ABCDEF0123", "git/<identity>/x/<identity>"},
		{"abcdef", "abcdef"},
		{"abcd123456789g", "<identity>g"},
	} {
		if got := protectPluginIdentity(tc.input); got != tc.want {
			t.Errorf("protectPluginIdentity(%q) = %q, want %q", tc.input, got, tc.want)
		}
	}
}

func TestProtectedPluginIDsUsePosition(t *testing.T) {
	first := protectPluginIdentity("plugin/abcdef0123")
	second := protectPluginIdentity("plugin/fedcba9876")
	if first != second {
		t.Fatal("protected values should use the same placeholder")
	}
	firstID := facts.ShortID("plugin", first, strconv.Itoa(0))
	secondID := facts.ShortID("plugin", second, strconv.Itoa(1))
	if firstID == secondID {
		t.Fatal("distinct source positions must produce distinct IDs")
	}
}

func TestEachPluginFieldSourceOrder(t *testing.T) {
	var positions []int
	var keys []string
	err := eachPluginField([]byte(`{"b":1,"a":2,"b":3}`), func(position int, key string, _ json.RawMessage) error {
		positions = append(positions, position)
		keys = append(keys, key)
		return nil
	})
	if err != nil || !reflect.DeepEqual(keys, []string{"b", "a", "b"}) || !reflect.DeepEqual(positions, []int{0, 1, 2}) {
		t.Fatalf("positions %v, keys %v, error %v", positions, keys, err)
	}
	for _, input := range []string{`[]`, `{"a":1} true`, `{"a":`} {
		if err := eachPluginField([]byte(input), func(int, string, json.RawMessage) error { return nil }); err == nil {
			t.Errorf("accepted malformed object %q", input)
		}
	}
}

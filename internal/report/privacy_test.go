package report

import (
	"reflect"
	"testing"

	"github.com/volodymyrdovhan/abri/internal/facts"
)

// holdsIdentity walks a type through its fields, elements and keys and reports the path to a
// protected identity type, or "".
func holdsIdentity(t reflect.Type, path string, seen map[reflect.Type]bool) string {
	if t == reflect.TypeFor[facts.Identity]() || t == reflect.TypeFor[facts.Identities]() {
		return path
	}
	if seen[t] {
		return ""
	}
	seen[t] = true
	if k := t.Kind(); k == reflect.Pointer || k == reflect.Slice || k == reflect.Array {
		return holdsIdentity(t.Elem(), path+"[]", seen)
	}
	if t.Kind() == reflect.Map {
		if p := holdsIdentity(t.Key(), path+"{key}", seen); p != "" {
			return p
		}
		return holdsIdentity(t.Elem(), path+"{}", seen)
	}
	if t.Kind() == reflect.Struct {
		for i := range t.NumField() {
			f := t.Field(i)
			if p := holdsIdentity(f.Type, path+"."+f.Name, seen); p != "" {
				return p
			}
		}
	}
	return ""
}

// TestViewModelsHoldNoIdentity checks that nothing a renderer is built from can hold a protected
// identity: the scan, the terminal settings and the HTML view model (spec FR-510).
func TestViewModelsHoldNoIdentity(t *testing.T) {
	for name, typ := range map[string]reflect.Type{
		"facts.Scan": reflect.TypeFor[facts.Scan](), "Terminal": reflect.TypeFor[Terminal](), "page": reflect.TypeFor[page](),
	} {
		if p := holdsIdentity(typ, name, map[reflect.Type]bool{}); p != "" {
			t.Errorf("%s can hold a protected identity at %s", name, p)
		}
	}
	// The walk must find an identity where one is.
	type holder struct{ Inner []map[string]facts.Identity }
	if holdsIdentity(reflect.TypeFor[holder](), "holder", map[reflect.Type]bool{}) == "" {
		t.Fatal("the walk does not find a nested identity, so it proves nothing")
	}
}

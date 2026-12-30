package app_test

import (
	"bytes"
	"reflect"
	"testing"

	"github.com/volodymyrdovhan/abri/internal/facts"
)

// identityTypes are the types that hold a protected identity.
var identityTypes = []reflect.Type{reflect.TypeFor[facts.Identity](), reflect.TypeFor[facts.Identities]()}

// holdsIdentity walks a type through its fields, elements and keys and reports the path to a
// protected identity type, or "".
func holdsIdentity(t reflect.Type, path string, seen map[reflect.Type]bool) string {
	for _, id := range identityTypes {
		if t == id {
			return path
		}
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

// TestIdentitiesNotRendered checks that no type a report receives can hold a protected identity,
// so a renderer cannot print one (spec FR-510, SC-506), and that the identities a scan computed
// occur nowhere in its reports, its diagnostics or its own text.
func TestIdentitiesNotRendered(t *testing.T) {
	if p := holdsIdentity(reflect.TypeFor[facts.Scan](), "Scan", map[reflect.Type]bool{}); p != "" {
		t.Fatalf("facts.Scan can hold a protected identity at %s", p)
	}
	// The walk must see an identity where one is: a type that holds one is found.
	if p := holdsIdentity(reflect.TypeFor[facts.AgentResult](), "AgentResult", map[reflect.Type]bool{}); p == "" {
		t.Fatal("the walk does not find the identities an agent result holds, so it proves nothing")
	}

	withIdentities := 0
	for _, r := range renderedFixtures(t) {
		surfaces := map[string][]byte{
			"terminal": []byte(r.terminal), "stderr": []byte(r.stderr), "json": r.json(t), "html": r.html(t),
		}
		for factID, id := range r.identities {
			if id.State() != facts.ContentIdentityObserved {
				continue
			}
			withIdentities++
			for _, secret := range []string{id.ContentHash(), id.InstallCommit()} {
				if secret == "" {
					continue
				}
				for name, surface := range surfaces {
					if bytes.Contains(surface, []byte(secret)) {
						t.Errorf("%s: an identity of fact %s occurs in the %s", r.name, factID, name)
					}
				}
			}
		}
	}
	if withIdentities == 0 {
		t.Fatal("no fixture computed an observed identity, so the search proves nothing")
	}
}

package snapshot

import (
	"regexp"
	"testing"
)

func TestScopeKey(t *testing.T) {
	base := ScopeKey([]string{"/h/a", "/h/b"}, []string{"/p/x", "/p/y"})
	if !regexp.MustCompile(`^[0-9a-f]{16}$`).MatchString(base) {
		t.Fatalf("key = %q, want 16 hex characters", base)
	}
	same := map[string]string{
		"reversed homes":    ScopeKey([]string{"/h/b", "/h/a"}, []string{"/p/x", "/p/y"}),
		"reversed projects": ScopeKey([]string{"/h/a", "/h/b"}, []string{"/p/y", "/p/x"}),
		"repeated homes":    ScopeKey([]string{"/h/a", "/h/b", "/h/a"}, []string{"/p/x", "/p/y"}),
		"repeated projects": ScopeKey([]string{"/h/a", "/h/b"}, []string{"/p/x", "/p/y", "/p/x"}),
	}
	for name, key := range same {
		if key != base {
			t.Errorf("%s changed the key", name)
		}
	}
	differ := map[string]string{
		"another home":        ScopeKey([]string{"/h/a", "/h/c"}, []string{"/p/x", "/p/y"}),
		"another project":     ScopeKey([]string{"/h/a", "/h/b"}, []string{"/p/x", "/p/z"}),
		"a home dropped":      ScopeKey([]string{"/h/a"}, []string{"/p/x", "/p/y"}),
		"a project dropped":   ScopeKey([]string{"/h/a", "/h/b"}, []string{"/p/x"}),
		"no projects":         ScopeKey([]string{"/h/a", "/h/b"}, nil),
		"homes as projects":   ScopeKey(nil, []string{"/h/a", "/h/b", "/p/x", "/p/y"}),
		"a project as a home": ScopeKey([]string{"/h/a", "/h/b", "/p/x"}, []string{"/p/y"}),
	}
	for name, key := range differ {
		if key == base {
			t.Errorf("%s did not change the key", name)
		}
	}
	// Moving a path from one list to the other must change the key even when the flat list of
	// paths stays the same.
	if ScopeKey([]string{"/a"}, []string{"/b"}) == ScopeKey([]string{"/a", "/b"}, nil) {
		t.Error("the split between homes and projects must be part of the key")
	}
	if ScopeKey(nil, nil) == "" {
		t.Error("an empty scope still has a key")
	}
}

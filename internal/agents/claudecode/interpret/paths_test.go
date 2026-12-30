package interpret

import (
	"strings"
	"testing"

	"github.com/volodymyrdovhan/abri/internal/agents/claudecode"
)

var pb = claudecode.PathBases{Home: "/Users/u", SettingsDir: "/Users/u/proj", CwdDir: "/Users/u/proj", SandboxDir: "/Users/u/proj"}

func TestCovers(t *testing.T) {
	const (
		key  = "/Users/u/.ssh/id_ed25519"
		sshD = "/Users/u/.ssh"
		env  = "/Users/u/proj/.env"
		deep = "/Users/u/proj/pkg/api/.env"
	)
	restrict := coverOpts{restrict: true}
	allow := coverOpts{}
	tests := []struct {
		name  string
		entry claudecode.PathEntry
		loc   string
		o     coverOpts
		want  coverage
	}{
		{"recursive home pattern", pb.Rule("~/.ssh/**"), key, restrict, coverFull},
		{"recursive pattern covers the directory itself", pb.Rule("~/.ssh/**"), sshD, restrict, coverFull},
		{"exact file", pb.Rule("~/.ssh/id_ed25519"), key, restrict, coverFull},
		{"a directory name covers what is below", pb.Rule("~/.ssh"), key, restrict, coverFull},
		{"a file below a directory location is partial", pb.Rule("~/.ssh/id_ed25519"), sshD, restrict, coverPartial},
		{"a sibling", pb.Rule("~/.aws/**"), key, restrict, coverNone},
		{"single-segment wildcard", pb.Rule("~/.ssh/id_*"), key, restrict, coverFull},
		{"wildcard that does not match", pb.Rule("~/.ssh/id_rsa*"), key, restrict, coverNone},
		{"absolute", pb.Rule("//Users/u/.ssh/**"), key, restrict, coverFull},
		{"the whole home", pb.Rule("~/**"), key, restrict, coverFull},
		{"bare name matches at the anchor", pb.Rule(".env"), env, restrict, coverFull},
		{"bare name matches at any depth", pb.Rule(".env"), deep, restrict, coverFull},
		{"double star name at any depth", pb.Rule("**/.env"), deep, allow, coverFull},
		{"anchored at the settings source does not go deep", pb.Rule("/.env"), deep, restrict, coverNone},
		{"single directory segment, deny reaches any depth", pb.Rule("pkg/**"), "/Users/u/proj/x/pkg/a", restrict, coverFull},
		{"single directory segment, allow stays at the anchor", pb.Rule("pkg/**"), "/Users/u/proj/x/pkg/a", allow, coverNone},
		{"a project pattern does not reach the home", pb.Rule("**/id_*"), key, restrict, coverNone},
		{"negation is uncertain", pb.Rule("!~/.ssh/id_rsa"), key, restrict, coverUncertain},
		{"an escape is uncertain", pb.Rule(`~/.ssh/id\_*`), key, restrict, coverUncertain},
		{"a rejected pattern is uncertain", pb.Rule("~/.ssh/[id"), key, restrict, coverUncertain},
		{"unknown working directory is uncertain", claudecode.PathBases{Home: "/Users/u"}.Rule(".ssh/**"), key, restrict, coverUncertain},
		{"dot dot without wildcards is resolved", pb.Rule("../.ssh"), key, restrict, coverFull},
		{"dot dot with wildcards is uncertain", pb.Rule("../*/x"), key, restrict, coverUncertain},
		{"case is exact for a restriction", pb.Rule("~/.SSH/**"), key, restrict, coverNone},
		{"case is folded for a widening", pb.Rule("~/.SSH/**"), key, coverOpts{fold: true}, coverFull},
		{"sandbox directory entry covers below", pb.Sandbox("~/.ssh"), key, restrict, coverFull},
		{"sandbox home entry", pb.Sandbox("~/"), key, restrict, coverFull},
		{"sandbox dot is the project", pb.Sandbox("."), env, restrict, coverFull},
		{"sandbox absolute", pb.Sandbox("/Users/u/.ssh"), key, restrict, coverFull},
		{"hostile text with escapes and dot dots matches nothing", pb.Rule("~/\x1b/../../x"), key, restrict, coverNone},
		{"hostile text with brackets is uncertain", pb.Rule("~/\x1b[31m/../../x"), key, restrict, coverUncertain},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := covers(tt.entry, tt.loc, tt.o); got != tt.want {
				t.Errorf("covers(%+v, %q) = %d, want %d", tt.entry, tt.loc, got, tt.want)
			}
		})
	}
}

func TestCoversIsBounded(t *testing.T) {
	long := pb.Rule("~/" + strings.Repeat("**/", 40) + "x")
	if got := covers(long, "/h/a/b/c/d/e/f/g/h/i/j/x", coverOpts{restrict: true}); got != coverUncertain {
		t.Errorf("a pattern with many double stars = %d, want uncertain", got)
	}
	deep := pb.Rule("~/" + strings.Repeat("a/", 40) + "x")
	if got := covers(deep, "/h/a", coverOpts{restrict: true}); got != coverUncertain {
		t.Errorf("a pattern with many segments = %d, want uncertain", got)
	}
}

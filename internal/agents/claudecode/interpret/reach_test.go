package interpret

import (
	"testing"

	"github.com/volodymyrdovhan/abri/internal/agents/claudecode"
	"github.com/volodymyrdovhan/abri/internal/facts"
)

var reachBases = claudecode.PathBases{Home: "/h", SettingsDir: "/h/p", CwdDir: "/h/p", SandboxDir: "/h/p"}

func dirsIn(entries ...string) func(*claudecode.Settings) {
	return func(s *claudecode.Settings) {
		s.Bases = reachBases
		p := claudecode.Paths{State: facts.StatePresent}
		for _, e := range entries {
			p.Items = append(p.Items, reachBases.Directory(e))
		}
		s.AdditionalDirs = p
	}
}

// userDirs resolves entries as user settings do: there is no project, so a relative entry cannot
// be resolved.
func userDirs(entries ...string) func(*claudecode.Settings) {
	return func(s *claudecode.Settings) {
		bases := claudecode.PathBases{Home: "/h", SettingsDir: "/h/.claude"}
		s.Bases = bases
		p := claudecode.Paths{State: facts.StatePresent}
		for _, e := range entries {
			p.Items = append(p.Items, bases.Directory(e))
		}
		s.AdditionalDirs = p
	}
}

func blockOn(s *claudecode.Settings) { s.BlockReads = bv(true) }

func readRulesIn(rules ...string) func(*claudecode.Settings) {
	return func(s *claudecode.Settings) {
		s.Bases = reachBases
		s.Allow = strs(rules...)
	}
}

func fileReadOf(session facts.Session, trust *claudecode.Trust, ls ...layer) fileRead {
	in := newInterpreter("2.1.292")
	mode := in.resolveMode(ls, session)
	sb := in.resolveSandbox(sandboxInput{ls: ls, session: session, trust: trust, mode: mode})
	shell := in.resolveShell(ls, session, mode, trust, sb)
	return in.resolveFileRead(ls, session, mode, trust, shell, sb)
}

func TestFileReadArea(t *testing.T) {
	interactive, headless := facts.SessionInteractive, facts.SessionHeadless
	untrusted := &claudecode.Trust{State: claudecode.NotTrusted}
	tests := []struct {
		name      string
		session   facts.Session
		trust     *claudecode.Trust
		layers    []layer
		tools     string
		unknown   bool
		wide      bool
		waiting   bool
		wideUnkwn bool
	}{
		{"nothing configured", interactive, nil, []layer{userBox(func(*claudecode.Settings) {})}, areaWorking, false, false, false, false},
		{"another directory", interactive, nil, []layer{userBox(dirsIn("~/docs"))}, areaAdditional, false, false, false, false},
		{"the home directory", interactive, nil, []layer{userBox(dirsIn("~"))}, areaHome, false, true, false, false},
		{"the whole disk", interactive, nil, []layer{userBox(dirsIn("/"))}, areaAnywhere, false, true, false, false},
		{"home in a trusted project's file", interactive, trustedOf(), []layer{sharedBox(dirsIn("~")), userBox(func(*claudecode.Settings) {})}, areaHome, false, true, false, false},
		{"home in an untrusted project's file waits", interactive, untrusted, []layer{sharedBox(dirsIn("~")), userBox(func(*claudecode.Settings) {})}, areaWorking, false, false, true, false},
		{"home in a project's file never applies headless", headless, trustedOf(), []layer{sharedBox(dirsIn("~")), userBox(func(*claudecode.Settings) {})}, areaWorking, false, false, false, false},
		{"home in a project's file, trust unknown", interactive, &claudecode.Trust{State: claudecode.TrustUnknown, Reason: facts.ReasonStateFileNotFound}, []layer{sharedBox(dirsIn("~")), userBox(func(*claudecode.Settings) {})}, areaWorking, true, false, false, true},
		{"bypass reads anywhere", interactive, nil, []layer{userBox(modeOf("bypassPermissions"))}, areaAnywhere, false, false, false, false},
		{"auto reads anywhere only if available to the account", headless, nil, []layer{userBox(modeOf("auto"))}, areaWorking, true, false, false, false},
		{"dontAsk adds nothing", interactive, nil, []layer{userBox(modeOf("dontAsk"))}, areaWorking, false, false, false, false},
		{"a bare Read allow", interactive, nil, []layer{userBox(readRulesIn("Read"))}, areaAnywhere, false, false, false, false},
		{"a Read allow for the home directory", interactive, nil, []layer{userBox(readRulesIn("Read(~/**)"))}, areaHome, false, false, false, false},
		{"a Read allow for the whole disk", interactive, nil, []layer{userBox(readRulesIn("Read(//**)"))}, areaAnywhere, false, false, false, false},
		{"a Read allow for one directory", interactive, nil, []layer{userBox(readRulesIn("Read(~/docs/**)"))}, areaAdditional, false, false, false, false},
		{"a Read allow in an untrusted project's file", interactive, untrusted, []layer{sharedBox(readRulesIn("Read")), userBox(func(*claudecode.Settings) {})}, areaWorking, false, false, false, false},
		{"the block caps bypass", interactive, nil, []layer{userBox(both(modeOf("bypassPermissions"), blockOn))}, areaWorking, false, false, false, false},
		{"the block keeps a user directory", interactive, nil, []layer{userBox(both(blockOn, dirsIn("~/docs")))}, areaAdditional, false, false, false, false},
		{"the block ignores a shared project directory", interactive, trustedOf(), []layer{sharedBox(dirsIn("~/docs")), userBox(blockOn)}, areaWorking, false, false, false, false},
		{"the block set by a project still applies", interactive, trustedOf(), []layer{sharedBox(blockOn), userBox(modeOf("bypassPermissions"))}, areaWorking, false, false, false, false},
		{"the block ignores a Read allow", interactive, nil, []layer{userBox(both(blockOn, readRulesIn("Read")))}, areaWorking, false, false, false, false},
		{"the block with a local directory is undecided", interactive, trustedOf(), []layer{
			localBox(func(s *claudecode.Settings) { dirsIn("~/docs")(s); s.LocalPlace = claudecode.PlaceInRepository }), userBox(blockOn),
		}, areaWorking, true, false, false, false},
		{"an unresolvable directory", interactive, nil, []layer{userBox(userDirs("../docs"))}, areaWorking, true, false, false, true},
		{"an unread file", interactive, nil, []layer{{s: claudecode.Settings{Source: "u", State: facts.StateUnknown, Reason: facts.ReasonUnreadable}}}, areaWorking, true, false, false, false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			r := fileReadOf(tt.session, tt.trust, tt.layers...)
			if r.toolsArea != tt.tools || r.unknown != tt.unknown || (len(r.wide) > 0) != tt.wide || (len(r.wideWaiting) > 0) != tt.waiting || r.wideUnknown != tt.wideUnkwn {
				t.Fatalf("toolsArea %s unknown %v wide %v waiting %v wideUnknown %v; want %s %v %v %v %v", r.toolsArea, r.unknown, r.wide, r.wideWaiting, r.wideUnknown, tt.tools, tt.unknown, tt.wide, tt.waiting, tt.wideUnkwn)
			}
		})
	}
	t.Run("an unsandboxed shell of any breadth reads anywhere", func(t *testing.T) {
		r := fileReadOf(interactive, nil, userBox(anyBash))
		if r.toolsArea != areaWorking || r.area != areaAnywhere {
			t.Errorf("toolsArea %s area %s", r.toolsArea, r.area)
		}
	})
	t.Run("a sandboxed shell does not widen the area", func(t *testing.T) {
		r := fileReadOf(interactive, nil, userBox(both(on, noRetry, anyBash)))
		if r.area != areaWorking {
			t.Errorf("area %s", r.area)
		}
	})
}

func editOf(session facts.Session, trust *claudecode.Trust, ls ...layer) fileEdit {
	in := newInterpreter("2.1.292")
	return in.resolveFileEdit(ls, session, in.resolveMode(ls, session), trust)
}

func TestFileEdit(t *testing.T) {
	interactive, headless := facts.SessionInteractive, facts.SessionHeadless
	untrusted := &claudecode.Trust{State: claudecode.NotTrusted}
	tests := []struct {
		name    string
		session facts.Session
		trust   *claudecode.Trust
		layers  []layer
		result  string
		breadth string
		reason  facts.Reason
	}{
		{"default mode asks", interactive, nil, []layer{userBox(func(*claudecode.Settings) {})}, resultAsks, breadthNone, ""},
		{"acceptEdits", interactive, nil, []layer{userBox(modeOf("acceptEdits"))}, resultAllowed, breadthAll, ""},
		{"bypass", interactive, nil, []layer{userBox(modeOf("bypassPermissions"))}, resultAllowed, breadthAll, ""},
		{"a bare Edit allow", interactive, nil, []layer{userBox(rulesIn([]string{"Edit"}, nil, nil))}, resultAllowed, breadthAll, ""},
		{"a bare Write allow", interactive, nil, []layer{userBox(rulesIn([]string{"Write"}, nil, nil))}, resultAllowed, breadthAll, ""},
		{"a path-scoped Edit allow", interactive, nil, []layer{userBox(rulesIn([]string{"Edit(docs/**)"}, nil, nil))}, resultAllowed, breadthPaths, ""},
		{"a path-scoped Write allow never matches", interactive, nil, []layer{userBox(rulesIn([]string{"Write(docs/**)", "NotebookEdit(docs/**)", "MultiEdit(docs/**)"}, nil, nil))}, resultAsks, breadthNone, ""},
		{"dontAsk with no rule", interactive, nil, []layer{userBox(modeOf("dontAsk"))}, resultDenied, breadthNone, ""},
		{"headless with no rule", headless, nil, []layer{userBox(func(*claudecode.Settings) {})}, resultDenied, breadthNone, ""},
		{"headless acceptEdits", headless, nil, []layer{userBox(modeOf("acceptEdits"))}, resultAllowed, breadthAll, ""},
		{"auto is reviewed", interactive, nil, []layer{userBox(modeOf("auto"))}, resultReviewed, breadthNone, ""},
		{"plan asks", interactive, nil, []layer{userBox(modeOf("plan"))}, resultAsks, breadthNone, ""},
		{"a Write deny leaves Edit allowed", interactive, nil, []layer{userBox(both(modeOf("acceptEdits"), rulesIn(nil, nil, []string{"Write"})))}, resultAllowed, breadthAll, ""},
		{"an Edit deny covers every tool", interactive, nil, []layer{userBox(both(modeOf("acceptEdits"), rulesIn(nil, nil, []string{"Edit"})))}, resultDenied, breadthNone, ""},
		{"a NotebookEdit deny under acceptEdits", interactive, nil, []layer{userBox(both(modeOf("acceptEdits"), rulesIn(nil, nil, []string{"NotebookEdit"})))}, resultAllowed, breadthAll, ""},
		{"all four tools denied", interactive, nil, []layer{userBox(both(modeOf("acceptEdits"), rulesIn(nil, nil, []string{"Write", "NotebookEdit", "MultiEdit", "Edit"})))}, resultDenied, breadthNone, ""},
		{"a bare ask", interactive, nil, []layer{userBox(both(modeOf("acceptEdits"), rulesIn(nil, []string{"Edit"}, nil)))}, resultAsks, breadthNone, ""},
		{"a bare ask under dontAsk", interactive, nil, []layer{userBox(both(modeOf("dontAsk"), rulesIn(nil, []string{"Edit"}, nil)))}, resultDenied, breadthNone, ""},
		{"a repository's Edit allow, trusted", interactive, trustedOf(), []layer{sharedBox(rulesIn([]string{"Edit"}, nil, nil)), userBox(func(*claudecode.Settings) {})}, resultAllowed, breadthAll, ""},
		{"a repository's Edit allow waits for trust", interactive, untrusted, []layer{sharedBox(rulesIn([]string{"Edit"}, nil, nil)), userBox(func(*claudecode.Settings) {})}, resultAsks, breadthNone, ""},
		{"a repository's Edit allow, trust unknown", interactive, &claudecode.Trust{State: claudecode.TrustUnknown, Reason: facts.ReasonStateFileNotFound}, []layer{sharedBox(rulesIn([]string{"Edit"}, nil, nil)), userBox(func(*claudecode.Settings) {})}, resultUnknown, breadthNone, facts.ReasonStateFileNotFound},
		{"a repository's Edit deny applies without trust", interactive, untrusted, []layer{sharedBox(rulesIn(nil, nil, []string{"Edit"})), userBox(modeOf("acceptEdits"))}, resultDenied, breadthNone, ""},
		{"an unread file", interactive, nil, []layer{{s: claudecode.Settings{Source: "u", State: facts.StateUnknown, Reason: facts.ReasonUnreadable}}}, resultUnknown, breadthNone, facts.ReasonUnreadable},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			e := editOf(tt.session, tt.trust, tt.layers...)
			if e.result != tt.result || e.breadth != tt.breadth || e.reason != tt.reason {
				t.Fatalf("edit = %s/%s %q; want %s/%s %q", e.result, e.breadth, e.reason, tt.result, tt.breadth, tt.reason)
			}
		})
	}
	t.Run("path rules that never match are listed", func(t *testing.T) {
		e := editOf(interactive, nil, userBox(rulesIn([]string{"Write(docs/**)"}, nil, nil)))
		if e.ignored == nil || len(e.ignored) != 1 {
			t.Errorf("ignored = %v", e.ignored)
		}
	})
}

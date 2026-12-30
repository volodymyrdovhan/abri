package claudecode

import "testing"

var bases = PathBases{Home: "/Users/u", SettingsDir: "/Users/u/proj", CwdDir: "/Users/u/proj", SandboxDir: "/Users/u/proj"}

func TestResolvePathEntry(t *testing.T) {
	user := PathBases{Home: "/Users/u", SettingsDir: "/Users/u/.claude", SandboxDir: "/Users/u/.claude"}
	tests := []struct {
		name                          string
		pc                            PathBases
		rule                          string
		anchor, base, pattern         string
		sandbox, sbAnchor, sbBase, sp string
	}{
		{"absolute", bases, "//etc/hosts", AnchorAbsolute, "/", "etc/hosts", "/etc/hosts", AnchorAbsolute, "/", "etc/hosts"},
		{"home", bases, "~/.ssh/**", AnchorHome, "/Users/u", ".ssh/**", "~/.ssh", AnchorHome, "/Users/u", ".ssh"},
		{"settings source", bases, "/src/**", AnchorSettings, "/Users/u/proj", "src/**", "src", AnchorSettings, "/Users/u/proj", "src"},
		{"user settings source is the config home", user, "/secrets/**", AnchorSettings, "/Users/u/.claude", "secrets/**", ".", AnchorSettings, "/Users/u/.claude", ""},
		{"working directory", bases, "./.env", AnchorCwd, "/Users/u/proj", ".env", "./a/b", AnchorSettings, "/Users/u/proj", "a/b"},
		{"working directory unknown in user settings", user, ".env", AnchorCwd, "", ".env", "/tmp/x", AnchorAbsolute, "/", "tmp/x"},
		{"bare home", bases, "~", AnchorHome, "/Users/u", "", "~", AnchorHome, "/Users/u", ""},
		{"hostile text is kept as written", bases, "~/\x1b[31m/../x", AnchorHome, "/Users/u", "\x1b[31m/../x", "~/\u202ex", AnchorHome, "/Users/u", "\u202ex"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if e := tt.pc.Rule(tt.rule); e.Text != tt.rule || e.Anchor != tt.anchor || e.Base != tt.base || e.Pattern != tt.pattern {
				t.Errorf("Rule(%q) = %+v", tt.rule, e)
			}
			if e := tt.pc.Sandbox(tt.sandbox); e.Anchor != tt.sbAnchor || e.Base != tt.sbBase || e.Pattern != tt.sp {
				t.Errorf("Sandbox(%q) = %+v", tt.sandbox, e)
			}
		})
	}
}

func TestClassifyDirectory(t *testing.T) {
	user := PathBases{Home: "/Users/u", SettingsDir: "/Users/u/.claude"}
	tests := []struct {
		name  string
		pc    PathBases
		entry string
		want  string
	}{
		{"home by tilde", bases, "~", ClassHome},
		{"home by tilde slash", bases, "~/", ClassHome},
		{"home written out", bases, "/Users/u", ClassHome},
		{"home with a dot segment", bases, "/Users/u/./", ClassHome},
		{"home through a parent", bases, "/Users/u/proj/..", ClassHome},
		{"the user roots", bases, "/Users", ClassContainsHome},
		{"the whole disk", bases, "/", ClassContainsHome},
		{"another directory", bases, "~/docs", ClassOther},
		{"a sibling of home", bases, "/Users/other", ClassOther},
		{"a name that only starts like home", bases, "/Users/u2", ClassOther},
		{"relative to the project", bases, "../docs", ClassOther},
		{"relative reaching home", bases, "..", ClassHome},
		{"relative above home", bases, "../..", ClassContainsHome},
		{"relative in user settings", user, "../docs", ClassUnknown},
		{"empty", bases, "", ClassUnknown},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := tt.pc.Directory(tt.entry).Class; got != tt.want {
				t.Errorf("Directory(%q).Class = %q, want %q", tt.entry, got, tt.want)
			}
		})
	}
}

// An absolute path that spells the home as the environment does is below the home.
func TestHomeAsNamed(t *testing.T) {
	b := PathBases{Home: "/Users/ann", HomeAsNamed: "/Users/Ann"}
	for text, want := range map[string]string{
		"/Users/Ann/.ssh/**": "Users/ann/.ssh/**", "/Users/Ann": "Users/ann", "/Users/Anna/x": "Users/Anna/x", "/Users/ann/x": "Users/ann/x", "/etc": "etc",
	} {
		if got := b.Rule("/" + text).Pattern; got != want {
			t.Errorf("rule %s = %s, want %s", text, got, want)
		}
		if got := b.Sandbox(text).Pattern; got != want {
			t.Errorf("sandbox %s = %s, want %s", text, got, want)
		}
	}
	if got := b.Directory("/Users/Ann").Class; got != ClassHome {
		t.Errorf("class %v", got)
	}
}

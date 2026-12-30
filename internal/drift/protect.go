package drift

import (
	"maps"
	"slices"
	"strings"

	"github.com/volodymyrdovhan/abri/internal/agents/reduce"
	"github.com/volodymyrdovhan/abri/internal/facts"
)

// withheldMark starts a saved value that cannot be reduced after the fact. What follows the mark
// is only compared, never shown. Only command and extension values are read as marked.
const withheldMark = "\x00"

// shown is a value as a change report may quote it.
func shown(value string) string {
	if strings.HasPrefix(value, withheldMark) {
		return reduce.UnknownProgram
	}
	return value
}

// sameProgram says whether two commands, of which one is withheld, end in the same name.
func sameProgram(a, b string) bool {
	base := func(s string) string {
		s = strings.TrimPrefix(s, withheldMark)
		return s[strings.LastIndexByte(s, '/')+1:]
	}
	return base(a) == base(b)
}

// entry is what one fact or finding item is about.
type entry struct{ context, subject string }

// protect returns a copy of a scan without the values an older Abri kept and this one does not:
// folders of a program, and launch targets that are a path or a file of this computer. A change
// report quotes both the facts and the finding labels of a saved scan.
func protect(s facts.Scan) facts.Scan {
	launchers := serverLaunchers(s.Facts)
	dirty := map[entry]bool{}
	// hookPrograms maps the unclean commands of hooks, which their capability labels repeat, to
	// what replaces them.
	hookPrograms := map[entry]string{}
	s.Facts = slices.Clone(s.Facts)
	edit := func(i int) map[string]any {
		s.Facts[i].Attrs = maps.Clone(s.Facts[i].Attrs)
		dirty[entry{s.Facts[i].Context, s.Facts[i].Subject}] = true
		return s.Facts[i].Attrs
	}
	for i, f := range s.Facts {
		launcher, _ := f.Attrs["launcher"].(string)
		if pkg, _ := f.Attrs["package"].(string); launcher != "" && pkg != "" && pkg != versionUnknown && !reduce.Reference(launcher, pkg) {
			edit(i)["package"] = versionUnknown
		}
		if command, _ := f.Attrs["command"].(string); !reduce.IsProgramName(command) {
			kept, ok := reduce.RecoverProgram(command)
			if !ok {
				kept = withheldMark + command
			}
			edit(i)["command"] = kept
			if f.Kind == facts.KindHook {
				hookPrograms[entry{f.Context, command}] = kept
			}
		}
		if isServerVersion(f) {
			protectVersion(s.Facts, i, launchers, edit)
		}
	}
	for i, f := range s.Facts {
		label, _ := f.Attrs["extension"].(string)
		if f.Kind != facts.KindExtensionCapability || f.Attrs["extensionKind"] != "hook" {
			continue
		}
		for program, kept := range hookPrograms {
			old := " " + program.subject + " ("
			if program.context == f.Context && strings.Contains(label, old) {
				if strings.HasPrefix(kept, withheldMark) {
					edit(i)["extension"] = withheldMark + label
				} else {
					edit(i)["extension"] = strings.Replace(label, old, " "+kept+" (", 1)
				}
				break
			}
		}
	}
	s.Findings = slices.Clone(s.Findings)
	for i, f := range s.Findings {
		s.Findings[i].Items = slices.Clone(f.Items)
		for j, item := range f.Items {
			// The subject names the file and the entry, which every report shows.
			if dirty[entry{f.Context, item.Subject}] {
				s.Findings[i].Items[j].Label = item.Subject
			}
		}
	}
	return s
}

// serverKey joins a version record to its server: the same context, name and source files, which
// tells two scopes of one server name apart.
func serverKey(f facts.Fact, subject string) string {
	key := []string{f.Context, subject}
	for _, ref := range f.Evidence.Sources {
		key = append(key, ref.Source, ref.Key)
	}
	return strings.Join(key, "\x00")
}

func serverLaunchers(all []facts.Fact) map[string]string {
	out := map[string]string{}
	for _, f := range all {
		if launcher, _ := f.Attrs["launcher"].(string); f.Kind == facts.KindMCPServer && launcher != "" {
			out[serverKey(f, f.Subject)] = launcher
		}
	}
	return out
}

// protectVersion checks an MCP server's version record against its launcher and gives an older
// record the ecosystem it did not keep. A version that cannot be checked is not shown.
func protectVersion(all []facts.Fact, i int, launchers map[string]string, edit func(int) map[string]any) {
	f := all[i]
	of, _ := f.Attrs["of"].(string)
	launcher := launchers[serverKey(f, of)]
	if launcher == "" {
		switch ecosystemOf(f) {
		case "npm":
			launcher = "npx"
		case "python":
			launcher = "uvx"
		case "go", "docker":
			launcher = ecosystemOf(f)
		}
	}
	reference, _ := f.Attrs["version"].(string)
	switch {
	case reference == "":
	case launcher == "" || !reduce.Reference(launcher, reference):
		attrs := edit(i)
		attrs["version"], attrs["state"], attrs["reason"] = "", versionUnknown, string(facts.ReasonUnsupported)
		delete(attrs, "ecosystem")
	case ecosystemOf(f) == "":
		all[i].Attrs = maps.Clone(f.Attrs)
		all[i].Attrs["ecosystem"] = reduce.Ecosystem(launcher)
	}
}

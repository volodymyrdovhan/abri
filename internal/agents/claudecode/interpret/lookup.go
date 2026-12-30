package interpret

import (
	"github.com/volodymyrdovhan/abri/internal/agents/claudecode"
	"github.com/volodymyrdovhan/abri/internal/agents/reduce"
	"github.com/volodymyrdovhan/abri/internal/facts"
)

// noteUse records a launch command that names a package runner, with the names of the variables
// its entry and every settings env block of the context set, whether or not a block applies (spec
// v0.1-12 FR-006). It adds no fact: the list is read only by the latest version check.
func (in interpreter) noteUse(command string, args []string, shell bool, ls []layer, managed claudecode.Managed, env []claudecode.EnvEntry, workingDirectory, unreadEntry bool) {
	if in.uses == nil {
		return
	}
	use, ok := reduce.Lookup(command, args, in.opt.PackageRunners, shell)
	if !ok {
		return
	}
	use.WorkingDirectory = workingDirectory
	use.UnreadEnvironment = unreadEntry || managed.EnvUnread
	for _, e := range env {
		use.EnvNames = append(use.EnvNames, e.Name)
	}
	for _, l := range ls {
		use.UnreadEnvironment = use.UnreadEnvironment || l.s.State == facts.StateUnknown || l.s.EnvState == facts.StateUnknown
		for _, e := range l.s.Env {
			use.EnvNames = append(use.EnvNames, e.Name)
		}
	}
	*in.uses = append(*in.uses, use)
}

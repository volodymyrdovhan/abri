package collect

import (
	"bytes"
	"errors"

	"github.com/volodymyrdovhan/abri/internal/agents/claudecode"
	"github.com/volodymyrdovhan/abri/internal/facts"
	"github.com/volodymyrdovhan/abri/internal/safefs"
)

// memoryLaunchLimit is the size over which Claude Code does not load a launch-time memory file
// (research C74). Only the fact that a file is over it is kept, never a length.
const memoryLaunchLimit = 4 << 20

// bodyRequest says what to look for in one file.
type bodyRequest struct {
	// names are the credential-name patterns for reducing frontmatter configuration.
	names []string
}

// bodyResult is what is kept of one file after it was read once: no text, length or hash (its
// identity is an opaque value that prints as a constant and goes only to the collector's table). Imports
// holds the first maxImportsPerFile+1 import tokens and ImportTotal their exact number; their
// written paths live only until the collector has resolved them. The scan covers every kind of
// file, so a file reached by two names as different kinds keeps what each needs; reduceBody picks
// the parts that belong to the kind it is asked for.
type bodyResult struct {
	State           facts.State
	Reason          facts.Reason
	OverLaunchLimit bool
	Frontmatter     claudecode.Frontmatter
	Occurrences     []claudecode.Occurrence
	Classes         []claudecode.ClassCount
	Markers         markerScan
	Imports         []importToken
	ImportTotal     int
	// Canonical is the link-free path the file was read as, the key of the read-once map. Cached
	// says the result is the earlier one for a file reached again by another name.
	Canonical string
	Cached    bool
	// identity is the file's protected content identity (spec FR-510). It is an opaque value that
	// prints as a constant; it moves only into the collector's table, never onto an Instruction.
	identity facts.Identity
}

// hasMarkers and hasImports say which kinds of file report markers and imports.
func hasMarkers(kind string) bool {
	return kind == claudecode.InstructionSkill || kind == claudecode.InstructionCommand
}

func hasImports(kind string) bool { return kind != claudecode.InstructionAgent }

// scanBody runs every scan over one file's bytes and returns only the reduced results. It does
// no I/O, so what it may keep is what its result type can hold.
func scanBody(data []byte, req bodyRequest) bodyResult {
	res := bodyResult{State: facts.StatePresent, OverLaunchLimit: len(data) > memoryLaunchLimit, identity: fileIdentity(data, req.names)}
	res.Frontmatter = readFrontmatter(data, kindAny, "", false, req.names)
	_, bodyStart, _, _ := splitFrontmatter(data)
	res.Occurrences, res.Classes = scanCodePoints(data)
	res.Occurrences, res.Classes = withEscapes(res.Occurrences, res.Classes, frontmatterEscapes(data))
	text := string(data[bodyStart:])
	first := 1 + bytes.Count(data[:bodyStart], []byte("\n"))
	res.Markers = scanMarkers(text, first)
	res.Imports, res.ImportTotal = scanImports(text, first)
	return res
}

// bodyReader opens each instruction file at most once. Every read goes through a verified root:
// the file is resolved to its link-free path without being opened, looked up in the map of files
// already read, checked against the protected locations, and only then opened with the identity
// check of safefs.ReadResolved (spec FR-3C08, plan "Guarded read").
type bodyReader struct {
	deny func(abs string) bool
	done map[string]bodyResult
}

func newBodyReader(deny func(string) bool) *bodyReader {
	return &bodyReader{deny: deny, done: map[string]bodyResult{}}
}

// read returns the reduced content of rel inside root. A file that is protected is not opened.
func (b *bodyReader) read(root *safefs.VerifiedRoot, rel string, req bodyRequest) bodyResult {
	resolved, err := root.Resolve(rel)
	if err != nil {
		state, reason := stateFor(err)
		return bodyResult{State: state, Reason: reason}
	}
	key := resolved.Path()
	if b.deny != nil && b.deny(key) {
		return bodyResult{State: facts.StateUnknown, Reason: facts.ReasonProtectedTarget, Canonical: key}
	}
	if resolved.Links() > 1 {
		// Another name of this inode may be a credential file that no path check can see.
		return bodyResult{State: facts.StateUnknown, Reason: facts.ReasonHardLinked, Canonical: key}
	}
	// A file is known by what the system calls it, so two spellings of a path (letter
	// case on a case-insensitive volume) are read once.
	id := resolved.Identity()
	if id == "" {
		id = key
	}
	if earlier, ok := b.done[id]; ok {
		earlier.Cached = true
		return earlier
	}
	var res bodyResult
	if data, err := root.ReadResolved(resolved); err != nil {
		state, reason := stateFor(err)
		if errors.Is(err, safefs.ErrChanged) || state == facts.StateNotFound {
			// The file was there a moment ago, so a missing one is a change, not an absence.
			state, reason = facts.StateUnknown, facts.ReasonChangedAfterCheck
		}
		res = bodyResult{State: state, Reason: reason}
	} else {
		res = scanBody(data, req)
		if holdsSecrets(key) {
			res.identity = facts.NewIdentity(facts.ContentIdentityUnknown, facts.IdentityReasonConfiguration, "", "")
		}
	}
	res.Canonical = key
	b.done[id] = res
	return res
}

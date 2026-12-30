package main

import (
	"embed"
	"io/fs"
	"sync"
	"sync/atomic"
	"testing"

	"github.com/volodymyrdovhan/abri/internal/app"
	"github.com/volodymyrdovhan/abri/internal/rulepack"
	"github.com/volodymyrdovhan/abri/internal/rules"
	rulefiles "github.com/volodymyrdovhan/abri/rules"
)

// Loading and compiling the shipped pack is about half the work of a scan, and several times that
// under the race detector, so the harness shares one copy between its scans.
var (
	// freshRules makes every harness scan load and compile the pack itself.
	freshRules atomic.Bool

	sharedRulePack = sync.OnceValues(func() (rules.PackDefinition, error) {
		return rulepack.Loader{FS: rulefiles.Files}.Load()
	})
	sharedRuleEngine = sync.OnceValues(func() (*rules.Engine, error) {
		pack, err := sharedRulePack()
		if err != nil {
			return nil, err
		}
		return rules.Compile(pack)
	})
)

type loadedPack struct{}

func (loadedPack) Load() (rules.PackDefinition, error) { return sharedRulePack() }

// preparedShippedPack serves the embedded pack only: a test that gives another file system has it
// loaded and compiled as usual.
func preparedShippedPack(f fs.FS) (app.RuleSource, compiler, bool) {
	if _, ok := f.(embed.FS); !ok || freshRules.Load() {
		return nil, nil, false
	}
	return loadedPack{}, func(rules.PackDefinition) (*rules.Engine, error) { return sharedRuleEngine() }, true
}

// TestPreparedPackIsTheShippedOne guards the sharing itself: a scan with the shared copy and one
// that loads the pack print the same report.
func TestPreparedPackIsTheShippedOne(t *testing.T) {
	h := newHarness(t)
	h.settings(t, `{"permissions": {"defaultMode": "bypassPermissions"}}`)
	code, stdout, stderr := h.run("scan", "--json", "-")
	h.d.prepared = nil
	freshCode, freshStdout, freshStderr := h.run("scan", "--json", "-")
	if code != freshCode || stdout != freshStdout || stderr != freshStderr {
		t.Errorf("shared pack: exit %d, fresh pack: exit %d; output differs: %t", code, freshCode, stdout != freshStdout || stderr != freshStderr)
	}
}

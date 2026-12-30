package app_test

import (
	"errors"
	"reflect"
	"sync"
	"testing"

	"github.com/volodymyrdovhan/abri/internal/rulepack"
	"github.com/volodymyrdovhan/abri/internal/rules"
	rulefiles "github.com/volodymyrdovhan/abri/rules"
)

// Loading and compiling the shipped pack is about half the work of a scan, and several times that
// under the race detector, so the fixture scans share one copy.
var (
	sharedPack = sync.OnceValues(func() (rules.PackDefinition, error) {
		return rulepack.Loader{FS: rulefiles.Files}.Load()
	})
	sharedEngine = sync.OnceValues(func() (*rules.Engine, error) {
		pack, err := sharedPack()
		if err != nil {
			return nil, err
		}
		return rules.Compile(pack)
	})
)

type loadedPack struct{}

func (loadedPack) Load() (rules.PackDefinition, error) { return sharedPack() }

func compiledPack(rules.PackDefinition) (*rules.Engine, error) { return sharedEngine() }

// sharedPackUnchanged reports a test or a scan that wrote into the shared pack, which every later
// scan would have read.
func sharedPackUnchanged() error {
	shared, err := sharedPack()
	if err != nil {
		return err
	}
	fresh, err := rulepack.Loader{FS: rulefiles.Files}.Load()
	if err != nil {
		return err
	}
	if !reflect.DeepEqual(shared, fresh) {
		return errors.New("the shared rule pack was changed during the tests")
	}
	return nil
}

// TestPackLoadsAreIdentical loads and compiles the shipped pack side by side: the scans here share
// one copy, so this is where a load or a compile that varies, or races with another, shows.
func TestPackLoadsAreIdentical(t *testing.T) {
	want, err := sharedPack()
	if err != nil {
		t.Fatal(err)
	}
	engine, err := sharedEngine()
	if err != nil {
		t.Fatal(err)
	}
	for range 4 {
		t.Run("load", func(t *testing.T) {
			t.Parallel()
			pack, err := rulepack.Loader{FS: rulefiles.Files}.Load()
			if err != nil {
				t.Fatal(err)
			}
			if !reflect.DeepEqual(pack, want) {
				t.Error("two loads of the pack differ")
			}
			got, err := rules.Compile(pack)
			if err != nil {
				t.Fatal(err)
			}
			if !reflect.DeepEqual(got.Catalogue(), engine.Catalogue()) {
				t.Error("two compiles of the pack list different rules")
			}
		})
	}
}

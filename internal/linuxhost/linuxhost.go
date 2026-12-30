// Package linuxhost is what Linux support adds at wiring time: the rule files themselves name
// macOS only.
package linuxhost

import (
	"slices"

	"github.com/volodymyrdovhan/abri/internal/platform"
	"github.com/volodymyrdovhan/abri/internal/rules"
)

// Source loads a rule pack.
type Source interface {
	Load() (rules.PackDefinition, error)
}

// Rules is a source whose rules apply on Linux too.
func Rules(source Source) Source { return onLinux{source} }

type onLinux struct{ source Source }

// Load adds Linux to the platforms of every rule.
func (s onLinux) Load() (rules.PackDefinition, error) {
	pack, err := s.source.Load()
	if err != nil {
		return pack, err
	}
	for i := range pack.Rules {
		applies := &pack.Rules[i].Applies
		applies.Platforms = append(slices.Clone(applies.Platforms), string(platform.Linux))
	}
	return pack, nil
}

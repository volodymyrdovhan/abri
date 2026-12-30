// Package rulepack reads the embedded rule pack: rule files, the pack version and the pack's data
// lists. It bounds and strictly decodes each file and returns plain values for the rule engine.
package rulepack

import (
	"errors"
	"fmt"
	"io/fs"
	"path"
	"slices"
	"strings"

	"github.com/volodymyrdovhan/abri/internal/facts"
	"github.com/volodymyrdovhan/abri/internal/rules"
)

// maxFileBytes bounds one rule-pack file.
const maxFileBytes = 1 << 20

// Loader reads a rule pack from a file system laid out as the repository's rules/ directory.
type Loader struct {
	FS fs.FS
}

// Load reads and decodes the pack. Any problem fails the whole load and names the file.
func (l Loader) Load() (rules.PackDefinition, error) {
	var pack rules.PackDefinition
	version, err := l.read("VERSION")
	if err != nil {
		return pack, err
	}
	pack.Version = strings.TrimSpace(string(version))
	if _, ok := rules.ParseVersion(pack.Version); !ok {
		return pack, fmt.Errorf("rule pack VERSION %q is not a dotted-numeric version", pack.Version)
	}

	files, err := fs.Glob(l.FS, "*/*.yaml")
	if err != nil {
		return pack, fmt.Errorf("rule pack: %w", err)
	}
	for _, name := range files {
		if strings.HasPrefix(name, "data/") {
			continue
		}
		data, err := l.read(name)
		if err != nil {
			return pack, err
		}
		var d rules.Definition
		if err := decodeStrict(data, &d); err != nil {
			return pack, fmt.Errorf("rule file %s: %w", name, err)
		}
		if want := strings.TrimSuffix(path.Base(name), ".yaml"); d.ID != want {
			return pack, fmt.Errorf("rule file %s: id %q does not match the file name", name, d.ID)
		}
		pack.Rules = append(pack.Rules, d)
	}
	if len(pack.Rules) == 0 {
		return pack, errors.New("rule pack: no rule files")
	}

	pack.Data, err = l.data()
	return pack, err
}

func (l Loader) data() (facts.PackData, error) {
	var d facts.PackData
	lists := []struct {
		file, key string
		into      *[]string
	}{
		{"data/launchers.yaml", "launchers", &d.Launchers},
		{"data/package-runners.yaml", "programs", &d.PackageRunners},
		{"data/credential-names.yaml", "patterns", &d.CredentialNames},
		{"data/feature-flag-variables.yaml", "variables", &d.FeatureFlagVariables},
		{"data/update-variables.yaml", "variables", &d.UpdateVariables},
		{"data/plugin-update-variables.yaml", "variables", &d.PluginUpdateVariables},
	}
	for _, list := range lists {
		raw, err := l.read(list.file)
		if err != nil {
			return d, err
		}
		values := map[string][]string{}
		if err := decodeStrict(raw, &values); err != nil {
			return d, fmt.Errorf("rule pack data %s: %w", list.file, err)
		}
		got, ok := values[list.key]
		if !ok || len(values) != 1 || len(got) == 0 {
			return d, fmt.Errorf("rule pack data %s: want one non-empty list %q", list.file, list.key)
		}
		*list.into = got
	}
	if err := l.fileReaders(&d); err != nil {
		return d, err
	}
	if err := l.sensitiveLocations(&d); err != nil {
		return d, err
	}
	return d, l.changeDirections(&d)
}

// fileReaders decodes data/file-readers.yaml, one non-empty list "programs".
func (l Loader) fileReaders(d *facts.PackData) error {
	const file = "data/file-readers.yaml"
	raw, err := l.read(file)
	if err != nil {
		return err
	}
	var doc struct {
		Programs []string `yaml:"programs"`
	}
	if err := decodeStrict(raw, &doc); err != nil {
		return fmt.Errorf("rule pack data %s: %w", file, err)
	}
	if len(doc.Programs) == 0 {
		return fmt.Errorf("rule pack data %s: want one non-empty list %q", file, "programs")
	}
	d.FileReaders = doc.Programs
	return nil
}

// sensitiveLocations decodes data/sensitive-locations.yaml and refuses an entry that could name a
// path outside its anchor or that has an unknown anchor or kind.
func (l Loader) sensitiveLocations(d *facts.PackData) error {
	const file = "data/sensitive-locations.yaml"
	raw, err := l.read(file)
	if err != nil {
		return err
	}
	var doc struct {
		Locations []struct {
			Category string `yaml:"category"`
			Label    string `yaml:"label"`
			Anchor   string `yaml:"anchor"`
			Path     string `yaml:"path"`
			Kind     string `yaml:"kind"`
		} `yaml:"locations"`
	}
	if err := decodeStrict(raw, &doc); err != nil {
		return fmt.Errorf("rule pack data %s: %w", file, err)
	}
	if len(doc.Locations) == 0 {
		return fmt.Errorf("rule pack data %s: want one non-empty list %q", file, "locations")
	}
	for i, loc := range doc.Locations {
		switch {
		case loc.Category == "" || loc.Label == "":
			return fmt.Errorf("rule pack data %s: location %d needs a category and a label", file, i)
		case loc.Anchor != "home" && loc.Anchor != "project":
			return fmt.Errorf("rule pack data %s: location %d has anchor %q, want home or project", file, i, loc.Anchor)
		case loc.Kind != "file" && loc.Kind != "dir":
			return fmt.Errorf("rule pack data %s: location %d has kind %q, want file or dir", file, i, loc.Kind)
		case loc.Path == "" || strings.HasPrefix(loc.Path, "/") || path.Clean(loc.Path) != loc.Path ||
			loc.Path == ".." || strings.HasPrefix(loc.Path, "../"):
			return fmt.Errorf("rule pack data %s: location %d has path %q, want a clean relative path", file, i, loc.Path)
		}
		d.SensitiveLocations = append(d.SensitiveLocations, facts.SensitiveLocation{
			Category: loc.Category, Label: loc.Label, Anchor: loc.Anchor, Path: loc.Path, Kind: loc.Kind,
		})
	}
	return nil
}

// changeDirections decodes data/change-directions.yaml, the table of what a change means for the
// change report. A kind that is not a fact kind, a direction outside the enum, an empty or
// repeating order, an attribute that says nothing or says two things, or a repeated key refuses
// the load (spec FR-518, epic FR-028).
func (l Loader) changeDirections(d *facts.PackData) error {
	const file = "data/change-directions.yaml"
	raw, err := l.read(file)
	if err != nil {
		return err
	}
	var doc struct {
		Kinds map[string]struct {
			Added      string `yaml:"added"`
			Removed    string `yaml:"removed"`
			Attributes map[string]struct {
				Order   []string `yaml:"order"`
				Neutral bool     `yaml:"neutral"`
				Ordered bool     `yaml:"ordered"`
			} `yaml:"attributes"`
		} `yaml:"kinds"`
	}
	if err := decodeStrict(raw, &doc); err != nil {
		return fmt.Errorf("rule pack data %s: %w", file, err)
	}
	if len(doc.Kinds) == 0 {
		return fmt.Errorf("rule pack data %s: want one non-empty map %q", file, "kinds")
	}
	known := facts.Kinds()
	table := facts.ChangeDirections{Kinds: make(map[string]facts.KindDirections, len(doc.Kinds))}
	for kind, k := range doc.Kinds {
		if !slices.Contains(known, kind) {
			return fmt.Errorf("rule pack data %s: %q is not a fact kind", file, kind)
		}
		added, err := direction(k.Added)
		if err != nil {
			return fmt.Errorf("rule pack data %s: kind %s added: %w", file, kind, err)
		}
		removed, err := direction(k.Removed)
		if err != nil {
			return fmt.Errorf("rule pack data %s: kind %s removed: %w", file, kind, err)
		}
		attrs := make(map[string]facts.AttributeDirection, len(k.Attributes))
		for name, a := range k.Attributes {
			if err := checkAttribute(a.Order, a.Neutral, a.Ordered); err != nil {
				return fmt.Errorf("rule pack data %s: kind %s attribute %s: %w", file, kind, name, err)
			}
			attrs[name] = facts.AttributeDirection{Order: a.Order, Neutral: a.Neutral, Ordered: a.Ordered}
		}
		table.Kinds[kind] = facts.KindDirections{Added: added, Removed: removed, Attributes: attrs}
	}
	d.ChangeDirections = table
	return nil
}

// direction reads an added or removed value; an omitted one is unknown.
func direction(s string) (facts.Direction, error) {
	if s == "" {
		return facts.DirectionUnknown, nil
	}
	if !slices.Contains(facts.Directions(), s) {
		return "", fmt.Errorf("%q is not a direction", s)
	}
	return facts.Direction(s), nil
}

// checkAttribute refuses an attribute that declares nothing, an empty or repeating order, or an
// order together with neutral or ordered.
func checkAttribute(order []string, neutral, ordered bool) error {
	switch {
	case order == nil && !neutral && !ordered:
		return errors.New("declares nothing: want order, neutral or ordered")
	case neutral && (order != nil || ordered):
		return errors.New("neutral cannot be combined with order or ordered")
	case order != nil && len(order) == 0:
		return errors.New("order is empty")
	case len(slices.Compact(slices.Sorted(slices.Values(order)))) != len(order):
		return errors.New("order repeats a value")
	}
	return nil
}

func (l Loader) read(name string) ([]byte, error) {
	info, err := fs.Stat(l.FS, name)
	if err != nil {
		return nil, fmt.Errorf("rule pack %s: %w", name, err)
	}
	if info.Size() > maxFileBytes {
		return nil, fmt.Errorf("rule pack %s: larger than %d bytes", name, maxFileBytes)
	}
	data, err := fs.ReadFile(l.FS, name)
	if err != nil {
		return nil, fmt.Errorf("rule pack %s: %w", name, err)
	}
	return data, nil
}

package collect

import (
	"slices"
	"testing"

	"github.com/volodymyrdovhan/abri/internal/agents/claudecode"
)

func TestHomeResolution(t *testing.T) {
	const def = "/Users/test/.claude"
	tests := []struct {
		name       string
		configDirs []string
		env        map[string]string
		selected   []string
		candidates []string
	}{
		{"default home", nil, nil, []string{def}, nil},
		{"CLAUDE_CONFIG_DIR", nil, map[string]string{"CLAUDE_CONFIG_DIR": "/Users/test/.claude-personal"}, []string{"/Users/test/.claude-personal"}, []string{def}},
		{"relative CLAUDE_CONFIG_DIR is ignored", nil, map[string]string{"CLAUDE_CONFIG_DIR": "relative"}, []string{def}, nil},
		{"--config-dir replaces the choice", []string{"/a", "/b", "/a"}, map[string]string{"CLAUDE_CONFIG_DIR": "/c"}, []string{"/a", "/b"}, []string{def, "/c"}},
		{"--config-dir naming the default", []string{def}, nil, []string{def}, nil},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			c := chooseHomes(tt.configDirs, tt.env[claudecode.ConfigDirVariable], def)
			if !slices.Equal(c.selected, tt.selected) || !slices.Equal(c.candidates, tt.candidates) {
				t.Fatalf("selected %v, candidates %v; want %v, %v", c.selected, c.candidates, tt.selected, tt.candidates)
			}
		})
	}
}

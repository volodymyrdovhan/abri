package reduce

import (
	"slices"
	"testing"
)

// A positional word made only of letters may be a secret, so only words Abri knows are kept.
func TestWords(t *testing.T) {
	r := Reduced
	tests := []struct{ words, want []string }{
		{[]string{"curl", "mysecret"}, []string{"curl", r}},
		{[]string{"sshpass", "-p", "mysecret", "ssh"}, []string{"sshpass", "-p", r, "ssh"}},
		{[]string{"deploy-tool", "my.secret", "abc/def"}, []string{"deploy-tool", r, r}},
		{[]string{"git", "push", "origin", "main"}, []string{"git", "push", "origin", "main"}},
		{[]string{"sudo", "docker", "compose", "up", "-d"}, []string{"sudo", "docker", "compose", "up", "-d"}},
		{[]string{"rm", "-rf", "./build", "~/tmp", "/opt/x", "."}, []string{"rm", "-rf", "./build", "~/tmp", "/opt/x", "."}},
		{[]string{"python3", "scripts/snapshot.py"}, []string{"python3", "scripts/snapshot.py"}},
	}
	for _, tt := range tests {
		if got := Words(tt.words); !slices.Equal(got, tt.want) {
			t.Errorf("Words(%q) = %q, want %q", tt.words, got, tt.want)
		}
	}
}

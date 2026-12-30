package collect

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// APFS finds a key folder under Unicode variants of its name, so an import of one opens nothing.
func TestUnicodeCaseVariantImport(t *testing.T) {
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "s"), nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(filepath.Join(dir, "\u017f")); err != nil {
		t.Skipf("this volume tells the names apart: %v", err)
	}
	for target, file := range map[string]string{".\u017f\u017fh/k.md": ".ssh/k.md", ".docker/con\ufb01g.json": ".docker/config.json"} {
		for _, p := range importsOpened(t, target, file, false) {
			if strings.HasSuffix(p, filepath.Base(file)) || strings.HasSuffix(p, filepath.Base(target)) {
				t.Errorf("opened %q", p)
			}
		}
	}
}

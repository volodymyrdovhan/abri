// Package schematest validates the documents Abri writes against the published schemas. It is for
// tests only: no non-test package imports it, so the binary carries no schema library.
package schematest

import (
	"bytes"
	"os"
	"path/filepath"
	"regexp"
	"testing"

	"github.com/santhosh-tekuri/jsonschema/v6"
)

// snapshotName is the name of a final snapshot file (spec FR-521). It is repeated here because the
// snapshot package's own tests import this one.
var snapshotName = regexp.MustCompile(`^snapshot-\d{8}T\d{6}\.\d{9}Z-\d{3}\.json$`)

// schemaDir finds the repository's schema folder by walking up from the test's working directory
// to the module root, so it works for test binaries built elsewhere and run on the host.
func schemaDir(t testing.TB) string {
	t.Helper()
	dir, err := os.Getwd()
	if err != nil {
		t.Fatal(err)
	}
	for {
		if _, err := os.Stat(filepath.Join(dir, "go.mod")); err == nil {
			return filepath.Join(dir, "schema")
		}
		parent := filepath.Dir(dir)
		if parent == dir {
			t.Fatal("schematest: no go.mod above the working directory")
		}
		dir = parent
	}
}

// SnapshotSchema compiles the snapshot schema together with the scan schema it refers to.
func SnapshotSchema(t testing.TB) *jsonschema.Schema {
	t.Helper()
	dir := schemaDir(t)
	compiler := jsonschema.NewCompiler()
	scan, err := os.ReadFile(filepath.Join(dir, "scan-2.schema.json")) //nolint:gosec // G304: a test helper reads the repository's own schema
	if err != nil {
		t.Fatal(err)
	}
	doc, err := jsonschema.UnmarshalJSON(bytes.NewReader(scan))
	if err != nil {
		t.Fatal(err)
	}
	if err := compiler.AddResource("urn:abri:schema:scan:2", doc); err != nil {
		t.Fatal(err)
	}
	schema, err := compiler.Compile(filepath.Join(dir, "snapshot-2.schema.json"))
	if err != nil {
		t.Fatal(err)
	}
	return schema
}

// ChangesSchema compiles the schema of the `abri diff` document together with the scan schema it
// refers to.
func ChangesSchema(t testing.TB) *jsonschema.Schema {
	t.Helper()
	dir := schemaDir(t)
	compiler := jsonschema.NewCompiler()
	scan, err := os.ReadFile(filepath.Join(dir, "scan-2.schema.json")) //nolint:gosec // G304: a test helper reads the repository's own schema
	if err != nil {
		t.Fatal(err)
	}
	doc, err := jsonschema.UnmarshalJSON(bytes.NewReader(scan))
	if err != nil {
		t.Fatal(err)
	}
	if err := compiler.AddResource("urn:abri:schema:scan:2", doc); err != nil {
		t.Fatal(err)
	}
	schema, err := compiler.Compile(filepath.Join(dir, "changes-2.schema.json"))
	if err != nil {
		t.Fatal(err)
	}
	return schema
}

// ReportSchema compiles the schema of the document `scan --check-latest` writes, which refers to
// the scan schema.
func ReportSchema(t testing.TB) *jsonschema.Schema {
	t.Helper()
	dir := schemaDir(t)
	scan, err := os.ReadFile(filepath.Join(dir, "scan-2.schema.json")) //nolint:gosec // G304: a test helper reads the repository's own schema
	if err != nil {
		t.Fatal(err)
	}
	doc, err := jsonschema.UnmarshalJSON(bytes.NewReader(scan))
	if err != nil {
		t.Fatal(err)
	}
	compiler := jsonschema.NewCompiler()
	if err := compiler.AddResource("urn:abri:schema:scan:2", doc); err != nil {
		t.Fatal(err)
	}
	schema, err := compiler.Compile(filepath.Join(dir, "report-1.schema.json"))
	if err != nil {
		t.Fatal(err)
	}
	return schema
}

// Valid reports the error of validating data against a schema compiled by this package, or nil.
func Valid(t testing.TB, schema *jsonschema.Schema, data []byte) error {
	t.Helper()
	inst, err := jsonschema.UnmarshalJSON(bytes.NewReader(data))
	if err != nil {
		return err
	}
	return schema.Validate(inst)
}

// Snapshot fails the test unless the snapshot file at path validates against the snapshot schema.
func Snapshot(t testing.TB, path string) {
	t.Helper()
	data, err := os.ReadFile(path) //nolint:gosec // G304: a test helper reads the file the test names
	if err != nil {
		t.Fatal(err)
	}
	if err := Valid(t, SnapshotSchema(t), data); err != nil {
		t.Errorf("%s does not match the snapshot schema: %v", path, err)
	}
}

// StateDir validates every final snapshot file below a state directory's snapshots folder and
// returns how many it found, so a test can require at least one.
func StateDir(t testing.TB, dir string) int {
	t.Helper()
	schema := SnapshotSchema(t)
	found := 0
	err := filepath.WalkDir(filepath.Join(dir, "snapshots"), func(path string, d os.DirEntry, err error) error {
		if err != nil || d.IsDir() || !snapshotName.MatchString(d.Name()) {
			return err
		}
		found++
		data, readErr := os.ReadFile(path) //nolint:gosec // G304: a test helper reads the snapshots it walks
		if readErr != nil {
			return readErr
		}
		if err := Valid(t, schema, data); err != nil {
			t.Errorf("%s does not match the snapshot schema: %v", path, err)
		}
		return nil
	})
	if err != nil && !os.IsNotExist(err) {
		t.Fatal(err)
	}
	return found
}

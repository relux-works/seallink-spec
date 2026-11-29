// Package vecutil locates and loads conformance vectors (test/harness helper).
package vecutil

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
)

// RepoRoot walks up from the working directory until vectors/RUNNERS.md exists.
func RepoRoot() string {
	if r := os.Getenv("SEALLINK_SPEC_ROOT"); r != "" {
		return r
	}
	dir, _ := os.Getwd()
	for {
		if _, err := os.Stat(filepath.Join(dir, "vectors", "RUNNERS.md")); err == nil {
			return dir
		}
		parent := filepath.Dir(dir)
		if parent == dir {
			panic("vecutil: cannot locate repo root (vectors/RUNNERS.md)")
		}
		dir = parent
	}
}

// Path joins a repo-relative path.
func Path(rel string) string { return filepath.Join(RepoRoot(), rel) }

// Load decodes a repo-relative JSON file with UseNumber.
func Load(rel string) any {
	b, err := os.ReadFile(Path(rel))
	if err != nil {
		panic(err)
	}
	return Decode(b)
}

// Decode decodes JSON bytes with UseNumber.
func Decode(b []byte) any {
	d := json.NewDecoder(bytes.NewReader(b))
	d.UseNumber()
	var v any
	if err := d.Decode(&v); err != nil {
		panic(err)
	}
	return v
}

package auditinputs

import (
	"os"
	"path/filepath"
	"testing"
)

// This checks provenance for the suite used by go test; it is not a conformance verdict.
func TestPinnedInputs(t *testing.T) {
	root := os.Getenv("SEALLINK_INPUT_ROOT")
	if root == "" {
		root = filepath.Join("..", "..")
	}
	if e := Verify(root); e != nil {
		t.Fatal(e)
	}
}

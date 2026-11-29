package main

import (
	"bytes"
	"os"
	"path/filepath"
	"testing"
)

// Refuse a missing input set and an empty suite selection; a real direct suite returns success.
func TestExitStatusTracksWhatWasActuallyTested(t *testing.T) {
	var out, err bytes.Buffer
	if got := run([]string{"-root", t.TempDir()}, &out, &err); got != 2 {
		t.Fatalf("missing inputs: status %d", got)
	}
	root := os.Getenv("SEALLINK_INPUT_ROOT")
	if root == "" {
		root = filepath.Join("..", "..", "..", "..")
	}
	if got := run([]string{"-root", root, "-suite", "nonexistent"}, &out, &err); got != 2 {
		t.Fatalf("empty selection: status %d", got)
	}
	if got := run([]string{"-root", root, "-suite", "ledger-scripts-and-opreturn"}, &out, &err); got != 0 {
		t.Fatalf("direct ledger status %d: %s", got, err.String())
	}
}

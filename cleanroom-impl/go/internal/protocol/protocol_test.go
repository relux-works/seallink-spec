package protocol

import (
	"os"
	"path/filepath"
	"testing"
)

// The fixture reader must keep integer tokens exact and reject an unnoticed second document.
func TestFixtureReader(t *testing.T) {
	f := filepath.Join(t.TempDir(), "fixture.json")
	if e := os.WriteFile(f, []byte(`{"n":18446744073709551615}`), 0600); e != nil {
		t.Fatal(e)
	}
	d, e := Read(f)
	if e != nil {
		t.Fatal(e)
	}
	n, ok := Uint(d["n"])
	if !ok || n != ^uint64(0) {
		t.Fatal("integer precision lost")
	}
	if e := os.WriteFile(f, []byte(`{"a":1}{}`), 0600); e != nil {
		t.Fatal(e)
	}
	if _, e := Read(f); e == nil {
		t.Fatal("trailing document accepted")
	}
}

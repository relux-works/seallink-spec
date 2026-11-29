// Package kat_test covers the three direct suites independently of stateful runner wiring.
package kat_test

import (
	"os"
	"path/filepath"
	"testing"

	"seallink.audit/go/internal/algebra"
	"seallink.audit/go/internal/ledger"
	"seallink.audit/go/internal/protocol"
	"seallink.audit/go/internal/wire"
)

// Fail a direct-suite test if even one published primitive check fails. Direct tests
// can be run before constructing any ledger snapshot or journal.
func TestDirectSuites(t *testing.T) {
	root := os.Getenv("SEALLINK_INPUT_ROOT")
	if root == "" {
		root = filepath.Join("..", "..", "..", "..")
	}
	for _, suite := range []string{"wire-jcs-and-hashes", "ledger-scripts-and-opreturn", "constraints-and-schemas"} {
		t.Run(suite, func(t *testing.T) {
			d, e := protocol.Read(filepath.Join(root, "vectors", suite+".json"))
			if e != nil {
				t.Fatal(e)
			}
			var cs []protocol.Check
			switch suite {
			case "wire-jcs-and-hashes":
				cs = append(wire.Suite(root, d), ledger.WireSuite(root, d)...)
			case "ledger-scripts-and-opreturn":
				cs = ledger.Suite(root, d)
			case "constraints-and-schemas":
				cs = algebra.Suite(root, d)
			}
			if len(cs) == 0 {
				t.Fatal("no direct checks")
			}
			good := 0
			for _, c := range cs {
				if c.Err != nil {
					t.Errorf("%s: %v", c.ID, c.Err)
				} else {
					good++
				}
			}
			t.Logf("%d of %d direct checks matched", good, len(cs))
		})
	}
}

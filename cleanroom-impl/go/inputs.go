// Package auditinputs pins the material on which this independent implementation was evaluated.
package auditinputs

import (
	"bufio"
	"crypto/sha256"
	_ "embed"
	"encoding/hex"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
)

//go:embed AUDIT-INPUTS.sha256
var inventory string

// Verify reads exactly the named normative inputs; it never walks the checkout.
func Verify(root string) error {
	sc := bufio.NewScanner(strings.NewReader(inventory))
	n := 0
	for sc.Scan() {
		sum, name, ok := strings.Cut(sc.Text(), "  ")
		if !ok || !filepath.IsLocal(name) {
			return fmt.Errorf("invalid input inventory")
		}
		f, e := os.Open(filepath.Join(root, filepath.FromSlash(name)))
		if e != nil {
			return e
		}
		h := sha256.New()
		_, e = io.Copy(h, f)
		ce := f.Close()
		if e != nil {
			return e
		}
		if ce != nil {
			return ce
		}
		if hex.EncodeToString(h.Sum(nil)) != sum {
			return fmt.Errorf("input differs from audit base: %s", name)
		}
		n++
	}
	if e := sc.Err(); e != nil {
		return e
	}
	if n != 48 {
		return fmt.Errorf("invalid input count %d", n)
	}
	return nil
}

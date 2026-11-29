package ledger

import (
	"bytes"
	"encoding/binary"
	"testing"
)

// When a Merkle API omits its serialization order, the two possible readings
// differ on non-palindromic hashes, but an all-zero sibling has one outcome.
func TestBranchOrder(t *testing.T) {
	start := h([]byte("transaction"))
	sib := h([]byte("neighbor"))
	steps := []any{hx(sib)}
	little := hashbranch(start, steps, 0, true, false)
	display := hashbranch(start, steps, 0, true, true)
	if !bytes.Equal(little, sha2(cat(start, sib))) || bytes.Equal(little, display) {
		t.Fatal("the branch discriminator failed")
	}
	zero := []any{hx(make([]byte, 32))}
	if !bytes.Equal(hashbranch(start, zero, 0, true, true), hashbranch(start, zero, 0, true, false)) {
		t.Fatal("zero sibling changed under reversal")
	}
	// An odd-position duplicate is rejected under either representation.
	if hashbranch(start, []any{hx(start)}, 1, true, false) != nil || hashbranch(start, []any{hx(reverse(start))}, 1, true, true) != nil {
		t.Fatal("duplicate sibling accepted")
	}
}

// Native witness programs are not name operation failures, whereas malformed
// cleanup of an actual name update is an explicit CHAIN_SCRIPT_UNSUPPORTED.
func TestWitnessProgramAndNameCleanup(t *testing.T) {
	if x, e := ParseName([]byte{0x51, 2, 0x4e, 0x73}); x != nil || e != nil {
		t.Fatal("P2A mistaken for a name")
	}
	good := cat([]byte{0x53, 1, 'a', 0, 0x6d, 0x75, 0, 20}, make([]byte, 20))
	out, e := ParseName(good)
	if e != nil || out["value"] != "" || out["name"] != "a" {
		t.Fatalf("canonical name rejected: %v", e)
	}
	good[5] = 0x6d
	if _, e = ParseName(good); e != scriptErr {
		t.Fatal("malformed cleanup did not refuse")
	}
}

// A planted parent AuxPoW flag is detected before any merge-mining slot check.
func TestRecursiveAuxPoWParent(t *testing.T) {
	h := make([]byte, 80)
	binary.LittleEndian.PutUint32(h, 0x10104)
	binary.LittleEndian.PutUint32(h[72:], 0x207fffff)
	p := make([]byte, 80)
	binary.LittleEndian.PutUint32(p, 0x20000100)
	if s := checkPow(h, 2, "regtest", obj{"parent_header_hex": hx(p)}, true); s != "recursive AuxPoW parent" {
		t.Fatalf("unexpected: %q", s)
	}
	p[1] = 0
	if s := checkPow(h, 2, "regtest", obj{"parent_header_hex": hx(p)}, true); s == "recursive AuxPoW parent" {
		t.Fatal("plain parent was labeled recursive")
	}
}

package transparency

import (
	"seallink.audit/go/internal/ledger"
	"testing"
)

// The empty-denial proof is tied to its root, key, and canonical omitted
// siblings; planting an explicitly encoded default sibling must fail.
func TestSMTCanonicalAbsence(t *testing.T) {
	key := "act:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa|*"
	empty := tagged("seallink-smt-empty/1")
	root := empty
	for h := 0; h < 256; h++ {
		root = tagged("seallink-smt-node/1", raw(root), raw(root))
	}
	q := M{"key_str": key, "state": "absent", "root": root, "siblings": []any{}, "bitmap_hex": hx(make([]byte, 32))}
	if !ledger.VerifySMT(q, key, root) {
		t.Fatal("empty proof rejected")
	}
	bm := make([]byte, 32)
	bm[31] = 1
	q["bitmap_hex"] = hx(bm)
	q["siblings"] = []any{empty}
	if ledger.VerifySMT(q, key, root) {
		t.Fatal("explicit default sibling accepted")
	}
}

// A valid continuation has the exact next policy at vout 1; a planted P2A
// replacement fails even when the actual policy script appears elsewhere.
func TestCheckpointContinuationAndP2A(t *testing.T) {
	p := M{"kind": "key", "pk": "0279be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798"}
	spk, _, er := ledger.Compile(p)
	if er != nil {
		t.Fatal(er)
	}
	payload := M{"terminal": false, "next_log_policy": p}
	tx := M{"outputs": M{"1": M{"script_pubkey_hex": hx(spk)}}}
	v := env{}
	if c := v.shape(payload, tx, false, ""); c != "" {
		t.Fatal(c)
	}
	tx["outputs"] = M{"1": M{"script_pubkey_hex": "51024e73"}, "2": M{"script_pubkey_hex": hx(spk)}}
	if c := v.shape(payload, tx, false, ""); c != invalid {
		t.Fatal("shifted continuation accepted")
	}
}

package seallink

import (
	"bytes"
	"crypto/sha256"
	"testing"
)

func TestConfirmedTransactionsRequireActiveBlockAtEveryHeight(t *testing.T) {
	id := lHex(bytes.Repeat([]byte{3}, 32))
	hash := lHex(bytes.Repeat([]byte{4}, 32))
	tx := M{"confirmed_height": 0, "block_hash": hash}
	blocks := M{hash: 0}
	ch := M{"tip_height": 9, "txs": M{id: tx}, "blocks": blocks}
	if code := CheckConfirmedTransactions(ch); code != "" {
		t.Fatal(code)
	}
	for _, v := range []any{nil, 1, "0"} {
		blocks[hash] = v
		if CheckConfirmedTransactions(ch) == "" {
			t.Fatalf("accepted record with blocks value %v", v)
		}
	}
	blocks[hash] = 0
	delete(tx, "block_hash")
	if CheckConfirmedTransactions(ch) == "" {
		t.Fatal("accepted missing block hash")
	}
	tx["block_hash"] = hash
	tx["confirmed_height"] = nil
	if CheckConfirmedTransactions(ch) == "" {
		t.Fatal("accepted null height")
	}
}
func TestProfileWEvaluatesEachInputAndStripsNamePrefix(t *testing.T) {
	pub, _ := lBytes("0279be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798")
	pkspk := append([]byte{0, 20}, lHash160(pub)...)
	script := scriptConcat([]byte{33}, pub, []byte{0xac})
	h := sha256.Sum256(script)
	wspk := append([]byte{0, 32}, h[:]...)
	first := lHex(bytes.Repeat([]byte{9}, 32))
	second := lHex(bytes.Repeat([]byte{8}, 32))
	// Structural BIP-66 signature. ChainView obtains script execution validity from its own full node.
	sig := "300602010102010101"
	input1 := M{"prev_txid": first, "prev_vout": 0, "script_sig_hex": "", "witness": []any{sig, lHex(pub)}}
	input2 := M{"prev_txid": second, "prev_vout": 2, "script_sig_hex": "", "witness": []any{sig, lHex(script)}, "prevout_script_pubkey_hex": lHex(wspk)}
	name := scriptConcat([]byte{0x53, 1, 'n', 0, 0x6d, 0x75}, pkspk)
	chain := M{"txs": M{first: M{"outputs": M{"0": M{"script_pubkey_hex": lHex(name)}}}}}
	tx := M{"inputs": []any{input1, input2}}
	if code := CheckWitness(chain, tx); code != "" {
		t.Fatal(code)
	}
	input2["witness"] = []any{sig, "51"}
	if CheckWitness(chain, tx) != badConstruction {
		t.Fatal("P2WSH substituted script")
	}
	input2["witness"] = []any{"01", lHex(script)}
	if CheckWitness(chain, tx) != badConstruction {
		t.Fatal("selector counted as signature")
	}
	input2["witness"] = []any{"300602010102010181", lHex(script)}
	if CheckWitness(chain, tx) != badConstruction {
		t.Fatal("accepted ANYONECANPAY")
	}
	input2["witness"] = []any{sig, lHex(script)}
	input1["prevout_script_pubkey_hex"] = lHex(wspk)
	if CheckWitness(chain, tx) != badConstruction {
		t.Fatal("conflicting materialized and explicit prevouts")
	}
	delete(input1, "prevout_script_pubkey_hex")
	input1["witness"] = []any{sig, "03" + lHex(pub[1:])}
	if CheckWitness(chain, tx) != badConstruction {
		t.Fatal("P2WPKH negated public key")
	}
}
func TestScalarFrameRequiresValueEvidence(t *testing.T) {
	script := "6a05534c4e4b152201" + lHex(make([]byte, 33))
	tx := M{"opreturn_hex": script}
	if _, code := txFrame(tx); code != badFrame {
		t.Fatal("scalar SLNK supplied monetary evidence")
	}
	out := M{"script_pubkey_hex": script, "value_sat": 0}
	tx["outputs"] = M{"3": out}
	if f, code := txFrame(tx); code != "" || f["critical_scope"] != "forward_only" {
		t.Fatal(f, code)
	}
	out["value_sat"] = 1
	if _, code := txFrame(tx); code != badFrame {
		t.Fatal("accepted nonzero SLNK")
	}
}

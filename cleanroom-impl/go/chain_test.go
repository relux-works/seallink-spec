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
	tip := lHex(bytes.Repeat([]byte{5}, 32))
	blocks := M{hash: 0, tip: 9}
	ch := M{"tip_height": 9, "tip_hash": tip, "txs": M{id: tx}, "blocks": blocks}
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
	blocks[lHex(bytes.Repeat([]byte{6}, 32))] = 0
	if CheckConfirmedTransactions(ch) != "CHAIN_OBSERVATION_VOID" {
		t.Fatal("accepted two active hashes at height zero")
	}
	delete(blocks, lHex(bytes.Repeat([]byte{6}, 32)))
	delete(blocks, tip)
	if CheckConfirmedTransactions(ch) == "" {
		t.Fatal("accepted tip absent from blocks")
	}
	blocks[tip] = 9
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
	if code := witnessStack(chain, tx); code != "" {
		t.Fatal(code)
	}
	input2["witness"] = []any{sig, "51"}
	if witnessStack(chain, tx) != badConstruction {
		t.Fatal("P2WSH substituted script")
	}
	input2["witness"] = []any{"01", lHex(script)}
	if witnessStack(chain, tx) != badConstruction {
		t.Fatal("selector counted as signature")
	}
	input2["witness"] = []any{"300602010102010181", lHex(script)}
	if witnessStack(chain, tx) != badConstruction {
		t.Fatal("accepted ANYONECANPAY")
	}
	input2["witness"] = []any{sig, lHex(script)}
	input1["prevout_script_pubkey_hex"] = lHex(wspk)
	if witnessStack(chain, tx) != badConstruction {
		t.Fatal("conflicting materialized and explicit prevouts")
	}
	delete(input1, "prevout_script_pubkey_hex")
	input1["witness"] = []any{sig, "03" + lHex(pub[1:])}
	if witnessStack(chain, tx) != badConstruction {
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

func TestFundingHeightAndMaterializedPrevout(t *testing.T) {
	pub, _ := lBytes("0279be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798")
	spk := lHex(append([]byte{0, 20}, lHash160(pub)...))
	id := lHex(bytes.Repeat([]byte{1}, 32))
	hash := lHex(bytes.Repeat([]byte{2}, 32))
	funding := M{"block_hash": hash, "confirmed_height": 3, "outputs": M{"0": M{"script_pubkey_hex": spk}}}
	chain := M{"blocks": M{hash: 3}, "tip_height": 12, "txs": M{id: funding}}
	input := M{"prev_txid": id, "prev_vout": 0, "script_sig_hex": "", "prevout_script_pubkey_hex": spk, "witness": []any{"300602010102010101", lHex(pub)}}
	tx := M{"confirmed_height": 4, "inputs": []any{input}}
	if c := CheckWitness(chain, tx); c != "" {
		t.Fatal(c)
	}
	tx["confirmed_height"] = 3
	if c := CheckWitness(chain, tx); c != badConstruction {
		t.Fatalf("same-height funding: %s", c)
	}
	tx["confirmed_height"] = 2
	if c := CheckWitness(chain, tx); c != badConstruction {
		t.Fatalf("future funding: %s", c)
	}
	delete(Obj(chain["txs"]), id)
	tx["confirmed_height"] = 4
	if c := CheckWitness(chain, tx); c != badConstruction {
		t.Fatalf("explicit prevout script alone: %s", c)
	}
}

func TestIndexedOutputsTakePrecedenceOverHints(t *testing.T) {
	script := "6a05534c4e4b152201" + lHex(make([]byte, 33))
	out := M{"script_pubkey_hex": script, "value_sat": 0}
	tx := M{"outputs": M{}, "opreturns": []any{out}}
	if _, c := txFrame(tx); c != badFrame {
		t.Fatalf("accepted unindexed summary: %s", c)
	}
	tx["outputs"] = M{"0": out, "1": out}
	if _, c := txFrame(tx); c != badFrame {
		t.Fatalf("summary masked duplicate: %s", c)
	}
	tx["outputs"] = M{"01": out}
	if _, c := txFrame(tx); c != badFrame {
		t.Fatalf("accepted noncanonical vout: %s", c)
	}
	tx["outputs"] = M{"1": out}
	if f, c := txFrame(tx); c != "" || f["action"] != "0x15" {
		t.Fatalf("matching indexed evidence: %v %s", f, c)
	}
}

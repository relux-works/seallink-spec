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

func TestNameHistoryFrameRequiresIndexedOutput(t *testing.T) {
	script := "6a05534c4e4b152201" + lHex(make([]byte, 33))
	out := M{"script_pubkey_hex": script, "value_sat": 0}
	tx := M{"outputs": M{}}
	chain := M{"txs": M{"reveal": tx}}
	update := M{"txid": "reveal", "opreturns": []any{out}}
	if _, code := nameFrame(chain, update); code != badFrame {
		t.Fatal("unindexed name-history frame:", code)
	}
	tx["outputs"] = M{"1": out}
	if frame, code := nameFrame(chain, update); code != "" || frame["action"] != "0x15" {
		t.Fatal(frame, code)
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
	if c := CheckWitness(chain, tx); c != "" {
		t.Fatal("legal same-block general W:", c)
	}
	if c := witnessAt(chain, tx, 3); c != badConstruction {
		t.Fatalf("same-height grant funding: %s", c)
	}
	tx["confirmed_height"] = 2
	if c := CheckWitness(chain, tx); c != badConstruction {
		t.Fatalf("future funding: %s", c)
	}
	delete(Obj(chain["txs"]), id)
	tx["confirmed_height"] = 4
	if c := CheckWitness(chain, tx); c != "" {
		t.Fatal("general W with explicit prevout:", c)
	}
	if c := witnessAt(chain, tx, 4); c != badConstruction {
		t.Fatalf("explicit prevout script alone is insufficient for grant funding: %s", c)
	}
}

// A corroborating explicit list cannot hide duplicate indexed outputs.
func TestFrameExtractionPrecedence(t *testing.T) {
	script := "6a05534c4e4b152201" + lHex(make([]byte, 33))
	out := M{"script_pubkey_hex": script, "value_sat": 0}
	tx := M{"opreturns": []any{out}, "outputs": M{"0": out}}
	if f, c := txFrame(tx); c != "" || f["action"] != "0x15" {
		t.Fatal(f, c)
	}
	Obj(tx["outputs"])["1"] = out
	if _, c := txFrame(tx); c != badFrame {
		t.Fatal("projection hid duplicate indexed frames")
	}
	delete(tx, "opreturns")
	if _, c := txFrame(tx); c != badFrame {
		t.Fatal("duplicate indexed frames")
	}
	tx["outputs"] = M{"01": out}
	if _, c := txFrame(tx); c != badFrame {
		t.Fatal("noncanonical output key")
	}
}
func TestSingleActiveSpenderPerOutpoint(t *testing.T) {
	hash := lHex(bytes.Repeat([]byte{1}, 32))
	one := lHex(bytes.Repeat([]byte{2}, 32))
	two := lHex(bytes.Repeat([]byte{3}, 32))
	input := M{"prev_txid": lHex(bytes.Repeat([]byte{4}, 32)), "prev_vout": 0}
	ch := M{"tip_hash": hash, "tip_height": 2, "blocks": M{hash: 2}, "txs": M{
		one: M{"confirmed_height": 2, "block_hash": hash, "inputs": []any{input}},
		two: M{"in_mempool": true, "inputs": []any{input}},
	}}
	if code := CheckConfirmedTransactions(ch); code != "CHAIN_OBSERVATION_VOID" {
		t.Fatalf("conflicting active spends: %s", code)
	}
	lMap(lMap(ch["txs"])[two])["inputs"] = []any{M{"prev_txid": input["prev_txid"], "prev_vout": 1}}
	if code := CheckConfirmedTransactions(ch); code != "" {
		t.Fatalf("different output: %s", code)
	}
}
func TestProfileWCompiledTemplateStackShapes(t *testing.T) {
	a := "02e171eb020451394fabd2cfb423d9cfe29cb797ab979c3a99b22aac84657ef958"
	b := "0375868d132d0f56d700a39be58aa84cc29ec1d3828cd80f2ebc0f01f8dee39696"
	c := "038f74c57de750a60484df3e83e277cac47df9f6bee85e95b6cf975a9455d27d6c"
	const sig = "300602010102010101"
	multi := M{"m": 2, "pks": []any{a, b}}
	tests := []struct {
		policy M
		stack  []any
		seq    int64
	}{
		{M{"kind": "multisig", "m": 2, "pks": []any{a, b}}, []any{"", sig, sig}, 0},
		{M{"kind": "branch", "template": "both_of_2", "keys": M{"a": c, "b": multi}}, []any{"", sig, sig, sig}, 0},
		{M{"kind": "branch", "template": "either_of_2", "keys": M{"a": c, "b": multi}}, []any{"", sig, sig, ""}, 0},
		{M{"kind": "branch", "template": "arbiter_or_both", "keys": M{"a": a, "b": b, "arbiter": c}}, []any{"", sig, sig, "01"}, 0},
		{M{"kind": "branch", "template": "single_use_1_of_2", "keys": M{"issuer": b, "grantee": a}}, []any{sig, "01"}, 0},
		{M{"kind": "branch", "template": "guardian_slot_pending", "keys": M{"disposer": a, "challenger": b, "guardian": c}, "delay_blocks": 128}, []any{sig, "", ""}, 128},
	}
	for _, tc := range tests {
		_, script, code := CompilePolicy(tc.policy)
		if code != "" || !matchWitnessScript(script, tc.stack, tc.seq) {
			t.Fatalf("%v rejected canonical witness: %s", tc.policy, code)
		}
		if matchWitnessScript(script, tc.stack[1:], tc.seq) || matchWitnessScript(script, append([]any{sig}, tc.stack...), tc.seq) {
			t.Fatal("accepted wrong signature arity", tc.policy)
		}
		if matchWitnessScript(append(bytes.Clone(script), 0x51), tc.stack, tc.seq) {
			t.Fatal("accepted extra opcode", tc.policy)
		}
		if tc.seq != 0 && (matchWitnessScript(script, tc.stack, tc.seq-1) || matchWitnessScript(script, tc.stack, tc.seq|(1<<22))) {
			t.Fatal("CSV delay accepted short or time-based sequence")
		}
	}
}

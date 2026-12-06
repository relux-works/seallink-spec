package seallink

import (
	"crypto/sha256"
	"encoding/hex"
	"strings"
	"testing"
)

func TestContractAnchorBindsValueWitnessAndBlock(t *testing.T) {
	block := strings.Repeat("ab", 32)
	id := strings.Repeat("cd", 32)
	commit := strings.Repeat("ef", 32)
	// The ChainView attests consensus inclusion. W independently binds the
	// trailing script and enforces BIP-66 framing with SIGHASH_ALL.
	pub, _ := lBytes("0279be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798")
	witnessScript := scriptConcat([]byte{33}, pub, []byte{0xac})
	sum := sha256.Sum256(witnessScript)
	vin := M{"prev_txid": strings.Repeat("11", 32), "prev_vout": 2, "prevout_script_pubkey_hex": "0020" + hex.EncodeToString(sum[:]), "script_sig_hex": "", "witness": []any{"300602010102010101", lHex(witnessScript)}}
	out := M{"script_pubkey_hex": "6a05534c4e4b072201" + commit + "00", "value_sat": 0}
	tx := M{"block_hash": block, "confirmed_height": 3, "inputs": []any{vin}, "outputs": M{"0": out}}
	fundBlock := strings.Repeat("88", 32)
	fund := M{"block_hash": fundBlock, "confirmed_height": 2, "outputs": M{"2": M{"script_pubkey_hex": vin["prevout_script_pubkey_hex"]}}}
	c := contractCheck{chain: M{"blocks": M{block: 3, fundBlock: 2}, "tip_height": 3, "txs": M{id: tx, Str(vin["prev_txid"]): fund}}}
	if _, code := c.anchor(id, "0x07", commit); code != "" {
		t.Fatalf("valid anchor: %s", code)
	}
	out["value_sat"] = 1
	if _, code := c.anchor(id, "0x07", commit); code != "CHAIN_FRAME_INVALID" {
		t.Fatalf("value: %s", code)
	}
	out["value_sat"] = 0
	vin["prevout_script_pubkey_hex"] = "0020" + strings.Repeat("00", 32)
	if _, code := c.anchor(id, "0x07", commit); code != "CHAIN_TX_CONSTRUCTION" {
		t.Fatalf("witness: %s", code)
	}
	vin["prevout_script_pubkey_hex"] = "0020" + hex.EncodeToString(sum[:])
	tx["block_hash"] = strings.Repeat("12", 32)
	if _, code := c.anchor(id, "0x07", commit); code != "CHAIN_FRAME_INVALID" {
		t.Fatalf("orphan: %s", code)
	}
}

func TestHistoricalAssentMTPLagWindow(t *testing.T) {
	c := contractCheck{clock: 100000, anchored: true}
	if !c.freshAssent(107200, 110000) || c.freshAssent(107201, 110000) || c.freshAssent(99900, 100000) {
		t.Fatal("anchored MTP boundary")
	}
	c.anchored = false
	if c.freshAssent(100001, 110000) || !c.freshAssent(100000, 110000) {
		t.Fatal("live decision clock boundary")
	}
}

func TestHistoricalAssentRequiresPositiveIntervalAndProfileSlack(t *testing.T) {
	c := contractCheck{clock: 1000, anchored: true, in: M{"binding_profile": M{"block_time_lag_slack_seconds": 3}}}
	if !c.freshAssent(1003, 1004) || c.freshAssent(1004, 1005) || c.freshAssent(1003, 1002) || c.freshAssent(1003, 1003) {
		t.Fatal("invalid profile-specific MTP window")
	}
	c.in = M{"anchor_height": 10, "anchor_time": 1000}
	c.chain = M{"tip_height": 20, "now": 1020}
	if code := c.prepareTime(); code != "CHAIN_FRAME_INVALID" {
		t.Fatalf("detached anchor scalars accepted: %s", code)
	}
	// The standalone runner is a subprocedure: its caller supplies an already
	// verified conclusion time pair. Never accept just one coordinate.
	c.callerProvidesConclusion = true
	if code := c.prepareTime(); code != "" || c.height != 10 || c.clock != 1000 {
		t.Fatal("paired conclusion rejected", code)
	}
	delete(c.in, "anchor_time")
	if c.prepareTime() != badFrame {
		t.Fatal("height without time accepted")
	}
	c.in = M{"anchor_time": 1000}
	if c.prepareTime() != badFrame {
		t.Fatal("time without height accepted")
	}
}

func TestTerminationArbiterWitnessBranch(t *testing.T) {
	// Valid compressed points in ascending order for both parties.
	p := M{"kind": "branch", "template": "arbiter_or_both", "keys": M{
		"a":       "02e171eb020451394fabd2cfb423d9cfe29cb797ab979c3a99b22aac84657ef958",
		"b":       "0375868d132d0f56d700a39be58aa84cc29ec1d3828cd80f2ebc0f01f8dee39696",
		"arbiter": "038f74c57de750a60484df3e83e277cac47df9f6bee85e95b6cf975a9455d27d6c",
	}}
	_, script, code := CompilePolicy(p)
	if code != "" {
		t.Fatalf("policy: %s", code)
	}
	ws := hex.EncodeToString(script)
	sig := "300602010102010101"
	arbiter := []any{sig, "", ws}
	both := []any{"", sig, sig, "01", ws}
	if !terminationWitness(p, "arbiter", arbiter) || !terminationWitness(p, "both_together", both) ||
		terminationWitness(p, "arbiter", both) || terminationWitness(p, "both_together", arbiter) {
		t.Fatal("termination statement and the funded script branch must agree")
	}
}

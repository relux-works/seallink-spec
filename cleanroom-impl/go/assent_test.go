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
	witnessScript := []byte{0x51}
	sum := sha256.Sum256(witnessScript)
	vin := M{"prev_txid": strings.Repeat("11", 32), "prev_vout": 2, "prevout_script_pubkey_hex": "0020" + hex.EncodeToString(sum[:]), "script_sig_hex": "", "witness": []any{"300602010102010101", "51"}}
	out := M{"script_pubkey_hex": "6a05534c4e4b072201" + commit + "00", "value_sat": 0}
	tx := M{"block_hash": block, "confirmed_height": 3, "inputs": []any{vin}, "opreturns": []any{out}}
	c := contractCheck{chain: M{"blocks": M{block: 3}, "tip_height": 3, "txs": M{id: tx}}}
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

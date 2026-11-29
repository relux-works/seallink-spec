package ledger

import (
	"bytes"
	"crypto/sha256"
	"testing"

	"github.com/decred/dcrd/dcrec/secp256k1/v4"
	"github.com/decred/dcrd/dcrec/secp256k1/v4/ecdsa"
)

// TestTier2SigHashECDSA verifies SigHashBIP143 end-to-end on the Tier-2
// SegWitNameUpdateProof vectors: for every ADMIT case, every strict-DER
// signature in the name input witness must verify (test-only ECDSA) over the
// BIP-143 digest computed from the Namecoin-prefix-stripped scriptCode and the
// prevout amount, against a key from the witness (P2WPKH) or witnessScript
// (P2WSH multisig).
func TestTier2SigHashECDSA(t *testing.T) {
	verified, inputs := 0, 0
	for _, e := range arr(loadVec(t, "security-conformance.json")["cases"]) {
		c := obj(e)
		if str(c["runner"]) != "tier2_name_history" || str(c["expected_verdict"]) != "ADMIT" {
			continue
		}
		page, ok := obj(c["inputs"])["page"].(map[string]any)
		if !ok {
			continue
		}
		ups, _ := page["updates"].([]any)
		for _, u := range ups {
			um := obj(u)
			tx, err := ParseTx(unhex(t, str(um["tx_hex"])))
			if err != nil {
				t.Fatalf("%s: %v", c["id"], err)
			}
			prev, err := ParseTx(unhex(t, str(um["prevout_tx_hex"])))
			if err != nil {
				t.Fatalf("%s: %v", c["id"], err)
			}
			if tx.Version != NamecoinTxVersion || !tx.HasWitness {
				t.Errorf("%s: name tx version %#x witness %v", c["id"], tx.Version, tx.HasWitness)
			}
			pid := prev.TxID()
			for i, in := range tx.Inputs {
				if !bytes.Equal(in.PrevTxID, pid) {
					continue
				}
				inputs++
				po := prev.Outputs[in.PrevVout]
				tail, err := StripNamePrefix(po.ScriptPubKey)
				if err != nil {
					t.Errorf("%s: prev name output: %v", c["id"], err)
					continue
				}
				var scriptCode []byte
				var pubs [][]byte
				w := in.Witness
				switch {
				case IsP2WPKH(tail):
					if len(w) != 2 || !bytes.Equal(Hash160(w[1]), tail[2:]) {
						t.Errorf("%s: bad P2WPKH witness", c["id"])
						continue
					}
					scriptCode = P2WPKHScriptCode(tail[2:])
					pubs = [][]byte{w[1]}
				case IsP2WSH(tail):
					ws := w[len(w)-1]
					if h := sha256.Sum256(ws); !bytes.Equal(h[:], tail[2:]) {
						t.Errorf("%s: witnessScript hash mismatch", c["id"])
						continue
					}
					scriptCode = ws
					for pc := 0; pc < len(ws); {
						d, _, next, _, err := readPush(ws, pc)
						if err != nil {
							pc++
							continue
						}
						if len(d) == 33 {
							pubs = append(pubs, d)
						}
						pc = next
					}
				default:
					t.Errorf("%s: unsupported tail %x", c["id"], tail)
					continue
				}
				for _, item := range w {
					der, ht, ok := SplitScriptSig(item)
					if !ok {
						continue
					}
					digest, err := SigHashBIP143(tx, i, scriptCode, po.Value, ht)
					if err != nil {
						t.Fatal(err)
					}
					sig, err := ecdsa.ParseDERSignature(der)
					if err != nil {
						t.Errorf("%s: DER: %v", c["id"], err)
						continue
					}
					okAny := false
					for _, pb := range pubs {
						pk, err := secp256k1.ParsePubKey(pb)
						if err == nil && sig.Verify(digest, pk) {
							okAny = true
						}
					}
					if !okAny {
						t.Errorf("%s: input %d signature (hashtype %#x) does not verify", c["id"], i, ht)
						continue
					}
					verified++
				}
			}
		}
	}
	if verified == 0 {
		t.Fatal("no signatures verified")
	}
	t.Logf("verified %d BIP-143 signatures over %d name inputs", verified, inputs)
}

// TestTier2WitnessCommitment checks the BIP-141 helpers on ADMIT vectors:
// coinbase/txid/wtxid branches fold into the header and the witness
// commitment matches.
func TestTier2WitnessCommitment(t *testing.T) {
	n := 0
	for _, e := range arr(loadVec(t, "security-conformance.json")["cases"]) {
		c := obj(e)
		if str(c["runner"]) != "tier2_name_history" || str(c["expected_verdict"]) != "ADMIT" {
			continue
		}
		page, ok := obj(c["inputs"])["page"].(map[string]any)
		if !ok {
			continue
		}
		ups, _ := page["updates"].([]any)
		for _, u := range ups {
			um := obj(u)
			br := func(k string) [][]byte {
				var out [][]byte
				for _, b := range arr(um[k]) {
					x, _ := hex64DisplayToInternal(b)
					out = append(out, x)
				}
				return out
			}
			hdr, _ := ParseHeader80(unhex(t, str(um["block_header_hex"])))
			cb, _ := ParseTx(unhex(t, str(um["coinbase_tx_hex"])))
			tx, _ := ParseTx(unhex(t, str(um["tx_hex"])))
			idx := uint64(num(t, um["tx_index"]))
			r1, err1 := FoldTxMerkleBranch(cb.TxID(), br("coinbase_merkle_branch"), 0)
			r2, err2 := FoldTxMerkleBranch(tx.TxID(), br("txid_branch"), idx)
			wr, err3 := FoldTxMerkleBranch(tx.WTxID(), br("wtxid_branch"), idx)
			wr0, err4 := FoldTxMerkleBranch(make([]byte, 32), br("wtxid_coinbase_branch"), 0)
			com, ok1 := WitnessCommitment(cb)
			res, ok2 := WitnessReservedValue(cb)
			good := err1 == nil && err2 == nil && err3 == nil && err4 == nil && ok1 && ok2 &&
				bytes.Equal(r1, hdr.MerkleRoot) && bytes.Equal(r2, hdr.MerkleRoot) && bytes.Equal(wr, wr0) &&
				bytes.Equal(WitnessMerkleCommitment(wr, res), com) &&
				cb.NonWitnessSize() != 64 && tx.NonWitnessSize() != 64
			if !good {
				t.Errorf("%s: witness/merkle binding failed (%v %v %v %v %v %v)", c["id"], err1, err2, err3, err4, ok1, ok2)
			}
			n++
		}
	}
	t.Logf("verified %d SegWitNameUpdateProof merkle/witness bindings", n)
}

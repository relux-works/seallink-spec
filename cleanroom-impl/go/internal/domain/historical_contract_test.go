package domain

import (
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"github.com/btcsuite/btcd/btcec/v2"
	"github.com/btcsuite/btcd/btcec/v2/ecdsa"
	"github.com/btcsuite/btcd/btcec/v2/schnorr"
	"os"
	"seallink.audit/go/internal/ledger"
	"seallink.audit/go/internal/wire"
	"testing"
)

// A new test-only Tier 1 snapshot supplies real signed payload bytes, a
// BIP143 spend, both indexed blocks, and an 0x07 conclusion before a role
// rotation. It does not obtain PoW or query an actual Namecoin node.
func TestTerminationHistoricalConfirmedParty(t *testing.T) {
	root := os.Getenv("SEALLINK_INPUT_ROOT")
	if root == "" {
		root = "../../../.."
	}
	hk := func(b []byte) string { return hex.EncodeToString(b) }
	H := func(b []byte) []byte { x := sha256.Sum256(b); return x[:] }
	D := func(b []byte) []byte { return H(H(b)) }
	join := func(xs ...[]byte) []byte { return bytes.Join(xs, nil) }
	rev := func(b []byte) []byte {
		q := make([]byte, len(b))
		for i, c := range b {
			q[len(b)-1-i] = c
		}
		return q
	}
	u32 := func(n uint32) []byte { b := make([]byte, 4); binary.LittleEndian.PutUint32(b, n); return b }
	u64 := func(n uint64) []byte { b := make([]byte, 8); binary.LittleEndian.PutUint64(b, n); return b }
	pk := func(label string) *btcec.PrivateKey {
		k, _ := btcec.PrivKeyFromBytes(H([]byte("SealLink Go historical authority test: " + label)))
		return k
	}
	owner, party, other, sealKey := pk("owner"), pk("party"), pk("other"), pk("seal")
	xonly := func(k *btcec.PrivateKey) string { return hk(schnorr.SerializePubKey(k.PubKey())) }
	spolicy := func(k *btcec.PrivateKey) M { return M{"kind": "key", "pk": hk(k.PubKey().SerializeCompressed())} }
	canonical := func(v any) []byte {
		b, e := wire.Canonical(v)
		if e != nil {
			t.Fatal(e)
		}
		return b
	}
	push := func(b []byte) []byte {
		if len(b) > 75 {
			return join([]byte{76, byte(len(b))}, b)
		}
		return join([]byte{byte(len(b))}, b)
	}
	// create fresh identities for this fixture; no published fixture is augmented.
	chain := freshChain()
	chain["network"] = "regtest"
	chain["genesis"] = hk(H([]byte("private audit regtest genesis")))
	cfg := M{"pinned_network": "regtest", "pinned_genesis": chain["genesis"], "enabled_modules": []any{"core"}}
	blocks, txs := obj(chain["blocks"]), obj(chain["txs"])
	put := func(txid string, h int, tx M) {
		bh := hk(H(join([]byte("independent fixture block"), u32(uint32(h)))))
		blocks[bh] = h
		tx["block_hash"] = bh
		tx["confirmed_height"] = h
		txs[txid] = tx
	}
	fundSP, _, e := ledger.Compile(spolicy(sealKey))
	if e != nil {
		t.Fatal(e)
	}
	nameSP, _, e := ledger.Compile(spolicy(owner))
	if e != nil {
		t.Fatal(e)
	}
	txOut := func(val uint64, script []byte) []byte { return join(u64(val), []byte{byte(len(script))}, script) }
	// An independent source transaction serialization fixes the outpoint. The
	// snapshot is the full node's attestation of already-validated source inputs.
	fundRaw := join(u32(2), []byte{1}, H([]byte("funding ancestry")), u32(0), []byte{0}, u32(0xffffffff), []byte{1}, txOut(12000, fundSP), u32(0))
	fundHash := D(fundRaw)
	fid := hk(rev(fundHash))
	put(fid, 78, M{"outputs": M{"0": M{"value_sat": 12000, "script_pubkey_hex": hk(fundSP)}}})
	name := "id/contract-audit"
	regID := hk(H([]byte("self-funded firstupdate")))
	reg := M{"txid": regID, "vout": 0}
	pin := M{"name": name, "registration": reg, "owner_policy": spolicy(owner)}
	nameOp := func(first bool, key string) []byte {
		val := canonical(M{"link": M{"grant": key}})
		if first {
			return join([]byte{0x52}, push([]byte(name)), push(bytes.Repeat([]byte{3}, 20)), push(val), []byte{0x6d, 0x6d}, nameSP)
		}
		return join([]byte{0x53}, push([]byte(name)), push(val), []byte{0x6d, 0x75}, nameSP)
	}
	first, second := nameOp(true, xonly(party)), nameOp(false, xonly(other))
	upID := hk(H([]byte("rotation")))
	put(regID, 80, M{"outputs": M{"0": M{"script_pubkey_hex": hk(first)}}})
	put(upID, 97, M{"inputs": []any{M{"prev_txid": regID, "prev_vout": 0}}, "outputs": M{"0": M{"script_pubkey_hex": hk(second)}}})
	obj(chain["names"])[name] = M{"registration": reg, "history_truncated": false, "updates": []any{M{"txid": regID, "vout": 0, "op": "NAME_FIRSTUPDATE", "confirmed_height": 80, "owner_policy": spolicy(owner), "output_script_hex": hk(first), "firstupdate_self_funded": true}, M{"txid": upID, "vout": 0, "op": "NAME_UPDATE", "confirmed_height": 97, "owner_policy": spolicy(owner), "output_script_hex": hk(second), "prev_input": M{"txid": regID, "vout": 0, "sighash_bytes": []any{1}, "witness_policy": spolicy(owner)}}}}
	ct := M{"type": "seallink-contract/1", "network": "regtest", "genesis": chain["genesis"], "profile": "task", "contract_salt": hk(H([]byte("test-salt"))), "window": M{"not_before_height": 81}, "clause_commitments": []any{hk(H([]byte("private clause commitment")))}, "parties": []any{M{"party_id": "seller", "role": "seller", "name_pin": pin, "signing_policy": single(xonly(party))}, M{"party_id": "buyer", "role": "buyer", "signing_policy": single(xonly(other))}}, "seal": M{"txid": fid, "vout": 0, "script_policy": spolicy(sealKey)}}
	frame := func(a byte, hash []byte) []byte {
		return join([]byte{0x6a, 5, 'S', 'L', 'N', 'K', a, 34, 1}, hash, []byte{0})
	}
	ctID := H(canonical(ct))
	anchorID := hk(H([]byte("conclusion")))
	put(anchorID, 85, M{"outputs": M{"0": M{"value_sat": 0, "script_pubkey_hex": hk(frame(7, ctID))}}})
	payload := M{"type": "seallink-termination/1", "network": "regtest", "genesis": chain["genesis"], "contract_id": hk(ctID), "termination_branch": "issuer_only", "reason": "Test contract completed.", "issued_at": 9998}
	tag := H([]byte("seallink-termination/1"))
	digest := H(join(tag, tag, canonical(payload)))
	sig, e := schnorr.Sign(party, digest)
	if e != nil {
		t.Fatal(e)
	}
	doc := M{"payload": payload, "signatures": M{"policy": single(xonly(party)), "sigs": []any{M{"pk": xonly(party), "sig": hk(sig.Serialize())}}}}
	fs := frame(8, digest)
	outputs := txOut(0, fs)
	prev := join(fundHash, u32(0))
	seq := u32(0xffffffff)
	sc := join([]byte{0x76, 0xa9, 20}, fundSP[2:], []byte{0x88, 0xac})
	digestSpend := D(join(u32(2), D(prev), D(seq), prev, push(sc), u64(12000), seq, D(outputs), u32(0), u32(1)))
	w := ecdsa.Sign(sealKey, digestSpend)
	if !w.Verify(digestSpend, sealKey.PubKey()) {
		t.Fatal("test signer could not authenticate spend")
	}
	sid := hk(rev(D(join(u32(2), []byte{1}, prev, []byte{0}, seq, []byte{1}, outputs, u32(0)))))
	in := M{"prev_txid": fid, "prev_vout": 0, "script_sig_hex": "", "witness": []any{hk(append(w.Serialize(), 1)), hk(sealKey.PubKey().SerializeCompressed())}}
	op := M{"value_sat": 0, "script_pubkey_hex": hk(fs)}
	put(sid, 98, M{"inputs": []any{in}, "outputs": M{"0": op}})
	obj(obj(obj(txs[fid])["outputs"])["0"])["spent_by_txid"] = sid
	check := func(want string) {
		t.Helper()
		o := Run(root, "termination", M{"chain": chain, "contract": ct, "termination": doc, "spend_txid": sid}, cfg)
		if o.Incomplete != "" || o.Code != want || want == "" && o.Verdict != "ADMIT" || want != "" && o.Verdict != "REFUSE" {
			t.Fatalf("wanted %q; got %#v", want, o)
		}
	}
	if er := wire.ValidateSchema(root, "conformance/schemas/chainview.schema.json", chain); er != nil {
		t.Fatal("constructed snapshot fails ChainView schema:", er)
	}
	check("")
	// The exact same identity no longer qualifies under the rotated current
	// policy if the independently anchored conclusion cannot be established.
	saved := txs[anchorID]
	delete(txs, anchorID)
	check("WIRE_SIGNATURE")
	txs[anchorID] = saved
	// A valid signature on a matching notice cannot prove membership of an
	// orphaned spend, a different prevout, or a nonzero data output.
	bh := s(obj(txs[sid])["block_hash"])
	delete(blocks, bh)
	check("CHAIN_FRAME_INVALID")
	blocks[bh] = 98
	in["prev_vout"] = 1
	check("CHAIN_FRAME_INVALID")
	in["prev_vout"] = 0
	op["value_sat"] = 1
	check("CHAIN_FRAME_INVALID")
}

package domain

import (
	"encoding/hex"
	"github.com/btcsuite/btcd/btcec/v2"
	"github.com/btcsuite/btcd/btcec/v2/schnorr"
	"os"
	"seallink.audit/go/internal/ledger"
	"strings"
	"testing"
)

func key(t *testing.T) *btcec.PrivateKey {
	t.Helper()
	k, er := btcec.NewPrivateKey()
	if er != nil {
		t.Fatal(er)
	}
	return k
}
func pub(k *btcec.PrivateKey) string { return hex.EncodeToString(schnorr.SerializePubKey(k.PubKey())) }
func signed(t *testing.T, p M, k *btcec.PrivateKey) M {
	t.Helper()
	sig, er := schnorr.Sign(k, hexBytes(tagObj(p)))
	if er != nil {
		t.Fatal(er)
	}
	pk := pub(k)
	return M{"payload": p, "signatures": M{"policy": single(pk), "sigs": []any{M{"pk": pk, "sig": hex.EncodeToString(sig.Serialize())}}}}
}

// This locally generated, key-separated registration binds a station's role
// policy to an active hash and matching Namecoin script. A signed root brief
// reserves exactly one start; an unauthenticated height, excess meter, missing
// reservation and repeated invocation/receipt cannot produce second effects.
func TestSignedBriefReserveSettle(t *testing.T) {
	root := os.Getenv("SEALLINK_INPUT_ROOT")
	if root == "" {
		root = "../../../.."
	}
	c := synthetic()
	ob := obj(c["observation_bracket"])
	ob["pre_effect_rechecked"] = true
	ob["pre_effect_start"] = ob["start"]
	ob["pre_effect_end"] = ob["end"]
	owner, issuer, grantee, host := key(t), key(t), key(t), key(t)
	name := "id/lab-station"
	op := M{"kind": "key", "pk": hex.EncodeToString(owner.PubKey().SerializeCompressed())}
	sp, _, er := ledger.Compile(op)
	if er != nil {
		t.Fatal(er)
	}
	nv := canonicalObj(M{"link": M{"grant": pub(issuer)}})
	raw := []byte{0x52, byte(len(name))}
	raw = append(raw, []byte(name)...)
	raw = append(raw, 1, 1, 0x4c, byte(len(nv)))
	raw = append(raw, nv...)
	raw = append(raw, 0x6d, 0x6d)
	raw = append(raw, sp...)
	script := hex.EncodeToString(raw)
	bh := hash([]byte("local block 98"))
	txid := hash([]byte("local registration"))
	reg := M{"txid": txid, "vout": 0}
	u := M{"op": "NAME_FIRSTUPDATE", "confirmed_height": 98, "txid": txid, "vout": 0, "firstupdate_self_funded": true, "owner_policy": op, "output_script_hex": script}
	obj(c["names"])[name] = M{"registration": reg, "updates": []any{u}}
	obj(c["blocks"])[bh] = 98
	obj(c["txs"])[txid] = M{"block_hash": bh, "confirmed_height": 98, "outputs": M{"0": M{"script_pubkey_hex": script}}}
	pin := M{"name": name, "owner_policy": op, "registration": reg}
	ip := copyM(pin)
	ip["role_policy"] = single(pub(issuer))
	exe := M{"name": name, "key": pub(host)}
	cfg := copyM(exe)
	cfg["pin"] = pin
	cfg["actions"] = []any{"agent/brief"}
	target := "station:" + name + ":notes"
	q := M{"kind": "seallink/count", "resource": target, "unit": "starts", "window": "term", "max": "1"}
	g := M{"type": "seallink-grant/1", "network": "main", "genesis": c["genesis"], "issuer": ip, "recipient": M{"mode": "key", "key": pub(grantee)}, "executor": exe, "not_before_height": 99, "not_after_height": 109, "recent_block": bh, "revocation": M{"mode": "window_only"}, "capabilities": []any{M{"action": "agent/brief", "target": target, "quotas": []any{q}}}}
	gd := signed(t, g, issuer)
	p := M{"type": "seallink-invocation/1", "network": "main", "genesis": c["genesis"], "executor": exe, "action": "agent/brief", "target": target, "arguments": M{"task_id": "draft", "brief_sha256": hash([]byte("local brief")), "max_duration_sec": "10"}, "iat": 9998, "exp": 10010, "nonce": hash([]byte("first synthetic nonce")), "proof_path": []any{M{"grant_id": ca(g), "issuance_txid": strings.Repeat("00", 32)}}}
	d := signed(t, p, grantee)
	journal := M{"journal_id": hash([]byte("isolated synthetic journal"))}
	i := M{"chain": c, "executor_cfg": cfg, "allow_window_only": true, "bundle": M{"grants": []any{gd}}, "invocation": d, "journal": journal}
	run := func() string {
		o := Run(root, "invocation", i, nil)
		if o.Code != "" {
			return o.Code
		}
		return o.Verdict + o.Incomplete
	}
	delete(obj(c["blocks"]), bh)
	if x := run(); x != "NAME_HISTORY_UNAVAILABLE" {
		t.Fatalf("missing evidence: %s", x)
	}
	obj(c["blocks"])[bh] = 98
	o := Run(root, "invocation", i, nil)
	if o.Verdict != "ADMIT" {
		t.Fatalf("reserve: %+v", o)
	}
	ob["pre_effect_rechecked"] = false
	if x := run(); x != "CHAIN_OBSERVATION_VOID" {
		t.Fatalf("unbracketed effect %s", x)
	}
	ob["pre_effect_rechecked"] = true
	js := obj(o.Effects["journal"])
	if n(js["pos"], -1) != 1 {
		t.Fatalf("wrong reservation head: %v", js["pos"])
	}
	i["journal"] = js
	if x := run(); x != "UNCERTAIN" {
		t.Fatalf("unsettled retry: %s", x)
	}
	p2 := copyM(p)
	p2["nonce"] = hash([]byte("second synthetic nonce"))
	i["invocation"] = signed(t, p2, grantee)
	if x := run(); x != "QUOTA_EXCEEDED" {
		t.Fatalf("over ceiling: %s", x)
	}
	i["invocation"] = d
	line := M{"account": "own", "kind": "seallink/count", "resource": target, "unit": "starts", "window": "term", "reserved": "1", "settled": "1", "released": "0"}
	rc := M{"type": "seallink-receipt/1", "network": "main", "genesis": c["genesis"], "executor_name": name, "invocation_id": ca(p), "grant_id": ca(g), "action": "agent/brief", "outcome": "executed", "result_sha256": hash([]byte("synthetic result")), "tip_height": 100, "tip_hash": c["tip_hash"], "recorded_at": 10001, "settlements": []any{line}}
	ri := M{"chain": c, "executor_cfg": cfg, "journal": js, "receipt_env": signed(t, rc, host)}
	ri["journal"] = journal
	if obs := Run(root, "commit_result", ri, nil); obs.Code != "INVOKE_REPLAY" {
		t.Fatalf("orphan receipt: %+v", obs)
	}
	ri["journal"] = js
	line["settled"] = "2"
	line["reserved"] = "2"
	ri["receipt_env"] = signed(t, rc, host)
	if obs := Run(root, "commit_result", ri, nil); obs.Code != "QUOTA_EXCEEDED" {
		t.Fatalf("over settlement: %+v", obs)
	}
	line["settled"] = "1"
	line["reserved"] = "1"
	ri["receipt_env"] = signed(t, rc, host)
	settled := Run(root, "commit_result", ri, nil)
	if settled.Verdict != "ADMIT" {
		t.Fatalf("settlement: %+v", settled)
	}
	end := obj(settled.Effects["journal"])
	if n(end["pos"], -1) != 2 {
		t.Fatalf("wrong head: %v", end["pos"])
	}
	ri["journal"] = end
	if twice := Run(root, "commit_result", ri, nil); twice.Verdict != "ADMIT" || twice.Effects["zero_writes"] != true {
		t.Fatalf("retry: %+v", twice)
	}
	i["journal"] = end
	if cached := Run(root, "invocation", i, nil); cached.Verdict != "ADMIT" || cached.Effects["cached_receipt_ca"] != ca(ri["receipt_env"]) {
		t.Fatalf("cached: %+v", cached)
	}
	corrupt := copyM(end)
	corrupt["receipt_store"] = M{}
	i["journal"] = corrupt
	if x := run(); x != "INVOKE_REPLAY" {
		t.Fatalf("missing persisted receipt: %s", x)
	}
}

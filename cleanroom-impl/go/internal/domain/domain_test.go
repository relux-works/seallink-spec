package domain

import (
	"encoding/hex"
	"os"
	"seallink.audit/go/internal/ledger"
	"strings"
	"testing"
)

func freshChain() M {
	h := strings.Repeat("aa", 32)
	t := M{"height": 100, "hash": h}
	return M{"genesis": "000000000062b72c5e2ceb45fbc8587e807c155b0da735e6483dfba2f0a9c770", "network": "main", "tip_height": 100, "tip_hash": h, "tip_header_time": 10000, "now": 10000, "tip_first_sight": 9990, "clock_watermark": 9999, "in_ibd": false, "txindex": true, "node_reachable": true, "best_header_height": 100, "comparison_peers": []any{M{"id": "independent", "healthy": true, "height": 100, "hash_at_tip": h}}, "observation_bracket": M{"consistent": true, "start": t, "end": t}, "blocks": M{}, "txs": M{}, "names": M{}}
}
func synthetic() M {
	c := freshChain()
	c["genesis"] = "000000000062b72c5e2ceb45fbc8587e807c155b0da735e6483dfba2f0a9c770"
	return c
}

// A bracket veto wins even when a comparison peer also disagrees.
func TestBracketAndPeer(t *testing.T) {
	c := synthetic()
	e := env{c: c}
	if x := e.observation(false); x != "" {
		t.Fatalf("healthy: %s", x)
	}
	obj(arr(c["comparison_peers"])[0])["height"] = 101
	if x := e.observation(false); x != "CHAIN_NODE_DISAGREEMENT" {
		t.Fatal(x)
	}
	obj(c["observation_bracket"])["consistent"] = false
	if x := e.observation(false); x != "CHAIN_OBSERVATION_VOID" {
		t.Fatal(x)
	}
}

// A confirmed seal is admitted at its depth floor; removing the proof of active
// inclusion leaves it unavailable. An orphaned spender cannot create closure.
func TestActiveSealEvidence(t *testing.T) {
	c := synthetic()
	id := strings.Repeat("12", 32)
	bh := strings.Repeat("ab", 32)
	p := M{"kind": "key", "pk": "0279be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798"}
	spk, _, er := ledger.Compile(p)
	if er != nil {
		t.Fatal(er)
	}
	tx := M{"confirmed_height": 98, "block_hash": bh, "outputs": M{"0": M{"script_pubkey_hex": hex.EncodeToString(spk)}}}
	obj(c["txs"])[id] = tx
	obj(c["blocks"])[bh] = 98
	seal := M{"txid": id, "vout": 0, "script_policy": p}
	e := env{c: c, i: M{"required_depth": 3}}
	if r, closed := e.seal(seal, false); r != "" || closed {
		t.Fatalf("boundary %s %t", r, closed)
	}
	obj(c["txs"])[strings.Repeat("22", 32)] = M{"confirmed_height": 99, "block_hash": strings.Repeat("ff", 32), "inputs": []any{M{"prev_txid": id, "prev_vout": 0}}}
	if r, closed := e.seal(seal, false); r != "" || closed {
		t.Fatalf("orphan %s %t", r, closed)
	}
	delete(obj(c["blocks"]), bh)
	if r, closed := e.seal(seal, false); r != "SEAL_UNAVAILABLE" || closed {
		t.Fatalf("missing membership %s %t", r, closed)
	}
}

// Name history verification uses the raw name script and a corroborated tx:
// neither a height-only firstupdate nor a registrar's unendorsed value admits.
func TestNameAnchoring(t *testing.T) {
	root := os.Getenv("SEALLINK_INPUT_ROOT")
	if root == "" {
		root = "../../../.."
	}
	c := synthetic()
	name := "id/a"
	p := M{"kind": "key", "pk": "0279be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798"}
	sp, _, er := ledger.Compile(p)
	if er != nil {
		t.Fatal(er)
	}
	raw := []byte{0x52, 4, 'i', 'd', '/', 'a', 1, 42, 2, '{', '}', 0x6d, 0x6d}
	raw = append(raw, sp...)
	script := hex.EncodeToString(raw)
	txid := strings.Repeat("61", 32)
	bh := strings.Repeat("11", 32)
	reg := M{"txid": txid, "vout": 0}
	u := M{"op": "NAME_FIRSTUPDATE", "txid": txid, "vout": 0, "confirmed_height": 99, "owner_policy": p, "output_script_hex": script, "firstupdate_self_funded": true}
	obj(c["names"])[name] = M{"registration": reg, "updates": []any{u}}
	obj(c["txs"])[txid] = M{"confirmed_height": 99, "block_hash": bh, "outputs": M{"0": M{"script_pubkey_hex": script}}}
	obj(c["blocks"])[bh] = 99
	i := M{"name": name, "expected_registration": reg, "expected_owner_policy": p, "chain": c}
	e := env{root: root, c: c, i: i}
	if x := e.nameRunner(); x != "" {
		t.Fatalf("verified registration: %s", x)
	}
	delete(obj(c["blocks"]), bh)
	if x := e.nameRunner(); x != "NAME_HISTORY_UNAVAILABLE" {
		t.Fatal(x)
	}
	obj(c["blocks"])[bh] = 99
	u["firstupdate_self_funded"] = false
	if x := e.nameRunner(); x != "NAME_WRITER_UNVERIFIED" {
		t.Fatal(x)
	}
}

// A hash-authenticated tx proves a signed-form anchor only with one explicit
// zero-value output. A script-only hint, wrong value, and duplicates all fail.
func TestAnchorOutputEvidence(t *testing.T) {
	c := synthetic()
	id := hash([]byte("tx"))
	bh := hash([]byte("block"))
	commit := hash([]byte("doc"))
	script := "6a05534c4e4b092201" + commit + "00"
	o := M{"value_sat": 0, "script_pubkey_hex": script}
	tx := M{"confirmed_height": 99, "block_hash": bh, "opreturn_hex": script, "outputs": M{"2": o}}
	obj(c["txs"])[id] = tx
	obj(c["blocks"])[bh] = 99
	test := func(want string) {
		t.Helper()
		if _, c := Anchor(c, id, "0x09", commit, 2); c != want {
			t.Fatalf("anchor %s want %s", c, want)
		}
	}
	test("")
	o["value_sat"] = 1
	test("CHAIN_FRAME_INVALID")
	o["value_sat"] = 0
	obj(tx["outputs"])["3"] = copyM(o)
	test("CHAIN_FRAME_INVALID")
	tx["outputs"] = M{}
	test("CHAIN_FRAME_INVALID")
}

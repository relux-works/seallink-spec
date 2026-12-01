package seallink

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"maps"
	"math/big"
	"strings"
	"testing"
)

func logTestHash(s string) string {
	h := sha256.Sum256([]byte(s))
	return hex.EncodeToString(h[:])
}

// Build independently anchored payload chains. Different branches change each
// checkpoint txid, forcing a different prev_log_outpoint in every successor.
func logTestBranch(t *testing.T, branch string) []logCandidate {
	t.Helper()
	gen := M{"txid": logTestHash("genesis seal"), "vout": 0}
	pk := "02c6047f9441ed7d6d3045406e95c07cd85c778e4b8cef3ca7abac09b95c709ee5"
	owner := M{"kind": "key", "pk": pk}
	issuer := M{"name": "id/log", "registration": gen, "owner_policy": owner, "role_policy": M{"m": 1, "pks": []any{fmt.Sprintf("%064x", secG.x)}}}
	var chain []logCandidate
	var leaves [][]byte
	for seq := 1; seq <= 3; seq++ {
		p := M{"type": "seallink-log-checkpoint/1", "network": "main", "genesis": mainGenesis, "role": "notary", "issuer": issuer,
			"seq": seq, "terminal": false, "next_log_policy": owner, "next_log_vout": 1, "genesis_seal_outpoint": gen,
			"batch_count": 1, "batch_root": logTestHash(fmt.Sprintf("batch %d", seq)), "cumulative_entries_count": seq,
			"denials_root": logTestHash("denials"), "checkpoints_root": hex.EncodeToString(CheckpointRoot(leaves))}
		id, err := logScopedID(p, "")
		if err != nil {
			t.Fatal(err)
		}
		p["log_id"] = id
		if seq == 1 {
			p["prev_log_outpoint"] = gen
		} else {
			prev := chain[seq-2]
			p["prev_log_outpoint"] = M{"txid": prev.txid, "vout": 1}
			p["prev_checkpoint_id"] = prev.state
		}
		txid := logTestHash(fmt.Sprintf("tx %s %d", branch, seq))
		block := logTestHash(fmt.Sprintf("block %s %d", branch, seq))
		cp, err := logNewCandidate(M{"payload": p}, txid, block, int64(100+seq))
		if err != nil {
			t.Fatal(err)
		}
		chain = append(chain, cp)
		leaves = append(leaves, strictHex(cp.state, 32))
	}
	return chain
}

func TestLogThreeHopRBFAndSameSequenceReorg(t *testing.T) {
	a, b := logTestBranch(t, "original"), logTestBranch(t, "fee bump")
	j, code := NewFencedJournal(logTestHash("journal"), ChainScope{"main", mainGenesis})
	if code != "" {
		t.Fatal(code)
	}
	chain := M{"network": "main", "genesis": mainGenesis, "blocks": M{}, "now": 200}
	active := Obj(chain["blocks"])
	for i := range a {
		if a[i].state != b[i].state || a[i].payload["checkpoints_root"] != b[i].payload["checkpoints_root"] {
			t.Fatalf("state changed at depth %d", i+1)
		}
		if i > 0 && (!logCheckLink(a[i-1], a[i]) || !logCheckLink(b[i-1], b[i]) || logCheckLink(a[i-1], b[i])) {
			t.Fatalf("incorrect UTXO link at depth %d", i+1)
		}
		active[a[i].block] = a[i].height
		if c := logCommit(j, chain, a[i], nil, "../.."); c != "" {
			t.Fatalf("write %d: %s", i+1, c)
		}
	}
	for _, cp := range a {
		delete(active, cp.block)
	}
	for _, cp := range b {
		active[cp.block] = cp.height
	}
	last := b[len(b)-1]
	id := Str(last.payload["log_id"])
	if c := logCommit(j, chain, last, nil, "../.."); c != "" {
		t.Fatal(c)
	}
	if j.LogHead(id)["checkpoint_txid"] != last.txid {
		t.Fatal("reorg did not replace the orphaned transaction")
	}
	if c := logCommit(j, chain, last, nil, "../.."); c != "" || j.Coordinate().Pos != 4 {
		t.Fatal("duplicate head write", c, j.Coordinate())
	}
	payload := maps.Clone(last.payload)
	payload["batch_root"] = logTestHash("different batch")
	changed, err := logNewCandidate(M{"payload": payload}, logTestHash("equivocating tx"), logTestHash("equivocating block"), last.height)
	if err != nil {
		t.Fatal(err)
	}
	delete(active, last.block)
	active[changed.block] = changed.height
	if c := logCommit(j, chain, changed, nil, "../.."); c != "LOG_COMPROMISED" {
		t.Fatal("expected closure", c)
	}
	if j.Coordinate().Pos != 5 || j.LogHead(id)["checkpoint_txid"] != last.txid {
		t.Fatal("equivocation replaced last honest head")
	}
	raw, err := j.Snapshot()
	if err != nil {
		t.Fatal(err)
	}
	replayed, c := RestoreJournal(raw, ChainScope{"main", mainGenesis}, j.witness, "../..")
	if c != "" || replayed.Closure("LOG_COMPROMISED", logSub(payload)) == nil {
		t.Fatal("missing durable closure", c)
	}
	if c := logCommit(replayed, chain, last, nil, "../.."); c != "LOG_COMPROMISED" || replayed.Coordinate().Pos != 5 {
		t.Fatal("closed log advanced", c)
	}
}

func TestLogAnchorRequiresPositionAndAmount(t *testing.T) {
	frame := "6a05534c4e4b142201" + strings.Repeat("12", 32) + "00"
	out := M{"script_pubkey_hex": frame, "value_sat": 0}
	for _, tx := range []M{
		{"opreturn_hex": frame},
		{"outputs": M{"1": out}},
		{"outputs": M{"0": M{"script_pubkey_hex": frame}}},
		{"outputs": M{"0": out, "1": out}},
		{"outputs": M{"0": out}, "opreturns": []any{M{"vout": 0, "value_sat": 1, "script_pubkey_hex": frame}}},
	} {
		if _, c := logFrameAtZero(tx); c != logBadFrame {
			t.Fatalf("expected refusal, got %s", c)
		}
	}
	if _, c := logFrameAtZero(M{"outputs": M{"0": out}, "opreturn_hex": frame}); c != "" {
		t.Fatal(c)
	}
}

// Use the public scalar-one test key, with a separate deterministic nonce per
// test message, to create valid BIP-340 fixture signatures on both branches.
func logTestEnvelope(t *testing.T, p M) M {
	t.Helper()
	b, e := Canonical(p)
	if e != nil {
		t.Fatal(e)
	}
	digest := taggedBytes(Str(p["type"]), b)
	k := new(big.Int).SetBytes(taggedBytes("seallink/test-only/log-nonce", digest))
	k.Mod(k, secN)
	r := secpPoint{}
	for i := k.BitLen() - 1; i >= 0; i-- {
		r = secAdd(r, r)
		if k.Bit(i) == 1 {
			r = secAdd(r, secG)
		}
	}
	if r.y.Bit(0) == 1 {
		k.Sub(secN, k)
	}
	x := secG.x.FillBytes(make([]byte, 32))
	rx := r.x.FillBytes(make([]byte, 32))
	s := new(big.Int).SetBytes(taggedBytes("BIP0340/challenge", rx, x, digest))
	s.Add(s, k)
	s.Mod(s, secN)
	signature := append(rx, s.FillBytes(make([]byte, 32))...)
	policy := Obj(p["issuer"])["role_policy"]
	return M{"payload": p, "signatures": M{"policy": policy, "sigs": []any{M{"pk": hex.EncodeToString(x), "sig": hex.EncodeToString(signature)}}}}
}

func logTestObservedPath(t *testing.T, candidates []logCandidate) (M, []AnchoredCheckpoint) {
	t.Helper()
	issuer := Obj(candidates[0].payload["issuer"])
	reg := Obj(issuer["registration"])
	policy := Obj(issuer["owner_policy"])
	spk, _, code := CompilePolicy(policy)
	if code != "" {
		t.Fatal(code)
	}
	name := Str(issuer["name"])
	value, _ := Canonical(M{"link": M{"notary": fmt.Sprintf("%064x", secG.x)}})
	nameScript := []byte{0x52, byte(len(name))}
	nameScript = append(nameScript, []byte(name)...)
	nameScript = append(nameScript, 20)
	nameScript = append(nameScript, make([]byte, 20)...)
	nameScript = append(nameScript, 0x4c, byte(len(value)))
	nameScript = append(nameScript, value...)
	nameScript = append(nameScript, 0x6d, 0x6d)
	nameScript = append(nameScript, spk...)
	regBlock := logTestHash("registration block")
	update := M{"op": "NAME_FIRSTUPDATE", "txid": reg["txid"], "vout": reg["vout"], "owner_policy": policy, "output_script_hex": hex.EncodeToString(nameScript), "confirmed_height": 90, "block_hash": regBlock, "firstupdate_self_funded": true}
	tip := M{"hash": logTestHash("tip"), "height": 105}
	blocks := M{regBlock: 90, Str(tip["hash"]): tip["height"]}
	txs := M{}
	ch := M{"network": "main", "genesis": mainGenesis, "tip_hash": tip["hash"], "tip_height": tip["height"], "observation_bracket": M{"start": tip, "end": tip, "consistent": true},
		"node_reachable": true, "txindex": true, "in_ibd": false, "best_header_height": 105, "comparison_peers": []any{M{"id": "peer", "healthy": true, "height": 105, "hash_at_tip": tip["hash"]}},
		"tip_header_time": 1000, "tip_first_sight": 1000, "clock_watermark": 999, "now": 1001, "blocks": blocks, "txs": txs, "names": M{name: M{"registration": reg, "updates": []any{update}}}}
	var path []AnchoredCheckpoint
	for _, c := range candidates {
		env := logTestEnvelope(t, c.payload)
		addr, e := logJCSHash(env)
		if e != nil {
			t.Fatal(e)
		}
		prev := Obj(c.payload["prev_log_outpoint"])
		frame := "6a05534c4e4b142201" + addr + "00"
		input := M{"prev_txid": prev["txid"], "prev_vout": prev["vout"], "prevout_script_pubkey_hex": hex.EncodeToString(spk), "script_sig_hex": "", "witness": []any{"300602010102010101", policy["pk"]}}
		txs[c.txid] = M{"inputs": []any{input}, "confirmed_height": c.height, "block_hash": c.block, "outputs": M{"0": M{"script_pubkey_hex": frame, "value_sat": 0}, "1": M{"script_pubkey_hex": hex.EncodeToString(spk), "value_sat": 1000}}}
		blocks[c.block] = c.height
		path = append(path, AnchoredCheckpoint{Envelope: env, TxID: c.txid})
	}
	return ch, path
}

func TestVerifyCheckpointPathSignedThreeHopRBF(t *testing.T) {
	opts := M{}
	mods := []string{"core"}
	j, code := NewFencedJournal(logTestHash("signed RBF journal"), ChainScope{"main", mainGenesis})
	if code != "" {
		t.Fatal(code)
	}
	a := logTestBranch(t, "signed original")
	b := logTestBranch(t, "signed replacement")
	for _, branch := range [][]logCandidate{a, b} {
		chain, path := logTestObservedPath(t, branch)
		if res := VerifyCheckpointPath(chain, path, opts, mods, "../..", j); res.Verdict != "ADMIT" {
			t.Fatalf("verified path: %+v", res)
		}
	}
	replacement := maps.Clone(b[2].payload)
	replacement["batch_root"] = logTestHash("signed equivocation")
	cp, e := logNewCandidate(M{"payload": replacement}, logTestHash("equivocating signed anchor"), logTestHash("new reorg block"), b[2].height)
	if e != nil {
		t.Fatal(e)
	}
	b[2] = cp
	ch, path := logTestObservedPath(t, b)
	r := VerifyCheckpointPath(ch, path, opts, mods, "../..", j)
	if r.Refusal != "LOG_COMPROMISED" || j.Closure("LOG_COMPROMISED", logSub(replacement)) == nil {
		t.Fatalf("equivocating signed path: %+v", r)
	}
}

func TestLogFraudGenesisHistoryRoot(t *testing.T) {
	for _, change := range []bool{false, true} {
		branch := logTestBranch(t, "fraud-proof")[:1]
		if change {
			p := maps.Clone(branch[0].payload)
			p["checkpoints_root"] = logTestHash("conflicting genesis root")
			c, e := logNewCandidate(M{"payload": p}, branch[0].txid, branch[0].block, branch[0].height)
			if e != nil {
				t.Fatal(e)
			}
			branch[0] = c
		}
		chain, path := logTestObservedPath(t, branch)
		p := branch[0].payload
		fraud := M{"type": "seallink-log-fraud/1", "network": p["network"], "genesis": p["genesis"], "role": p["role"], "log_id": p["log_id"],
			"genesis_seal_outpoint": p["genesis_seal_outpoint"], "fraud_mode": "invalid_checkpoint_chain", "cp_next": path[0].Envelope, "cp_next_txid": path[0].TxID}
		r := logVerifyFraud(M{"chain": chain, "fraud": fraud, "journal": M{"journal_id": logTestHash("fraud store")}}, []string{"core"}, "../..")
		if change && r.Verdict != "ADMIT" || !change && r.Refusal != logBadFrame {
			t.Fatalf("changed=%t: %+v", change, r)
		}
	}
}

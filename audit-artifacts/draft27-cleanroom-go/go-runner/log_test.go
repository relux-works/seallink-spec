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
		if c := logCommit(j, chain, a[i], nil, "../../.."); c != "" {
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
	if c := logCommit(j, chain, last, nil, "../../.."); c != "" {
		t.Fatal(c)
	}
	if j.LogHead(id)["checkpoint_txid"] != last.txid {
		t.Fatal("reorg did not replace the orphaned transaction")
	}
	if c := logCommit(j, chain, last, nil, "../../.."); c != "" || j.Coordinate().Pos != 4 {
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
	if c := logCommit(j, chain, changed, nil, "../../.."); c != "LOG_COMPROMISED" {
		t.Fatal("expected closure", c)
	}
	if j.Coordinate().Pos != 5 || j.LogHead(id)["checkpoint_txid"] != last.txid {
		t.Fatal("equivocation replaced last honest head")
	}
	raw, err := j.Snapshot()
	if err != nil {
		t.Fatal(err)
	}
	replayed, c := RestoreJournal(raw, ChainScope{"main", mainGenesis}, j.witness, "../../..")
	if c != "" || replayed.Closure("LOG_COMPROMISED", logSub(payload)) == nil {
		t.Fatal("missing durable closure", c)
	}
	if c := logCommit(replayed, chain, last, nil, "../../.."); c != "LOG_COMPROMISED" || replayed.Coordinate().Pos != 5 {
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
	tipHeight := max(int64(105), candidates[len(candidates)-1].height+2)
	tip := M{"hash": logTestHash("tip"), "height": tipHeight}
	blocks := M{regBlock: 90, Str(tip["hash"]): tip["height"]}
	txs := M{}
	ch := M{"network": "main", "genesis": mainGenesis, "tip_hash": tip["hash"], "tip_height": tip["height"], "observation_bracket": M{"start": tip, "end": tip, "consistent": true},
		"node_reachable": true, "txindex": true, "in_ibd": false, "best_header_height": tipHeight, "comparison_peers": []any{M{"id": "peer", "healthy": true, "height": tipHeight, "hash_at_tip": tip["hash"]}},
		"tip_header_time": 1000, "tip_first_sight": 1000, "clock_watermark": 999, "now": 1001, "blocks": blocks, "txs": txs, "names": M{name: M{"registration": reg, "updates": []any{update}}}}
	var path []AnchoredCheckpoint
	for _, c := range candidates {
		env := logTestEnvelope(t, c.payload)
		addr, e := logJCSHash(env)
		if e != nil {
			t.Fatal(e)
		}
		prev := Obj(c.payload["prev_log_outpoint"])
		if _, ok := txs[Str(prev["txid"])]; !ok {
			fundingHeight := c.height - 1
			fundingBlock := logTestHash(fmt.Sprint("funding", fundingHeight))
			for bh, h := range blocks {
				if Int(h) == fundingHeight {
					fundingBlock = bh
					break
				}
			}
			blocks[fundingBlock] = fundingHeight
			txs[Str(prev["txid"])] = M{"confirmed_height": fundingHeight, "block_hash": fundingBlock, "inputs": []any{M{"prev_txid": logTestHash("prior input"), "prev_vout": 0, "prevout_script_pubkey_hex": hex.EncodeToString(spk), "script_sig_hex": "", "witness": []any{"300602010102010101", policy["pk"]}}}, "outputs": M{fmt.Sprint(prev["vout"]): M{"script_pubkey_hex": hex.EncodeToString(spk)}}}
		}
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
		if res := VerifyCheckpointPath(chain, path, opts, mods, "../../..", j); res.Verdict != "ADMIT" {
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
	r := VerifyCheckpointPath(ch, path, opts, mods, "../../..", j)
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
		r := logVerifyFraud(M{"chain": chain, "fraud": fraud, "journal": M{"journal_id": logTestHash("fraud store")}}, []string{"core"}, "../../..")
		if change && r.Verdict != "ADMIT" || !change && r.Refusal != logBadFrame {
			t.Fatalf("changed=%t: %+v", change, r)
		}
	}
}

func TestLogSixtyFifthStatefulHandover(t *testing.T) {
	scope := ChainScope{"main", mainGenesis}
	j, code := NewFencedJournal(logTestHash("65 handovers"), scope)
	if code != "" {
		t.Fatal(code)
	}
	p := maps.Clone(logTestBranch(t, "initial")[0].payload)
	delete(p, "next_log_policy")
	delete(p, "next_log_vout")
	p["terminal"] = true
	p["handover_next_vout"] = 1
	p["handover_next_policy"] = Obj(p["issuer"])["owner_policy"]
	first := Str(p["log_id"])
	var previous logCandidate
	for i := 0; i <= 65; i++ {
		cp, err := logNewCandidate(M{"payload": p}, logTestHash(fmt.Sprint("terminal", i)), logTestHash(fmt.Sprint("block", i)), int64(100+i))
		if err != nil {
			t.Fatal(err)
		}
		branch := []logCandidate{cp}
		if i > 0 {
			branch = []logCandidate{previous, cp}
		}
		chain, path := logTestObservedPath(t, branch)
		proof := path[len(path)-1]
		r, _ := VerifyLogCheckpoint(M{"checkpoint": proof.Envelope, "checkpoint_txid": proof.TxID, "chain": chain, "max_total_0x14_steps": 0, "expected_log_id": first}, []string{"core"}, "../../..", j)
		if r.Verdict != "ADMIT" {
			t.Fatalf("handover %d: %+v", i, r)
		}
		head := j.LogHead(Str(p["log_id"]))
		if head["checkpoint_txid"] != cp.txid || head["root_log_id"] != first || lNum(head["cumulative_entries_count"]) != 1 {
			t.Fatalf("handover %d has incorrect journal head", i)
		}
		previous = cp
		q := maps.Clone(p)
		point := M{"txid": cp.txid, "vout": 1}
		q["predecessor_log_id"] = p["log_id"]
		q["predecessor_terminal_denials_root"] = p["denials_root"]
		q["prev_log_outpoint"], q["genesis_seal_outpoint"] = point, point
		q["log_id"], err = logScopedID(q, Str(p["denials_root"]))
		if err != nil {
			t.Fatal(err)
		}
		p = q
	}
	// Closing the original epoch after many handovers must invalidate its
	// already-indexed descendants, including after recovery from the journal.
	if c := j.RecordClosure(scope, M{"cause": "LOG_COMPROMISED", "subject": M{"subject_kind": "log", "log_id": first, "role": "notary"}, "observed_at": 1000, "observed_height": 200}, "../../.."); c != "" {
		t.Fatal(c)
	}
	snap, e := j.Snapshot()
	if e != nil {
		t.Fatal(e)
	}
	recovered, c := RestoreJournal(snap, scope, j.witness, "../../..")
	if c != "" {
		t.Fatal(c)
	}
	for _, state := range []*FencedJournal{j, recovered} {
		if code := logCachedAncestry(state, Str(previous.payload["log_id"]), "notary", first, map[string]bool{}); code != "LOG_COMPROMISED" {
			t.Fatalf("ancestor closure after restart: %q", code)
		}
	}
}

func TestLogIncrementalFrontierAndCount(t *testing.T) {
	for _, change := range []string{"honest", "peaks", "count", "recoverable empty frontier", "empty frontier with conflicting successor"} {
		t.Run(change, func(t *testing.T) {
			j, code := NewFencedJournal(logTestHash("frontier journal"), ChainScope{"main", mainGenesis})
			if code != "" {
				t.Fatal(code)
			}
			branch := logTestBranch(t, change)
			if change == "empty frontier with conflicting successor" {
				last := branch[2]
				payload := maps.Clone(last.payload)
				payload["checkpoints_root"] = logTestHash("contradicting the reconstructible frontier")
				replacement, e := logNewCandidate(M{"payload": payload}, last.txid, last.block, last.height)
				if e != nil {
					t.Fatal(e)
				}
				branch[2] = replacement
			}
			ch, path := logTestObservedPath(t, branch)
			old, err := logNewCandidate(path[1].Envelope, path[1].TxID, branch[1].block, branch[1].height)
			if err != nil {
				t.Fatal(err)
			}
			old.rootHeight = branch[0].height
			oldBody, err := old.headBody()
			if err != nil {
				t.Fatal(err)
			}
			switch change {
			case "peaks":
				oldBody["checkpoints_peaks"] = []any{logTestHash("bad peak")}
			case "count":
				oldBody["cumulative_entries_count"] = 99
			case "recoverable empty frontier", "empty frontier with conflicting successor":
				oldBody["checkpoints_peaks"] = []any{}
			}
			c := j.Append(ChainScope{"main", mainGenesis}, "log-head", oldBody, "../../..")
			if change == "peaks" || change == "recoverable empty frontier" || change == "empty frontier with conflicting successor" {
				if c != "WIRE_MEMBER" || j.Coordinate().Pos != 0 {
					t.Fatalf("malformed imported frontier: %s, position %d", c, j.Coordinate().Pos)
				}
				return
			}
			if c != "" {
				t.Fatal(c)
			}
			proof := path[2]
			r, _ := VerifyLogCheckpoint(M{"checkpoint": proof.Envelope, "checkpoint_txid": proof.TxID, "chain": ch}, []string{"core"}, "../../..", j)
			if change == "honest" {
				head := j.LogHead(Str(old.payload["log_id"]))
				if r.Verdict != "ADMIT" || !logEqual(head["checkpoints_peaks"], []any{branch[2].payload["checkpoints_root"]}) || Int(head["cumulative_entries_count"]) != 3 {
					t.Fatalf("frontier advance: %+v", r)
				}
			} else if r.Refusal != "LOG_COMPROMISED" || j.Closure("LOG_COMPROMISED", logSub(old.payload)) == nil {
				t.Fatalf("durable equivocation: %+v", r)
			}
		})
	}
}

func TestLogAuthenticatedHandoverPredecessorEquivocation(t *testing.T) {
	original := logTestBranch(t, "predecessor")
	ch, path := logTestObservedPath(t, original)
	scope := ChainScope{"main", mainGenesis}
	j, code := NewFencedJournal(logTestHash("predecessor equivocation"), scope)
	if code != "" {
		t.Fatal(code)
	}
	if r := VerifyCheckpointPath(ch, path, M{}, []string{"core"}, "../../..", j); r.Verdict != "ADMIT" {
		t.Fatal(r)
	}
	last := original[2]
	p := maps.Clone(last.payload)
	p["terminal"] = true
	p["handover_next_vout"] = 1
	p["handover_next_policy"] = p["next_log_policy"]
	delete(p, "next_log_vout")
	delete(p, "next_log_policy")
	replacement, e := logNewCandidate(M{"payload": p}, logTestHash("replacement terminal"), logTestHash("replacement block"), last.height)
	if e != nil {
		t.Fatal(e)
	}
	child := maps.Clone(original[0].payload)
	point := M{"txid": replacement.txid, "vout": 1}
	child["predecessor_log_id"], child["predecessor_terminal_denials_root"] = p["log_id"], p["denials_root"]
	child["genesis_seal_outpoint"], child["prev_log_outpoint"] = point, point
	child["log_id"], e = logScopedID(child, Str(p["denials_root"]))
	if e != nil {
		t.Fatal(e)
	}
	successor, e := logNewCandidate(M{"payload": child}, logTestHash("child anchor"), logTestHash("child block"), last.height+1)
	if e != nil {
		t.Fatal(e)
	}
	ch, path = logTestObservedPath(t, []logCandidate{original[0], original[1], replacement, successor})
	opts := M{"chain": ch, "checkpoint": path[3].Envelope, "checkpoint_txid": path[3].TxID, "predecessor_terminal_checkpoint": M{"checkpoint": path[2].Envelope, "checkpoint_txid": path[2].TxID}}
	r, _ := VerifyLogCheckpoint(opts, []string{"core"}, "../../..", j)
	if r.Refusal != "LOG_COMPROMISED" || j.Closure("LOG_COMPROMISED", logSub(p)) == nil || j.LogHead(Str(child["log_id"])) != nil {
		t.Fatalf("predecessor equivocation: %+v", r)
	}
}

func TestLogTrustedEpochAtImmediatePredecessor(t *testing.T) {
	branch := logTestBranch(t, "pinned epoch")
	ch, path := logTestObservedPath(t, branch)
	head, pinned := branch[2], branch[1]
	pin := M{"log_id": pinned.payload["log_id"], "seq": pinned.payload["seq"], "terminal": pinned.payload["terminal"], "root_log_id": pinned.payload["log_id"], "issuer_name": Obj(pinned.payload["issuer"])["name"],
		"issuer_registration": Obj(pinned.payload["issuer"])["registration"], "genesis_seal_outpoint": pinned.payload["genesis_seal_outpoint"],
		"checkpoint_state_id": pinned.state, "checkpoint_txid": pinned.txid, "denials_root": pinned.payload["denials_root"],
		"checkpoints_root": pinned.payload["checkpoints_root"], "log_root_height": branch[0].height}
	// The retained view has the prevout needed to validate the pinned
	// transaction's witness, but lacks the older checkpoint's frame.
	delete(Obj(Obj(Obj(ch["txs"])[branch[0].txid])["outputs"]), "0")
	in := M{"chain": ch, "checkpoint": path[2].Envelope, "checkpoint_txid": head.txid, "trusted_epoch_anchor": pin}
	if r, _ := VerifyLogCheckpoint(in, []string{"core"}, "../../..", nil); r.Verdict != "ADMIT" {
		t.Fatalf("with verified anchor: %+v", r)
	}
	// The same signed path must reject a local pin with an extension, a
	// sequence reset, or a terminal predecessor on a same-log continuation.
	for _, mutation := range []M{{"rogue_policy": true}, {"seq": 1}, {"terminal": true}} {
		bad := maps.Clone(pin)
		for k, v := range mutation {
			bad[k] = v
		}
		in["trusted_epoch_anchor"] = bad
		if r, _ := VerifyLogCheckpoint(in, []string{"core"}, "../../..", nil); r.Refusal != logBadFrame {
			t.Fatalf("invalid epoch pin %v: %+v", mutation, r)
		}
	}
	in["trusted_epoch_anchor"] = pin
	pin["checkpoint_state_id"] = logTestHash("different state")
	if r, _ := VerifyLogCheckpoint(in, []string{"core"}, "../../..", nil); r.Refusal != "LOG_COMPROMISED" {
		t.Fatalf("state mismatch: %+v", r)
	}
	delete(in, "trusted_epoch_anchor")
	if r, _ := VerifyLogCheckpoint(in, []string{"core"}, "../../..", nil); r.Refusal != logBadFrame {
		t.Fatalf("incomplete cold chain: %+v", r)
	}
}

func TestLogGossipRequiresCommittedLeaf(t *testing.T) {
	key := "target:" + logTestHash("artifact") + "|*"
	record := M{"payload": M{"denial_key": key, "state_seq": 2}}
	hash, err := logJCSHash(record)
	if err != nil {
		t.Fatal(err)
	}
	included := M{"state": "included", "key_str": key, "value": hash}
	if !logGossipRecordBound(included, record) {
		t.Fatal("matching included record rejected")
	}
	for _, proof := range []M{{"state": "absent", "key_str": key}, {"state": "included", "key_str": key, "value": logTestHash("another record")}} {
		if logGossipRecordBound(proof, record) {
			t.Fatal("uncommitted state sequence treated as authoritative")
		}
	}
}

// A compact jump proving an honest retained leaf still closes on a
// cumulative-count reset; omitting the leaf proof cannot authorize the jump.
func TestDraft20JumpCountAndInclusion(t *testing.T) {
	branch := logTestBranch(t, "jump")
	chain, anchors := logTestObservedPath(t, branch)
	old := branch[0]
	cur := branch[2]
	body, err := old.headBody()
	if err != nil {
		t.Fatal(err)
	}
	hashes := []any{hex.EncodeToString(ckLeaf(1, strictHex(branch[1].state, 32)))}
	in := logWithBudget(M{"head_inclusion_proof": M{"tree_size": 2, "leaf_index": 0, "hashes": hashes}})
	if _, r := logCatchup(in, chain, cur, body, true, 1, "", []string{"core"}, "../../.."); r.Verdict != "ADMIT" {
		t.Fatal(r)
	}
	delete(in, "head_inclusion_proof")
	if _, r := logCatchup(in, chain, cur, body, true, 1, "", []string{"core"}, "../../.."); r.Refusal != logBadFrame {
		t.Fatal(r)
	}
	cur.payload = maps.Clone(cur.payload)
	cur.payload["cumulative_entries_count"] = 0
	if kind, code := logChange(body, cur, true, nil); kind != "closure" || code != "LOG_COMPROMISED" {
		t.Fatal(kind, code, anchors[2].TxID)
	}
}

// A 3-to-5 proof includes the frontier leaf, its sibling, the old left subtree,
// and the last leaf. Reordering it or changing either root must be detected.
func TestDraft21CheckpointConsistency(t *testing.T) {
	ids := [][]byte{compactHash([]byte("one")), compactHash([]byte("two")), compactHash([]byte("three")), compactHash([]byte("four")), compactHash([]byte("five"))}
	first, second := lHex(CheckpointRoot(ids[:3])), lHex(CheckpointRoot(ids))
	path := []any{lHex(ckLeaf(2, ids[2])), lHex(ckLeaf(3, ids[3])), lHex(CheckpointRoot(ids[:2])), lHex(ckLeaf(4, ids[4]))}
	if !VerifyCheckpointConsistency(3, 5, path, first, second) {
		t.Fatal("valid 3-to-5 prefix refused")
	}
	powerRoot := lHex(CheckpointRoot(ids[:4]))
	if !VerifyCheckpointConsistency(4, 5, []any{lHex(ckLeaf(4, ids[4]))}, powerRoot, second) {
		t.Fatal("valid power-of-two prefix refused")
	}
	if VerifyCheckpointConsistency(0, 0, []any{}, first, first) || VerifyCheckpointConsistency(1<<53, 1<<53, []any{}, first, first) {
		t.Fatal("size outside PositiveUint53 accepted")
	}
	if VerifyCheckpointConsistency(3, 5, path, second, second) || VerifyCheckpointConsistency(3, 5, path, first, first) || VerifyCheckpointConsistency(3, 5, path[:3], first, second) {
		t.Fatal("incorrect root or truncated proof accepted")
	}
	path[0], path[1] = path[1], path[0]
	if VerifyCheckpointConsistency(3, 5, path, first, second) {
		t.Fatal("reordered proof accepted")
	}
}

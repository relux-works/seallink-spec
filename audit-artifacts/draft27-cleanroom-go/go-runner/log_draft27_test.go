package seallink

import (
	"encoding/hex"
	"strconv"
	"strings"
	"testing"
)

// RUNNERS §2.2 and SPEC-05 §4.1 give the external journal key a separate
// scope for each minimum root height, including an explicitly supplied zero.
func TestDraft27LogSealKeys(t *testing.T) {
	reg := M{"txid": logTestHash("log issuer registration"), "vout": 2}
	sub := M{"subject_kind": "log_seal", "name": "id/operator", "registration": reg, "cutoff_height": 120}
	base := "log_seal:CRED_ISSUER_CLOSED:id/operator:" + Str(reg["txid"]) + ":2:"
	for _, scope := range []string{"*", logTestHash("log ID")} {
		if scope != "*" {
			sub["log_id"] = scope
		}
		for _, floor := range []int64{-1, 0, 100} {
			expected := base + scope
			delete(sub, "min_log_root_height")
			if floor >= 0 {
				sub["min_log_root_height"] = floor
				expected += ":mrh=" + strconv.FormatInt(floor, 10)
			}
			if got := journalClosureKey("CRED_ISSUER_CLOSED", sub); got != expected {
				t.Fatalf("closure key %s, expected %s", got, expected)
			}
		}
	}
}

func TestDraft27RootReanchorPersistence(t *testing.T) {
	const root = "../../.."
	in := originFixture(t, "d27-sbug021-root-seq1-honest-reanchor-updates-lrh")
	j, code := JournalFromSeed(Obj(in["journal"]), journalRunnerScope(in), root)
	if code != "" {
		t.Fatal(code)
	}
	for i, raw := range Arr(in["steps"]) {
		step := Obj(raw)
		if got, _ := VerifyLogCheckpoint(step, []string{"core"}, root, j); got.Verdict != "ADMIT" {
			t.Fatalf("step %d: %v", i+1, got)
		}
		tx := Obj(Obj(Obj(step["chain"])["txs"])[Str(step["checkpoint_txid"])])
		id := Str(Obj(Obj(step["checkpoint"])["payload"])["log_id"])
		head := j.LogHead(id)
		if head["root_log_id"] != id || head["block_hash"] != tx["block_hash"] ||
			Int(head["confirmed_height"]) != Int(tx["confirmed_height"]) || Int(head["log_root_height"]) != Int(tx["confirmed_height"]) {
			t.Fatalf("step %d: root height or anchor differs from active chain", i+1)
		}
	}
	step := Obj(Arr(in["steps"])[0])
	step["expect_root_log_id"] = logTestHash("different root")
	if got := journalSteps(in, []string{"core"}, root); got.Detail == "" {
		t.Fatal("multi-step root postcondition was ignored")
	}
}

func TestDraft27RevocableNotaryHeights(t *testing.T) {
	const root = "../../.."
	mods := []string{"core"}
	in := originFixture(t, "d18-pos-revocable-notary-act-admit")
	chain := Obj(in["chain"])
	pin := Obj(Obj(Obj(in["notary"])["payload"])["notary"])
	anchor := Int(Obj(Obj(chain["txs"])[Str(in["anchor_txid"])])["confirmed_height"])
	if Int(chain["tip_height"]) <= anchor+1 {
		t.Fatal("test requires a tip above both cutoffs")
	}
	for _, tc := range []struct {
		cutoff int64
		want   string
	}{{anchor + 1, ""}, {anchor, "CRED_ISSUER_CLOSED"}} {
		j, code := JournalFromSeed(Obj(in["journal"]), journalRunnerScope(in), root)
		if code != "" {
			t.Fatal(code)
		}
		subject := M{"subject_kind": "role", "name": pin["name"], "registration": pin["registration"], "role": "notary",
			"policy_sha256": objectSHA(pin["role_policy"]), "cutoff_height": tc.cutoff}
		if code := j.RecordClosure(journalRunnerScope(in), M{"cause": "CRED_ISSUER_CLOSED", "subject": subject, "observed_at": chain["now"], "observed_height": chain["tip_height"]}, root); code != "" {
			t.Fatal(code)
		}
		got := logDocumentRun(logDocuments["notary_act"], in, mods, root, j)
		if got.Refusal != tc.want || tc.want == "" && got.Verdict != "ADMIT" {
			t.Fatalf("cutoff %d: %v", tc.cutoff, got)
		}
	}
	// Move the genuine owner's most recent update after the anchor and rotate
	// link.notary. The original signature remains valid under the former key.
	line := Obj(Obj(chain["names"])[Str(pin["name"])])
	updates := Arr(line["updates"])
	u := Obj(updates[len(updates)-1])
	tx := Obj(Obj(chain["txs"])[Str(u["txid"])])
	oldKey := Str(Arr(Obj(pin["role_policy"])["pks"])[0])
	script := strings.Replace(Str(u["output_script_hex"]), hex.EncodeToString([]byte(oldKey)), hex.EncodeToString([]byte("79be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798")), 1)
	if script == u["output_script_hex"] {
		t.Fatal("test requires an embedded role key")
	}
	block := logTestHash("post-anchor notary rotation block")
	Obj(chain["blocks"])[block] = anchor + 1
	for _, record := range []M{u, tx} {
		record["confirmed_height"], record["block_hash"] = anchor+1, block
	}
	u["output_script_hex"] = script
	lOut(tx, u["vout"])["script_pubkey_hex"] = script
	if got := logDocumentIssuer(in, Obj(in["notary"]), pin, "notary", anchor, false, mods, root, nil); got.Verdict != "ADMIT" {
		t.Fatalf("original key at anchor: %v", got)
	}
	if got := logDocumentRun(logDocuments["notary_act"], in, mods, root, nil); got.Refusal != "WIRE_SIGNATURE" {
		t.Fatalf("post-anchor rotation: %v", got)
	}
}

func draft27Anchor(pinned logCandidate, rootHeight int64) M {
	issuer := Obj(pinned.payload["issuer"])
	return M{"log_id": pinned.payload["log_id"], "seq": pinned.payload["seq"], "terminal": pinned.payload["terminal"],
		"root_log_id": pinned.payload["log_id"], "issuer_name": issuer["name"], "issuer_registration": issuer["registration"],
		"genesis_seal_outpoint": pinned.payload["genesis_seal_outpoint"], "checkpoint_state_id": pinned.state, "checkpoint_txid": pinned.txid,
		"denials_root": pinned.payload["denials_root"], "checkpoints_root": pinned.payload["checkpoints_root"], "log_root_height": rootHeight}
}

// The policy anchor itself is an authenticated stop. Its containing checkpoint
// still needs an inclusion proof against a newer head in the same epoch.
func TestDraft27ExactAnchorInclusion(t *testing.T) {
	branch := logTestBranch(t, "exact historical policy anchor")
	ch, path := logTestObservedPath(t, branch)
	pinned := branch[1]
	anchor := draft27Anchor(pinned, branch[0].height)
	in := logWithBudget(M{"chain": ch, "trusted_epoch_anchor": anchor})
	proof := M{"tree_size": 2, "leaf_index": 1, "hashes": []any{lHex(ckLeaf(0, strictHex(branch[0].state, 32)))}}
	delete(Obj(Obj(Obj(ch["txs"])[path[0].TxID])["outputs"]), "0")
	prove := func() Result {
		handled, result := logPreAnchorItem(in, path[1].Envelope, path[1].TxID, path[2].Envelope, path[2].TxID, proof, []string{"core"}, "../../..", nil)
		if !handled {
			t.Fatal("item must be verified as historical")
		}
		return result
	}
	if got := prove(); got.Verdict != "ADMIT" {
		t.Fatalf("exact anchor needs no pre-anchor walk: %v", got)
	}
	anchor["checkpoint_state_id"] = logTestHash("different state")
	if got := prove(); got.Refusal != logBadFrame {
		t.Fatalf("non-exact anchor: %v", got)
	}
	anchor["checkpoint_state_id"] = pinned.state
	proof["hashes"] = []any{}
	if got := prove(); got.Refusal != logBadFrame {
		t.Fatalf("invalid inclusion into newer head: %v", got)
	}
}

// At an exact TEA, the optional proof for a direct next checkpoint uses the
// previous journal head. An inclusion proof for a leaf at its own tree size
// cannot be verified against the new checkpoint as the base.
func TestDraft27ProofAtExactAnchorUsesPreviousHead(t *testing.T) {
	const root = "../../.."
	branch := logTestBranch(t, "proof base at exact TEA")
	ch, path := logTestObservedPath(t, branch)
	pinned := branch[1]
	anchor := draft27Anchor(pinned, branch[0].height)
	scope := ChainScope{"main", mainGenesis}
	j, code := NewFencedJournal(logTestHash("proof base journal"), scope)
	if code != "" {
		t.Fatal(code)
	}
	first, onlyFirst := logTestObservedPath(t, branch[:1])
	in := M{"chain": first, "checkpoint": onlyFirst[0].Envelope, "checkpoint_txid": onlyFirst[0].TxID}
	if got, _ := VerifyLogCheckpoint(in, []string{"core"}, root, j); got.Verdict != "ADMIT" {
		t.Fatal(got)
	}
	in = M{"chain": ch, "checkpoint": path[1].Envelope, "checkpoint_txid": path[1].TxID, "trusted_epoch_anchor": anchor,
		"head_inclusion_proof": M{"tree_size": 1, "leaf_index": 0, "hashes": []any{}}, "is_head": false}
	if got, _ := VerifyLogCheckpoint(in, []string{"core"}, root, j); got.Verdict != "ADMIT" {
		t.Fatalf("valid proof against preceding state: %v", got)
	}
	Obj(in["head_inclusion_proof"])["hashes"] = []any{logTestHash("unconsumed sibling")}
	if got, _ := VerifyLogCheckpoint(in, []string{"core"}, root, j); got.Refusal != logBadFrame {
		t.Fatalf("malformed superfluous proof: %v", got)
	}
}

func TestDraft27SameAnchorRetainsVerifiedPolicy(t *testing.T) {
	const root = "../../.."
	branch := logTestBranch(t, "recording new policy")[:1]
	ch, path := logTestObservedPath(t, branch)
	j, code := NewFencedJournal(logTestHash("policy marker journal"), ChainScope{"main", mainGenesis})
	if code != "" {
		t.Fatal(code)
	}
	in := M{"chain": ch, "checkpoint": path[0].Envelope, "checkpoint_txid": path[0].TxID}
	for i, pos := range []int64{1, 2, 2} {
		if i == 1 {
			in["trusted_epoch_anchor"] = draft27Anchor(branch[0], branch[0].height)
		}
		if result, _ := VerifyLogCheckpoint(in, []string{"core"}, root, j); result.Verdict != "ADMIT" || j.Coordinate().Pos != pos {
			t.Fatalf("step %d: %v, position %d", i+1, result, j.Coordinate().Pos)
		}
	}
	if j.LogHead(Str(branch[0].payload["log_id"]))["tea_verified_at"] != branch[0].state {
		t.Fatal("authenticated policy marker missing after re-verification")
	}
}

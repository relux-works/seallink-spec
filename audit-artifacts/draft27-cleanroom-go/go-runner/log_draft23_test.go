package seallink

import "testing"

// A direct continuation from a seq=1 policy pin authenticates its history
// root as well as its previous-state field, even without a cached journal head.
func TestAnchorSingleLeafDurableClosure(t *testing.T) {
	const root = "../../.."
	branch := logTestBranch(t, "anchor single leaf")[:2]
	pinned := branch[0]
	branch[1].payload["checkpoints_root"] = logTestHash("different commitments")
	ch, path := logTestObservedPath(t, branch)
	issuer := Obj(pinned.payload["issuer"])
	anchor := M{
		"log_id": pinned.payload["log_id"], "root_log_id": pinned.payload["log_id"], "seq": 1, "terminal": false,
		"issuer_name": issuer["name"], "issuer_registration": issuer["registration"],
		"genesis_seal_outpoint": pinned.payload["genesis_seal_outpoint"], "denials_root": pinned.payload["denials_root"],
		"checkpoint_state_id": pinned.state, "checkpoint_txid": pinned.txid,
		"log_root_height": pinned.height, "checkpoints_root": pinned.payload["checkpoints_root"],
	}
	scope := ChainScope{Str(ch["network"]), Str(ch["genesis"])}
	j, code := NewFencedJournal(logTestHash("anchor closure journal"), scope)
	if code != "" {
		t.Fatal(code)
	}
	in := M{"chain": ch, "checkpoint": path[1].Envelope, "checkpoint_txid": path[1].TxID, "trusted_epoch_anchor": anchor}
	got, _ := VerifyLogCheckpoint(in, []string{"core"}, root, j)
	if got.Refusal != "LOG_COMPROMISED" || j.Coordinate().Pos != 1 {
		t.Fatalf("direct continuation: %+v, journal position %d", got, j.Coordinate().Pos)
	}
	snapshot, err := j.Snapshot()
	if err != nil {
		t.Fatal(err)
	}
	restored, code := RestoreJournal(snapshot, scope, j.witness, root)
	if code != "" || restored.Closure("LOG_COMPROMISED", logSub(branch[1].payload)) == nil {
		t.Fatalf("closure did not survive restart (%s)", code)
	}
}

// Membership in the signed head ties the historical batch to the log. A
// separately authenticated historical envelope cannot replace that proof.
func TestPreAnchorDocumentRequiresCheckpointMembership(t *testing.T) {
	in := originFixture(t, "d23-fix14-l3-invocation-executor-tea-notary-log-ctx-admit")
	ctx := Obj(Obj(in["bundle"])["notary_log_ctx"])
	delete(ctx, "checkpoints_proof")
	got := dispatch("invocation", in, []string{"core"}, "../../..")
	if got.Verdict != "REFUSE" || got.Refusal != logBadFrame {
		t.Fatalf("historical checkpoint missing its membership proof: %+v", got)
	}
}

// A same-epoch item before the trusted anchor needs its physical transaction
// and RFC 9162 membership, plus its verified physical spine to genesis.
func TestHistoricalLeafUsesAuthenticatedCheckpointMembership(t *testing.T) {
	branch := logTestBranch(t, "historical leaf and spine")
	ch, path := logTestObservedPath(t, branch)
	head := branch[2]
	anchor := M{"log_id": head.payload["log_id"], "root_log_id": head.payload["log_id"], "seq": 3, "checkpoint_txid": path[2].TxID, "checkpoints_root": head.payload["checkpoints_root"], "log_root_height": branch[0].height}
	proof := M{"tree_size": 2, "leaf_index": 1, "hashes": []any{lHex(ckLeaf(0, strictHex(branch[0].state, 32)))}}
	in := logWithBudget(M{"chain": ch, "trusted_epoch_anchor": anchor})
	prove := func() Result {
		handled, result := logPreAnchorItem(in, path[1].Envelope, path[1].TxID, path[2].Envelope, path[2].TxID, proof, []string{"core"}, "../../..", nil)
		if !handled {
			t.Fatal("historical item bypassed its anchor")
		}
		return result
	}
	if got := prove(); got.Verdict != "ADMIT" {
		t.Fatalf("historical checkpoint: %+v", got)
	}
	outputs := Obj(Obj(Obj(ch["txs"])[path[0].TxID])["outputs"])
	frame := outputs["0"]
	delete(outputs, "0")
	if got := prove(); got.Refusal != logBadFrame {
		t.Fatalf("missing historical spine frame: %+v", got)
	}
	outputs["0"] = frame
	delete(proof, "hashes")
	if got := prove(); got.Refusal != logBadFrame {
		t.Fatalf("unproven historical checkpoint: %+v", got)
	}
}

package seallink

import (
	"maps"
	"testing"
)

// A policy upgrade places its anchor between the durable old head and the
// candidate. The witness must authenticate two distinct historical positions.
func TestLogUpgradeBindsBothJournalAndAnchor(t *testing.T) {
	const root = "../../.."
	branch := logTestBranch(t, "epoch upgrade")
	ch, path := logTestObservedPath(t, branch)
	old, anchor, next := branch[0], branch[1], branch[2]
	id := Str(anchor.payload["log_id"])
	firstLeaf := lHex(ckLeaf(0, strictHex(old.state, 32)))
	secondLeaf := lHex(ckLeaf(1, strictHex(anchor.state, 32)))
	evidence := M{
		"chain": ch, "checkpoint": path[2].Envelope, "checkpoint_txid": next.txid,
		"trusted_epoch_anchor": M{
			"log_id": id, "root_log_id": id, "seq": 2, "terminal": false,
			"issuer_name": Obj(anchor.payload["issuer"])["name"], "issuer_registration": Obj(anchor.payload["issuer"])["registration"],
			"genesis_seal_outpoint": anchor.payload["genesis_seal_outpoint"], "checkpoint_state_id": anchor.state,
			"checkpoint_txid": anchor.txid, "denials_root": anchor.payload["denials_root"],
			"checkpoints_root": anchor.payload["checkpoints_root"], "log_root_height": old.height,
		},
		"head_inclusion_proof":         M{"tree_size": 2, "leaf_index": 1, "hashes": []any{firstLeaf}},
		"head_consistency_proof":       M{"first": 1, "second": 2, "hashes": []any{secondLeaf}},
		"reorg_prev_checkpoint":        path[0].Envelope,
		"reorg_prev_checkpoint_txid":   old.txid,
		"reorg_prev_checkpoints_proof": M{"tree_size": 2, "leaf_index": 0, "hashes": []any{secondLeaf}},
	}
	for _, tc := range []struct {
		previous, omit, refusal string
	}{
		{previous: "active"},
		{previous: "orphaned"},
		{previous: "equivocated", refusal: "LOG_COMPROMISED"},
		{previous: "active", omit: "head_inclusion_proof", refusal: logBadFrame},
		{previous: "active", omit: "head_consistency_proof", refusal: logBadFrame},
		{previous: "active", omit: "reorg_prev_checkpoints_proof", refusal: logBadFrame},
	} {
		t.Run(tc.previous+tc.omit, func(t *testing.T) {
			previous := old
			if tc.previous != "active" {
				previous = logTestBranch(t, "orphaned epoch")[0]
				if tc.previous == "equivocated" {
					previous.payload["batch_root"] = logTestHash("different signed batch")
				}
			}
			priorView, priorPath := logTestObservedPath(t, []logCandidate{previous})
			j, code := NewFencedJournal(logTestHash("upgrade journal"), ChainScope{"main", mainGenesis})
			if code != "" {
				t.Fatal(code)
			}
			first := M{"chain": priorView, "checkpoint": priorPath[0].Envelope, "checkpoint_txid": previous.txid}
			if result, _ := VerifyLogCheckpoint(first, []string{"core"}, root, j); result.Verdict != "ADMIT" {
				t.Fatal(result)
			}
			in := maps.Clone(evidence)
			delete(in, tc.omit)
			result, _ := VerifyLogCheckpoint(in, []string{"core"}, root, j)
			if result.Refusal != tc.refusal {
				t.Fatal(result)
			}
			switch tc.refusal {
			case "":
				if result.Verdict != "ADMIT" || j.LogHead(id)["checkpoint_txid"] != next.txid {
					t.Fatal("missing updated head", result)
				}
			case "LOG_COMPROMISED":
				if j.Closure("LOG_COMPROMISED", logSub(next.payload)) == nil || j.LogHead(id)["checkpoint_txid"] != previous.txid {
					t.Fatal("equivocation did not close the journal at its retained head")
				}
			default:
				if j.Coordinate().Pos != 1 {
					t.Fatal("incomplete proof wrote journal entries")
				}
			}
		})
	}
}

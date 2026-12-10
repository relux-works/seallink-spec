package seallink

import (
	"encoding/hex"
	"maps"
)

// Return the suffix of the presenter-supplied handover evidence applicable
// to an already identified checkpoint in the head's authenticated lineage.
func logProofSuffix(in M, p M) M {
	opts := maps.Clone(in)
	delete(opts, "predecessor_terminal_checkpoint")
	pred := Str(p["predecessor_log_id"])
	delete(opts, "predecessor_chain")
	if pred != "" {
		chain := Arr(in["predecessor_chain"])
		for i, item := range chain {
			if Obj(Obj(Obj(item)["checkpoint"])["payload"])["log_id"] == pred {
				opts["predecessor_chain"] = chain[i:]
				break
			}
		}
	}
	return opts
}

func logRecordIntro(in, proof, rec, head M, headID string, mods []string, root string, journals ...*FencedJournal) (int64, Result) {
	env := Obj(proof["checkpoint"])
	cp := Obj(env["payload"])
	hp := Obj(head["payload"])
	txid := Str(proof["checkpoint_txid"])
	rp := Obj(rec["payload"])
	if in["__fraud_record_inclusion"] != true && cp["log_id"] != rp["log_id"] || cp["role"] != hp["role"] || !logActorEqual(Obj(cp["issuer"]), Obj(hp["issuer"])) {
		return 0, refused(logBadFrame)
	}
	endID := headID
	crossed := cp["log_id"] != hp["log_id"]
	var j *FencedJournal
	if len(journals) != 0 {
		j = journals[0]
	}
	if handled, result := logPreAnchorItem(in, env, txid, head, headID, Obj(proof["checkpoints_proof"]), mods, root, j, proof); handled {
		if result.Verdict != "ADMIT" {
			return 0, result
		}
	} else {
		if crossed {
			hp, headID = logTerminalEvidence(in, env, txid, j)
			if hp == nil {
				return 0, refused(logBadFrame)
			}
		}

		opts := logProofSuffix(in, cp)
		opts["checkpoint"], opts["checkpoint_txid"], opts["is_head"] = env, txid, false
		delete(opts, "expected_log_id")
		delete(opts, "prev_checkpoint")
		delete(opts, "prev_checkpoint_txid")
		// The enclosing head consumed its own catch-up evidence. This
		// historical item is authenticated as a separate, stateless checkpoint.
		for _, key := range logCatchupFields {
			delete(opts, key)
		}
		if r, _ := VerifyLogCheckpoint(opts, mods, root, nil); r.Verdict != "ADMIT" {
			return 0, r
		}
		if txid == headID {
			if !crossed && !logEqual(env, head) {
				return 0, refused(logBadFrame)
			}
		} else {
			sid, e := CheckpointStateID(cp)
			if e != nil || !logInclusion(hex.EncodeToString(sid), Int(cp["seq"]), Int(hp["seq"]), Obj(proof["checkpoints_proof"]), Str(hp["checkpoints_root"])) {
				return 0, refused(logBadFrame)
			}
		}
	}
	var tag byte
	switch rp["type"] {
	case "seallink-log-revocation/1":
		tag = 2
	case "seallink-log-reinstatement/1":
		tag = 3
	default:
		return 0, refused(logBadFrame)
	}
	id, e := logJCSHash(rec)
	bp := Obj(proof["batch_proof"])
	if e != nil || bp["leaf_digest"] != hex.EncodeToString(taggedBytes("seallink-log-entry/1", []byte{tag}, strictHex(id, 32))) || !logBatchProof(bp, cp) {
		return 0, refused(logBadFrame)
	}
	h := Int(Obj(Obj(Obj(in["chain"])["txs"])[txid])["confirmed_height"])
	end := Int(Obj(Obj(Obj(in["chain"])["txs"])[headID])["confirmed_height"])
	target := Int(Obj(Obj(Obj(in["chain"])["txs"])[endID])["confirmed_height"])
	if h > end || h > target {
		return 0, refused(logBadFrame)
	}
	return h, admitted()
}

func logDenial(in, smt, record, inclusion, head M, headID, key, role string, mods []string, root string, j *FencedJournal) Result {
	hp := Obj(head["payload"])
	if smt["key_str"] != key || !VerifySmtProof(smt, strictHex(Str(hp["denials_root"]), 32)) {
		return refused(logBadFrame)
	}
	if smt["state"] == "absent" {
		return admitted()
	}
	rp := Obj(record["payload"])
	id, e := logJCSHash(record)
	if e != nil || record == nil || id != smt["value"] || rp["denial_key"] != key || rp["role"] != role || rp["genesis"] != hp["genesis"] || rp["network"] != hp["network"] || !logActorEqual(Obj(rp["issuer"]), Obj(hp["issuer"])) {
		return refused(logBadFrame)
	}
	if rp["log_id"] != hp["log_id"] && inclusion == nil {
		return refused(logBadFrame)
	}
	kind := Str(rp["type"])
	if kind != "seallink-log-revocation/1" && kind != "seallink-log-reinstatement/1" {
		return refused(logBadFrame)
	}
	if code := logWire(record, kind, mods, root); code != "" {
		return refused(code)
	}
	h := Int(Obj(Obj(Obj(in["chain"])["txs"])[headID])["confirmed_height"])
	if inclusion != nil {
		intro, r := logRecordIntro(in, inclusion, record, head, headID, mods, root, j)
		if r.Verdict != "ADMIT" {
			return r
		}
		h = intro
	}
	r := logDocumentIssuer(in, record, Obj(rp["issuer"]), role, h, false, mods, root, j)
	if r.Verdict != "ADMIT" {
		return r
	}
	if kind == "seallink-log-revocation/1" || in["allow_reinstatement"] == false {
		return refused("LOG_ENTRY_REVOKED")
	}
	return admitted()
}

// Odd-node promotion splits an N-leaf tree at its largest power-of-two
// subtree. Reading branch directions from the root must end at one leaf.
func logBatchProof(proof M, payload M) bool {
	size := Int(payload["batch_count"])
	if size < 1 || size > 65536 || !validBatchProof(proof, Str(payload["batch_root"])) {
		return false
	}
	steps := Arr(proof["steps"])
	for i := len(steps) - 1; i >= 0; i-- {
		if size <= 1 {
			return false
		}
		left := int64(1)
		for left*2 < size {
			left *= 2
		}
		switch Obj(steps[i])["side"] {
		case "R":
			size = left
		case "L":
			size -= left
		default:
			return false
		}
	}
	return size == 1
}

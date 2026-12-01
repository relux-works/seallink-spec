package seallink

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"maps"
)

// CheckpointStateID implements SPEC-05 §6 for a checkpoint payload.
// Every semantic field, including prev_checkpoint_id, remains in the preimage.
func CheckpointStateID(payload M) ([]byte, error) {
	if payload == nil || payload["type"] != "seallink-log-checkpoint/1" {
		return nil, errors.New("expected checkpoint payload")
	}
	p := maps.Clone(payload)
	delete(p, "prev_log_outpoint")
	b, err := Canonical(p)
	if err != nil {
		return nil, err
	}
	h := sha256.Sum256(b)
	return h[:], nil
}

func logJCSHash(obj any) (string, error) {
	b, err := Canonical(obj)
	if err != nil {
		return "", err
	}
	h := sha256.Sum256(b)
	return hex.EncodeToString(h[:]), nil
}

func logEqual(a, b any) bool {
	aa, e1 := Canonical(a)
	bb, e2 := Canonical(b)
	return e1 == nil && e2 == nil && bytes.Equal(aa, bb)
}

// logCandidate contains a wire-checked envelope bound to its chain anchor.
// State comparisons only use inputs authenticated by the checkpoint verifier.
type logCandidate struct {
	env, payload       M
	txid, block, state string
	height             int64
}

func logNewCandidate(env M, txid, block string, height int64) (logCandidate, error) {
	p := Obj(env["payload"])
	id, err := CheckpointStateID(p)
	return logCandidate{env, p, txid, block, hex.EncodeToString(id), height}, err
}

func (c logCandidate) headBody() (M, error) {
	p := c.payload
	envelopeID, err := logJCSHash(c.env)
	if err != nil {
		return nil, err
	}
	objID, err := logJCSHash(p)
	if err != nil {
		return nil, err
	}
	issuer := Obj(p["issuer"])
	body := M{"log_id": p["log_id"], "role": p["role"], "issuer_name": issuer["name"],
		"issuer_registration": issuer["registration"], "max_seq": p["seq"],
		"checkpoint_id": envelopeID, "checkpoint_object_id": objID, "checkpoint_state_id": c.state,
		"checkpoint_txid": c.txid, "block_hash": c.block, "confirmed_height": c.height,
		"denials_root": p["denials_root"], "checkpoints_root": p["checkpoints_root"], "terminal": p["terminal"]}
	if v, ok := p["predecessor_log_id"]; ok {
		body["predecessor_log_id"] = v
	}
	for _, prefix := range []string{"next_log", "handover_next"} {
		if policy, ok := p[prefix+"_policy"]; ok {
			body[prefix+"_policy"] = policy
			body[prefix+"_outpoint"] = M{"txid": c.txid, "vout": 1}
		}
	}
	return body, nil
}

func logScopedID(p M, predecessorRoot string) (string, error) {
	issuer := Obj(p["issuer"])
	fields := M{"network": p["network"], "genesis": p["genesis"], "role": p["role"],
		"genesis_seal_outpoint": p["genesis_seal_outpoint"], "issuer_name": issuer["name"], "issuer_registration": issuer["registration"]}
	if pred, ok := p["predecessor_log_id"]; ok {
		if len(strictHex(predecessorRoot, 32)) == 0 {
			return "", errors.New("missing authenticated predecessor root")
		}
		fields["predecessor_log_id"] = pred
		fields["predecessor_terminal_denials_root"] = predecessorRoot
	}
	b, err := Canonical(fields)
	if err != nil {
		return "", err
	}
	return hex.EncodeToString(taggedBytes("seallink-log-id/1", b)), nil
}

func logCheckLink(previous, current logCandidate) bool {
	p, c := previous.payload, current.payload
	if p["terminal"] != false || !logEqual(p["log_id"], c["log_id"]) ||
		Int(c["seq"]) != Int(p["seq"])+1 || c["prev_checkpoint_id"] != previous.state ||
		!logEqual(c["prev_log_outpoint"], M{"txid": previous.txid, "vout": 1}) {
		return false
	}
	return Int(c["cumulative_entries_count"]) == Int(p["cumulative_entries_count"])+Int(c["batch_count"])
}

// logChange determines the journal write after authenticating a candidate.
// oldOnChain refers to the recorded block at its recorded height. ancestor
// is supplied only after authenticating both its anchor and inclusion proof.
func logChange(old M, current logCandidate, oldOnChain bool, ancestor *logCandidate) (kind, refusal string) {
	if old == nil {
		return "log-head", ""
	}
	p := current.payload
	issuer := Obj(p["issuer"])
	if old["issuer_name"] != issuer["name"] || !logEqual(old["issuer_registration"], issuer["registration"]) || old["role"] != p["role"] {
		return "", "CHAIN_FRAME_INVALID"
	}
	n, k := Int(old["max_seq"]), Int(p["seq"])
	state := Str(old["checkpoint_state_id"])
	if len(strictHex(state, 32)) != 32 || n <= 0 || k < n {
		return "", "CHAIN_FRAME_INVALID"
	}
	if k == n {
		if state != current.state {
			return "closure", "LOG_COMPROMISED"
		}
		if current.txid == old["checkpoint_txid"] && current.block == old["block_hash"] {
			return "", ""
		}
		if oldOnChain {
			return "", "CHAIN_FRAME_INVALID"
		}
		return "log-head", ""
	}
	if !oldOnChain {
		if ancestor == nil || Int(ancestor.payload["seq"]) != n || ancestor.payload["log_id"] != p["log_id"] {
			return "", "CHAIN_FRAME_INVALID"
		}
		if ancestor.state != state {
			return "closure", "LOG_COMPROMISED"
		}
	} else {
		if k == n+1 && (p["prev_checkpoint_id"] != state || !logEqual(old["next_log_outpoint"], p["prev_log_outpoint"])) {
			return "", logBadFrame
		}
		if k > n+1 && ancestor == nil {
			return "", logBadFrame
		}
		if ancestor != nil {
			id, e := logJCSHash(ancestor.env)
			if e != nil || id != old["checkpoint_id"] || ancestor.txid != old["checkpoint_txid"] || ancestor.state != state || !logEqual(ancestor.payload["next_log_policy"], old["next_log_policy"]) {
				return "", logBadFrame
			}
		}
	}
	if old["terminal"] == true {
		return "", "CHAIN_FRAME_INVALID"
	}
	return "log-head", ""
}

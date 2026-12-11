package seallink

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"maps"
	"math/bits"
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
	rootLogID          string
	anchorParentTxID   string
	teaVerifiedAt      string
	rootHeight         int64
	height             int64
}

func logNewCandidate(env M, txid, block string, height int64) (logCandidate, error) {
	p := Obj(env["payload"])
	id, err := CheckpointStateID(p)
	return logCandidate{env: env, payload: p, txid: txid, block: block, state: hex.EncodeToString(id), height: height}, err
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
		"checkpoint_txid": c.txid, "block_hash": c.block, "confirmed_height": c.height, "log_root_height": c.rootHeight,
		"cumulative_entries_count": p["cumulative_entries_count"], "checkpoints_peaks": logColdPeaks(p),
		"denials_root": p["denials_root"], "checkpoints_root": p["checkpoints_root"], "terminal": p["terminal"]}
	if c.teaVerifiedAt != "" {
		body["tea_verified_at"] = c.teaVerifiedAt
	}
	if p["predecessor_log_id"] == nil {
		body["root_log_id"] = p["log_id"]
	} else if c.rootLogID != "" {
		body["root_log_id"] = c.rootLogID
	}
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

// A cold head can reconstruct the entire frontier from the root only when
// the tree has one peak. An empty frontier otherwise denotes unavailable history.
func logColdPeaks(p M) []any {
	n := Int(p["seq"]) - 1
	if n > 0 && n&(n-1) == 0 {
		return []any{p["checkpoints_root"]}
	}
	return []any{}
}

func logNextPeaks(old, p M) ([]any, bool) {
	n := Int(old["max_seq"]) - 1
	src := Arr(old["checkpoints_peaks"])
	if n < 0 || src == nil || old["cumulative_entries_count"] == nil {
		return nil, false
	}
	if Int(p["cumulative_entries_count"]) != Int(old["cumulative_entries_count"])+Int(p["batch_count"]) {
		return nil, false
	}
	// At a power of two the one peak is fully determined even if a
	// sparse imported index dropped it. Never let [] disable root checking.
	if len(src) == 0 && n > 0 && n&(n-1) == 0 {
		src = []any{old["checkpoints_root"]}
	}
	if len(src) != bits.OnesCount64(uint64(n)) {
		return logColdPeaks(p), len(src) == 0
	}
	hashes := make([][]byte, 0, len(src)+1)
	for _, item := range src {
		h := strictHex(Str(item), 32)
		if h == nil {
			return nil, false
		}
		hashes = append(hashes, h)
	}
	if logPeakRoot(hashes) != Str(old["checkpoints_root"]) {
		return nil, false
	}
	leaf := ckLeaf(uint64(n), strictHex(Str(old["checkpoint_state_id"]), 32))
	for count := n; count&1 != 0; count >>= 1 {
		leaf = ckNode(hashes[len(hashes)-1], leaf)
		hashes = hashes[:len(hashes)-1]
	}
	hashes = append(hashes, leaf)
	if logPeakRoot(hashes) != Str(p["checkpoints_root"]) {
		return nil, false
	}
	peaks := make([]any, len(hashes))
	for i, h := range hashes {
		peaks[i] = hex.EncodeToString(h)
	}
	return peaks, true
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
	return (Int(c["batch_count"]) != 0 || c["denials_root"] == p["denials_root"]) && Int(c["cumulative_entries_count"]) == Int(p["cumulative_entries_count"])+Int(c["batch_count"])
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
		if current.txid == old["checkpoint_txid"] && current.block == old["block_hash"] && current.height == lNum(old["confirmed_height"]) {
			if current.teaVerifiedAt != "" && current.teaVerifiedAt != Str(old["tea_verified_at"]) {
				return "log-head", ""
			}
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
		// When the configured TEA is the actual parent, the UTXO walk
		// terminates at that verified outpoint. Journal state, roots and
		// cumulative counts still constrain the direct increment below.
		if k == n+1 && current.anchorParentTxID == "" && !logEqual(old["next_log_outpoint"], p["prev_log_outpoint"]) {
			return "", logBadFrame
		}
		// For a jump, the caller binds the journaled output by walking the UTXO spine.
		if ancestor != nil {
			if ancestor.state != state {
				return "closure", "LOG_COMPROMISED"
			}
			id, e := logJCSHash(ancestor.env)
			if e != nil || id != old["checkpoint_id"] || ancestor.txid != old["checkpoint_txid"] || ancestor.state != state || !logEqual(ancestor.payload["next_log_policy"], old["next_log_policy"]) {
				return "", logBadFrame
			}
		}
	}
	old = logReorgFrontier(old, ancestor, oldOnChain)
	if old["terminal"] == true {
		return "", "CHAIN_FRAME_INVALID"
	}
	if k > n+1 && Int(p["cumulative_entries_count"]) < Int(old["cumulative_entries_count"])+Int(p["batch_count"]) {
		return "closure", "LOG_COMPROMISED"
	}
	if k == n+1 {
		if old["cumulative_entries_count"] == nil || Arr(old["checkpoints_peaks"]) == nil {
			return "", "JOURNAL_LOST"
		}
		if _, ok := logNextPeaks(old, p); !ok || p["prev_checkpoint_id"] != state || Int(p["batch_count"]) == 0 && p["denials_root"] != old["denials_root"] {
			return "closure", "LOG_COMPROMISED"
		}
	}
	return "log-head", ""
}

// A durable frontier commits to both the tree size and its bagged root.
func journalLogHeadCode(body M) string {
	n := Int(body["max_seq"])
	peaks := Arr(body["checkpoints_peaks"])
	if n < 1 || n > 4096 || n == 4096 && body["terminal"] != true || peaks == nil {
		return "WIRE_MEMBER"
	}
	if len(peaks) == 0 && bits.OnesCount64(uint64(n-1)) > 1 && hex32(body["checkpoints_root"]) && body["checkpoints_root"] != lHex(CheckpointRoot(nil)) {
		return ""
	}
	if len(peaks) != bits.OnesCount64(uint64(n-1)) {
		return "WIRE_MEMBER"
	}
	var hashes [][]byte
	for _, p := range peaks {
		hash := strictHex(Str(p), 32)
		if hash == nil {
			return "WIRE_MEMBER"
		}
		hashes = append(hashes, hash)
	}
	if logPeakRoot(hashes) != Str(body["checkpoints_root"]) {
		return "WIRE_MEMBER"
	}
	return ""
}

// Snapshot seeds use their own closed projection, not the durable LogHead
// body. An absent field establishes no fact; validate a supplied frontier.
func validLogHeadSeed(h M, root string) bool {
	if ValidateSchema(root, "schemas/runner-contract.schema.json#/$defs/LogHeadSeed", h) != "" {
		return false
	}
	if _, exists := h["checkpoints_peaks"]; !exists {
		return true
	}
	peaks := Arr(h["checkpoints_peaks"])
	if len(peaks) == 0 {
		return true
	}
	if h["checkpoints_root"] == nil {
		return false
	}
	return journalLogHeadCode(h) == ""
}

// A reorg witness with the same state ID authenticates every semantic field
// omitted from a sparse seed. At seq 1 the frontier can be recovered exactly.
func logReorgFrontier(old M, ancestor *logCandidate, active bool) M {
	if ancestor == nil || active || ancestor.state != old["checkpoint_state_id"] {
		return old
	}
	restored := maps.Clone(old)
	restored["cumulative_entries_count"] = ancestor.payload["cumulative_entries_count"]
	if restored["checkpoints_root"] == nil {
		restored["checkpoints_root"] = ancestor.payload["checkpoints_root"]
	}
	if restored["checkpoints_peaks"] == nil {
		restored["checkpoints_peaks"] = logColdPeaks(ancestor.payload)
	}
	return restored
}

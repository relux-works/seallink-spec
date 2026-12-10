package seallink

import "strconv"

// The multi-step harness has exclusive ownership of its local journal and CAS
// witness. Publish a new writer token only after the recovery entry commits.
func attendedRecoveryStep(j *FencedJournal, step, seed M, root string) string {
	prev := j.Coordinate()
	for _, k := range []string{"fenced_at", "new_write_token", "boundary_height", "boundary_header_time"} {
		if step[k] == nil {
			return "WIRE_MEMBER"
		}
	}
	next := Int(step["new_write_token"])
	if next <= prev.Token {
		return "WIRE_INTEGER"
	}
	priorFence := Int(Obj(seed["recovery_epoch_cutoff"])["fenced_at"])
	for _, raw := range j.entries {
		entry := journalDecode(raw)
		if entry["kind"] == "recovery" {
			priorFence = max(priorFence, Int(Obj(entry["body"])["fenced_at"]))
		}
	}
	if Int(step["fenced_at"]) < priorFence {
		return "WIRE_INTEGER"
	}
	body := M{"fenced_at": step["fenced_at"], "prev_write_token": prev.Token, "new_write_token": next,
		"boundary_height": step["boundary_height"], "boundary_header_time": step["boundary_header_time"]}
	w, ok := j.witness.(*CASWitness)
	if !ok {
		return "JOURNAL_LOST"
	}
	if code := j.Append(prev.Scope, "recovery", body, root, Obj(step["chain"])); code != "" {
		return code
	}
	w.mu.Lock()
	w.head.Token = next
	w.mu.Unlock()
	j.head.Token = next
	return ""
}

func (j *FencedJournal) recoveryProof(kind string, body M, supplied ...M) string {
	var height, t, fence int64
	switch kind {
	case "recovery":
		height, t, fence = Int(body["boundary_height"]), Int(body["boundary_header_time"]), Int(body["fenced_at"])
	case "boundary":
		if j.fencedAt == nil {
			return "JOURNAL_FENCED"
		}
		height, t, fence = Int(body["block_height"]), Int(body["header_time"]), *j.fencedAt
	default:
		return ""
	}
	if t <= fence+7200 {
		return ""
	}
	if len(supplied) != 1 || supplied[0] == nil {
		return "CHAIN_FRAME_INVALID"
	}
	chain := supplied[0]
	if chain["network"] != j.head.Scope.Network || chain["genesis"] != j.head.Scope.Genesis {
		return "CHAIN_MISMATCH"
	}
	if height > Int(chain["tip_height"]) {
		return "CHAIN_FRAME_INVALID"
	}
	if tm, ok := Obj(chain["block_times"])[strconv.FormatInt(height, 10)]; !ok || Int(tm) != t {
		return "CHAIN_FRAME_INVALID"
	}
	for hash, v := range Obj(chain["blocks"]) {
		if Int(v) == height && (kind == "recovery" || body["block_hash"] == hash) {
			return ""
		}
	}
	return "CHAIN_FRAME_INVALID"
}

package seallink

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
		return "JOURNAL_FENCED"
	}
	priorFence := Int(Obj(seed["recovery_epoch_cutoff"])["fenced_at"])
	for _, raw := range j.entries {
		entry := journalDecode(raw)
		if entry["kind"] == "recovery" {
			priorFence = max(priorFence, Int(Obj(entry["body"])["fenced_at"]))
		}
	}
	if Int(step["fenced_at"]) < priorFence {
		return "JOURNAL_FENCED"
	}
	body := M{"fenced_at": step["fenced_at"], "prev_write_token": prev.Token, "new_write_token": next,
		"boundary_height": step["boundary_height"], "boundary_header_time": step["boundary_header_time"]}
	w, ok := j.witness.(*CASWitness)
	if !ok {
		return "JOURNAL_LOST"
	}
	if code := j.Append(prev.Scope, "recovery", body, root); code != "" {
		return code
	}
	w.mu.Lock()
	w.head.Token = next
	w.mu.Unlock()
	j.head.Token = next
	return ""
}

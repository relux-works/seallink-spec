package seallink

// observeJournal checks a vector's no-write postconditions against the journal
// actually used by the verifier. Check the appended entries as well as the head
// so a closure on an existing subject cannot evade the closure-only assertion.
func observeJournal(j *FencedJournal, in M) func(Result) Result {
	writes, closures := in["expect_zero_writes"] == true, in["expect_zero_closures"] == true
	if j == nil || (!writes && !closures) {
		return func(r Result) Result { return r }
	}
	j.mu.Lock()
	start, head := len(j.entries), j.head
	j.mu.Unlock()
	return func(result Result) Result {
		j.mu.Lock()
		defer j.mu.Unlock()
		if writes && (j.head != head || len(j.entries) != start) {
			return assertFailed(result, "journal changed despite expect_zero_writes")
		}
		if closures {
			if len(j.entries) < start {
				return assertFailed(result, "journal was truncated during verification")
			}
			for _, entry := range j.entries[start:] {
				if journalDecode(entry)["kind"] == "closure" {
					return assertFailed(result, "journal appended a closure despite expect_zero_closures")
				}
			}
		}
		return result
	}
}

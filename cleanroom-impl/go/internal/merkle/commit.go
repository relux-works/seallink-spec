package merkle

import (
	"seallink-cleanroom/internal/hashes"
	"seallink-cleanroom/internal/jcs"
)

// ---- FencedJournal hash chain (SPEC-06 §6 item 1) ---------------------------

// JournalC0 returns c(0) = H_tag("seallink-journal/1", journal_id_32B).
func JournalC0(journalID []byte) ([]byte, error) {
	if len(journalID) != 32 {
		return nil, malformed("journal_id must be 32 bytes")
	}
	return hashes.Tagged(TagJournal, journalID), nil
}

// JournalNext returns c(n) = H_tag("seallink-journal/1", c(n-1) || canonical_JCS(entry_n)).
// The entry is hashed exactly as given (wire validation of entry_n,
// entry_n.pos == n and entry_n.prev_commitment == c(n-1) are caller checks).
func JournalNext(prev []byte, entry map[string]any) ([]byte, error) {
	if len(prev) != 32 {
		return nil, malformed("previous commitment must be 32 bytes")
	}
	b, err := jcs.Canonical(entry)
	if err != nil {
		return nil, err
	}
	return hashes.Tagged(TagJournal, prev, b), nil
}

// JournalChain returns [c(0), c(1), ..., c(n)] for entries 1..n.
func JournalChain(journalID []byte, entries []map[string]any) ([][]byte, error) {
	c, err := JournalC0(journalID)
	if err != nil {
		return nil, err
	}
	out := [][]byte{c}
	for _, e := range entries {
		if c, err = JournalNext(c, e); err != nil {
			return nil, err
		}
		out = append(out, c)
	}
	return out, nil
}

// ---- salted clause commitments (SPEC-01 §5, SL-WIRE-014) --------------------

// ClauseCommit returns commit(salt_32B, obj) = H_tag("seallink-clause/1", salt_32B || canonical_JCS(obj)).
func ClauseCommit(salt []byte, obj any) ([]byte, error) {
	b, err := jcs.Canonical(obj)
	if err != nil {
		return nil, err
	}
	return ClauseCommitBytes(salt, b)
}

// ClauseCommitBytes returns H_tag("seallink-clause/1", salt_32B || body_bytes)
// (raw byte bodies, e.g. private profile-section payloads).
func ClauseCommitBytes(salt, body []byte) ([]byte, error) {
	if len(salt) != 32 {
		return nil, malformed("clause salt must be 32 bytes")
	}
	return hashes.Tagged(TagClause, salt, body), nil
}

// VerifyClauseDisclosure recomputes commit(salt, obj) and requires byte
// equality with the committed digest.
func VerifyClauseDisclosure(salt []byte, obj any, committed []byte) (bool, error) {
	c, err := ClauseCommit(salt, obj)
	if err != nil {
		return false, err
	}
	return bytesEqual(c, committed), nil
}

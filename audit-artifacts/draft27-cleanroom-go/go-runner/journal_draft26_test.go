package seallink

import "testing"

func TestDraft26ScopedNonceSeed(t *testing.T) {
	j, scope, root := journalTestNew(t)
	nonce := journalHash("nonce")
	gid := journalHash("grant")
	seed := M{"journal_id": j.head.JournalID, "nonces": M{gid: nonce, "auth": nonce}}
	restored, code := JournalFromSeed(seed, scope, root, "core")
	if code != "" {
		t.Fatal(code)
	}
	if restored.Nonce(gid, nonce) == nil || restored.Nonce("auth", nonce) == nil || restored.Nonce("owner-command", nonce) != nil || restored.Nonce(journalHash("other grant"), nonce) != nil {
		t.Fatal("nonce crossed scope boundaries")
	}
}

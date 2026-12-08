package seallink

import (
	"strings"
	"testing"
)

// Equal/stale coordinates cannot be reused under a fresh migration ID for
// the same label after restart. A separate label may start at position zero.
func TestDraft20MigrationWatermarkReplay(t *testing.T) {
	j, scope, root := journalTestNew(t)
	makeBody := func(id, label string, pos int) M {
		return M{"migration_id": strings.Repeat(id, 32), "holder_name": "id/alice", "service_type": "mail", "label": label, "source_name": "id/source", "source_registration": M{"txid": strings.Repeat("fa", 32), "vout": 0}, "holder_registration": M{"txid": strings.Repeat("a1", 32), "vout": 0}, "source_journal_pos": pos, "inventory_sha256": strings.Repeat("a1", 32), "recorded_at": 100}
	}
	if code := j.Append(scope, "migration-applied", makeBody("11", "work", 4), root); code != "" {
		t.Fatal(code)
	}
	replay, res := journalRestart(j, root)
	if replay == nil {
		t.Fatalf("restart: %+v", res)
	}
	start := replay.Coordinate()
	for _, pos := range []int{3, 4} {
		if c := replay.Append(scope, "migration-applied", makeBody("22", "work", pos), root); c != badMigration || replay.Coordinate() != start {
			t.Fatalf("position %d: %s", pos, c)
		}
	}
	if c := replay.Append(scope, "migration-applied", makeBody("22", "home", 0), root); c != "" {
		t.Fatal(c)
	}
	if c := replay.Append(scope, "migration-applied", makeBody("33", "work", 5), root); c != "" {
		t.Fatal(c)
	}
}

// Uncertainty is keyed to the reserved invocation. Presenting a new nonce
// cannot reuse its single-use grant; a different grant is unaffected.
func TestDraft20CompetingSingleUseReservation(t *testing.T) {
	j, scope, root := journalTestNew(t)
	hash := func(b string) string { return strings.Repeat(b, 32) }
	r := M{"action": "mail/read", "expires_at": 1000, "grant_id": hash("11"), "invocation_id": hash("22"), "nonce": hash("33"), "recorded_at": 900, "reservations": []any{}, "single_use": true, "use_txid": hash("44")}
	if c := j.Append(scope, "reservation", r, root); c != "" {
		t.Fatal(c)
	}
	if v, ok := j.InvocationReplay(hash("11"), hash("22"), hash("33"), true); !ok || v.Verdict != "UNCERTAIN" {
		t.Fatalf("original: %+v", v)
	}
	if v, ok := j.InvocationReplay(hash("11"), hash("55"), hash("66"), true); !ok || v.Refusal != "INVOKE_REPLAY" {
		t.Fatalf("competing: %+v", v)
	}
	if _, ok := j.InvocationReplay(hash("77"), hash("55"), hash("66"), true); ok {
		t.Fatal("unrelated grant blocked")
	}
	before := j.Coordinate()
	r["invocation_id"] = hash("55")
	r["nonce"] = hash("66")
	if c := j.Append(scope, "reservation", r, root); c != "INVOKE_REPLAY" || j.Coordinate() != before {
		t.Fatalf("competing append: %s", c)
	}
}

// RUNNERS §2 permits an ID-only migration marker. Supplying any watermark
// field opts into the full six-part namespace and position.
func TestMigrationWatermarkSeedRequiresBothRegistrations(t *testing.T) {
	j, scope, root := journalTestNew(t)
	id := strings.Repeat("12", 32)
	seed := M{"journal_id": j.Coordinate().JournalID, "migrations_applied": []any{id}}
	if _, c := JournalFromSeed(seed, scope, root); c != "" {
		t.Fatalf("ID-only seed: %s", c)
	}
	seed["migrations_applied"] = []any{M{
		"migration_id": id, "holder_name": "id/holder", "service_type": "mail",
		"label": "work", "source_name": "id/source", "source_journal_pos": 2,
	}}
	if _, c := JournalFromSeed(seed, scope, root); c != "JOURNAL_LOST" {
		t.Fatalf("partial watermark seed: %q", c)
	}
}

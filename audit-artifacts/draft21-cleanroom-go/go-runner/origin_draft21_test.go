package seallink

import "testing"

// The same spelling may appear in live and historical indexes. A single
// registration outpoint cannot authenticate two different spellings.
func TestDraft21RegistrationIdentity(t *testing.T) {
	point := M{"txid": "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa", "vout": 0}
	reg := M{"registration": point, "updates": []any{M{"txid": point["txid"], "vout": 0}}}
	names := M{"id/alpha": reg}
	ch := M{"names": names, "name_registrations": M{"id/alpha": []any{reg}}}
	if line := originLines(ch)[originPoint(point)]; line.name != "id/alpha" || !line.complete(100) {
		t.Fatal("consistent registration unavailable")
	}
	names["id/beta"] = reg
	if line := originLines(ch)[originPoint(point)]; line.complete(100) {
		t.Fatal("ambiguous registration treated as authoritative")
	}
}

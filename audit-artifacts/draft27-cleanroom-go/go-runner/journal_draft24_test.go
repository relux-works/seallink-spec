package seallink

import (
	"strconv"
	"testing"
)

func TestStagedRecoveryCatchesUpBeforeWaitingForBoundary(t *testing.T) {
	j, scope, root := journalTestNew(t)
	prior := j.Coordinate()
	body := M{"fenced_at": 5, "boundary_header_time": 6, "boundary_height": 101, "prev_write_token": 0, "new_write_token": 1}
	if code := j.Append(scope, "recovery", body, root); code != "" {
		t.Fatal(code)
	}
	raw, err := j.Snapshot()
	if err != nil {
		t.Fatal(err)
	}
	// Crash after local staging of the recovery entry, before its external CAS.
	external := &CASWitness{head: prior}
	recovered, code := RestoreJournal(raw, scope, external, root)
	if code != "" {
		t.Fatal(code)
	}
	if external.Read() != j.Coordinate() || recovered.Check(scope) != "JOURNAL_FENCED" {
		t.Fatal("recovery must finish witness catch-up while keeping effect operations fenced")
	}
	if code := recovered.Append(scope, "boundary", M{"block_height": 102, "block_hash": journalMainGenesis, "header_time": 7206}, root, recoveryTestChain(scope, 102, 7206)); code != "" {
		t.Fatal(code)
	}
	if code := recovered.Check(scope); code != "" {
		t.Fatal(code)
	}
}

func TestDelegatedQuotaWindowConservation(t *testing.T) {
	quota := func(window, amount string) M {
		return M{"kind": "seallink/count", "resource": "library", "unit": "reads", "window": window, "max": amount}
	}
	group := M{"action": "mail/read", "target": "library", "quotas": []any{quota("blocks:100", "1")}}
	delegate := M{"pools": []any{quota("blocks:100", "1")}, "groups": []any{M{"ranges": []any{M{"count": 1}}, "template": M{"capabilities": []any{group}}}}}
	root := []any{M{"action": "mail/read", "target": "library", "quotas": []any{quota("term", "2"), quota("blocks:100", "1")}}}
	if (actionRules{}).conservesQuotaWindows(delegate, root) {
		t.Fatal("missing term pool")
	}
	delegate["pools"] = []any{quota("blocks:100", "1"), quota("term", "2")}
	if (actionRules{}).conservesQuotaWindows(delegate, root) {
		t.Fatal("missing per-capability term limit")
	}
	group["quotas"] = []any{quota("blocks:100", "1"), quota("term", "2")}
	if !(actionRules{}).conservesQuotaWindows(delegate, root) {
		t.Fatal("matching windows and ceilings must pass")
	}
	delegate["pools"] = []any{quota("blocks:100", "1"), quota("term", "3")}
	if (actionRules{}).conservesQuotaWindows(delegate, root) {
		t.Fatal("excessive global term pool")
	}
}

func TestMigrationInventoryControls(t *testing.T) {
	for _, item := range []struct{ path, media string }{
		{"data\u00a0/report", "text/plain"}, {"x\u0085.txt", "text/plain"}, {"data/id\u200brsa", "text/plain"},
		{"ok.txt", "text/plain; note=\u2028"}, {"ok.txt", "application/PKCS8-encrypted; charset=us-ascii"},
		{"a.SSH_SK", "text/plain"}, {"vol/name.PPK. ", "text/plain"}, {"notes/report:contents", "text/plain"},
	} {
		if safeInventoryItem(M{"path": item.path, "media_type": item.media}) {
			t.Errorf("accepted %q / %q", item.path, item.media)
		}
	}
}

func TestSharedRevocableClosureSurvivesRestart(t *testing.T) {
	j, scope, root := journalTestNew(t)
	v := moduleView{journal: j, scope: scope, root: root, chain: M{"now": 10, "tip_height": 2}}
	seal := M{"txid": journalMainGenesis, "vout": 3}
	rev := M{"kind": "revocable", "seal": seal}
	got := v.durableRevocableSpend(M{"revocation": rev}, refused("SEAL_SPENT"))
	if got.Refusal != "SEAL_SPENT" {
		t.Fatal(got)
	}
	restarted, res := journalRestart(j, root)
	if restarted == nil {
		t.Fatal(res)
	}
	v.journal = restarted
	// A different document that shares this seal must close before requiring live chain proofs.
	other := M{"payload": M{"revocation": rev, "nonce": journalMainGenesis}}
	if got = v.verifyLiveGrant(other, M{}); got.Refusal != "SEAL_SPENT" {
		t.Fatal(got)
	}
}

func TestDisclosedClauseWindowAndQuotaValidation(t *testing.T) {
	const target = "mailbox:id/alice:office"
	const saltHex = "a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1"
	cap := M{"action": "mail/read", "target": target}
	grant := M{"not_before_height": 5, "not_after_height": 15, "capabilities": []any{cap}}
	matching := M{"capabilities": []any{cap}, "not_before_height": 4, "not_after_height": 16}
	unrelatedCap := M{"action": "mail/read", "target": "mailbox:id/bob:other"}
	unrelated := M{"capabilities": []any{unrelatedCap}, "not_before_height": 21, "not_after_height": 23}
	salt, _ := lBytes(saltHex)
	check := func(terms ...M) string {
		var indices, hashes []any
		disclosures := M{}
		for i, term := range terms {
			clause := M{"machine_terms": term}
			raw, e := Canonical(clause)
			if e != nil {
				t.Fatal(e)
			}
			hashes = append(hashes, lHex(lTag("seallink-clause/1", salt, raw)))
			indices = append(indices, i)
			disclosures[strconv.Itoa(i)] = M{"salt_hex": saltHex, "clause": clause}
		}
		contract := M{"window": M{"not_before_height": 1, "not_after_height": 100}, "machine_clause_indices": indices, "clause_commitments": hashes}
		return evaluateContractTerms(M{}, M{"disclosed_clauses": disclosures}, contract, grant, "../../..", false, []string{"core"}, nil)
	}
	if c := check(matching, unrelated); c != "" {
		t.Fatalf("unrelated clause changed admissibility: %s", c)
	}
	if c := check(unrelated); c != "CONTRACT_TERMS_MISMATCH" {
		t.Fatalf("missing applicable clause: %q", c)
	}
	quota := M{"kind": "seallink/count", "unit": "reads", "resource": target, "window": "term", "max": "1"}
	unrelatedCap["quotas"] = []any{quota, quota}
	if c := check(matching, unrelated); c != "CONTRACT_TERMS_MISMATCH" {
		t.Fatalf("duplicate quota: %q", c)
	}
}

package seallink

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
)

func journalTestRoot(t *testing.T) string {
	t.Helper()
	root, e := filepath.Abs("../../..")
	if e != nil {
		t.Fatal(e)
	}
	return root
}
func journalTestNew(t *testing.T) (*FencedJournal, ChainScope, string) {
	t.Helper()
	scope := ChainScope{"main", journalMainGenesis}
	j, code := NewFencedJournal(strings.Repeat("11", 32), scope, "core", "bearer-sessions", "service-migration")
	if code != "" {
		t.Fatal(code)
	}
	return j, scope, journalTestRoot(t)
}

func TestJournalQuotaTupleAndScopedRestart(t *testing.T) {
	j, s, root := journalTestNew(t)
	grant := strings.Repeat("34", 32)
	line := func(resource, unit, amount string) M {
		return M{"account": "own", "grant_id": grant, "quota_kind": "seallink/count", "resource": resource, "unit": unit, "window": "seconds:60", "bucket_id": "sec:120", "amount": amount}
	}
	a, b := line("book|volume", "pages", "2"), line("book", "volume|pages", "7")
	if a["resource"].(string)+"|"+a["unit"].(string) != b["resource"].(string)+"|"+b["unit"].(string) {
		t.Fatal("control must collide under the legacy encoding")
	}
	body := M{"invocation_id": strings.Repeat("56", 32), "grant_id": grant, "action": "mail/read", "nonce": strings.Repeat("78", 32), "expires_at": 200, "recorded_at": 125, "reservations": []any{a, b}}
	if code := j.Append(s, "reservation", body, root); code != "" {
		t.Fatal(code)
	}
	check := func(v *FencedJournal) {
		t.Helper()
		for i, l := range []M{a, b} {
			k := quotaBalanceKey(l)
			if v.Balance(k) != []uint64{2, 7}[i] || v.watermarks[k.Account.Key] != 125 {
				t.Fatalf("wrong balance or watermark for %+v", k)
			}
		}
	}
	check(j)
	snapshot, e := j.Snapshot()
	if e != nil {
		t.Fatal(e)
	}
	path := filepath.Join(t.TempDir(), "local.json")
	if e = os.WriteFile(path, snapshot, 0600); e != nil {
		t.Fatal(e)
	}
	raw, e := os.ReadFile(path)
	if e != nil {
		t.Fatal(e)
	}
	restored, code := RestoreJournal(raw, s, j.witness, root)
	if code != "" {
		t.Fatal(code)
	}
	check(restored)
	if restored.Coordinate() != j.Coordinate() {
		t.Fatal("restarted coordinate changed")
	}
	if restored.Nonce(grant, Str(body["nonce"])) == nil || restored.reservations[Str(body["invocation_id"])] == nil {
		t.Fatal("restart lost nonce or outstanding reservation")
	}
	other := ChainScope{"regtest", s.Genesis}
	if _, code := RestoreJournal(raw, other, j.witness, root); code != "CHAIN_MISMATCH" {
		t.Fatalf("wrong partition: %s", code)
	}
	var malformed map[string]json.RawMessage
	if e = json.Unmarshal(raw, &malformed); e != nil {
		t.Fatal(e)
	}
	delete(malformed, "chain_scope")
	raw, e = json.Marshal(malformed)
	if e != nil {
		t.Fatal(e)
	}
	if _, code := RestoreJournal(raw, s, j.witness, root); code != "JOURNAL_LOST" {
		t.Fatalf("lost scope: %s", code)
	}
	if _, code := RestoreJournal(snapshot, s, nil, root); code != "JOURNAL_LOST" {
		t.Fatalf("lost witness: %s", code)
	}
}

func TestJournalManifestRemovalSurvivesReorgAndReplay(t *testing.T) {
	j, s, root := journalTestNew(t)
	reg := M{"txid": strings.Repeat("a1", 32), "vout": 0}
	// These are confirmed manifest heads supplied by the resolver. The final
	// branch replaces the old anchor at a lower manifest sequence number.
	head := func(seq int, tx string, setSeq int) M {
		sets := M{}
		if setSeq > 0 {
			sets["auth"] = M{"seq": setSeq, "sha256": strings.Repeat("a3", 32)}
		}
		return M{"name": "id/alice", "registration": reg, "seq": seq, "manifest_sha256": strings.Repeat(tx, 32), "anchoring_txid": strings.Repeat(tx, 32), "sets": sets}
	}
	for _, h := range []M{head(8, "18", 5), head(9, "19", 0)} {
		if code := j.RecordManifest(s, h, true, true, root); code != "" {
			t.Fatal(code)
		}
	}
	if code := j.RecordManifest(s, head(1, "21", 5), false, true, root); code != "MANIFEST_ROLLBACK" {
		t.Fatalf("resurrection: %s", code)
	}
	if j.head.Pos != 2 {
		t.Fatal("rollback wrote an entry")
	}
	h := head(1, "21", 0)
	if code := j.RecordManifest(s, h, false, true, root); code != "" {
		t.Fatal(code)
	}
	if j.head.Pos != 3 {
		t.Fatal("reorg did not append")
	}
	last := journalDecode(j.entries[2])
	if last["kind"] != "manifest-head" || Int(Obj(Obj(last["body"])["removed_sets"])["auth"]) != 5 {
		t.Fatalf("bad reorg record: %v", last)
	}
	if code := j.RecordManifest(s, h, true, true, root); code != "" || j.head.Pos != 3 {
		t.Fatal("redundant manifest write")
	}
	b, e := j.Snapshot()
	if e != nil {
		t.Fatal(e)
	}
	j, code := RestoreJournal(b, s, j.witness, root)
	if code != "" {
		t.Fatal(code)
	}
	if code = j.RecordManifest(s, head(2, "22", 5), true, true, root); code != "MANIFEST_ROLLBACK" {
		t.Fatal(code)
	}
	if code = j.RecordManifest(s, head(2, "22", 6), true, true, root); code != "" {
		t.Fatal(code)
	}
	if code = j.RecordManifest(s, head(3, "23", 0), true, true, root); code != "" {
		t.Fatal(code)
	}
	// Another branch reintroduces the set at a permissible sequence, then
	// another reorg attempts to revive the previous branch's removed set.
	if code = j.RecordManifest(s, head(1, "31", 7), false, true, root); code != "" {
		t.Fatal(code)
	}
	start := j.Coordinate()
	if code = j.RecordManifest(s, head(1, "41", 6), false, true, root); code != "MANIFEST_ROLLBACK" || j.Coordinate() != start {
		t.Fatalf("multi-branch removed set resurrection: %s", code)
	}
	if got := Int(Obj(j.ManifestHead("id/alice", reg)["removed_sets"])["auth"]); got != 6 {
		t.Fatalf("lost durable removal mark: %d", got)
	}
}

func TestJournalConcurrentNonceAndCAS(t *testing.T) {
	j, s, root := journalTestNew(t)
	body := M{"scope": "auth", "nonce": strings.Repeat("51", 32), "invocation_id": strings.Repeat("14", 32), "expires_at": 100}
	snapshot, e := j.Snapshot()
	if e != nil {
		t.Fatal(e)
	}
	stale, code := RestoreJournal(snapshot, s, j.witness, root)
	if code != "" {
		t.Fatal(code)
	}
	j.witness.(*CASWitness).Fence()
	if code = stale.Append(s, "nonce", body, root); code != "JOURNAL_FENCED" {
		t.Fatal(code)
	}
	fresh, _, _ := journalTestNew(t)
	var wg sync.WaitGroup
	results := make(chan string, 2)
	for i := 0; i < 2; i++ {
		wg.Add(1)
		go func() { defer wg.Done(); results <- fresh.Append(s, "nonce", body, root) }()
	}
	wg.Wait()
	close(results)
	seen := map[string]int{}
	for code := range results {
		seen[code]++
	}
	if seen[""] != 1 || seen["AUTH_CHALLENGE_INVALID"] != 1 || fresh.head.Pos != 1 {
		t.Fatalf("double use: %v", seen)
	}
	raw, e := fresh.Snapshot()
	if e != nil {
		t.Fatal(e)
	}
	modified := bytes.Replace(raw, []byte(`"expires_at":100`), []byte(`"expires_at":101`), 1)
	if _, code = RestoreJournal(modified, s, fresh.witness, root); code != "JOURNAL_LOST" {
		t.Fatalf("altered equal-position fork: %s", code)
	}
}

func TestJournalGenesisBindsEveryComponent(t *testing.T) {
	j, s, _ := journalTestNew(t)
	for _, v := range []struct {
		id    string
		scope ChainScope
	}{
		{strings.Repeat("12", 32), s}, {j.head.JournalID, ChainScope{"regtest", s.Genesis}}, {j.head.JournalID, ChainScope{s.Network, strings.Repeat("21", 32)}},
	} {
		other, c := NewFencedJournal(v.id, v.scope)
		if c != "" || other.head.Commitment == j.head.Commitment {
			t.Fatalf("scope not bound: %+v", v)
		}
	}
}

type journalLostReply struct {
	*CASWitness
	fail bool
}

func (w *journalLostReply) Advance(h JournalCoordinate, c string) string {
	if w.fail {
		w.fail = false
		return "JOURNAL_LOST"
	}
	return w.CASWitness.Advance(h, c)
}
func TestJournalDurableWritePrecedesCASAndPendingRestart(t *testing.T) {
	model, scope, root := journalTestNew(t)
	w := &journalLostReply{model.witness.(*CASWitness), true}
	path := filepath.Join(t.TempDir(), "replica.json")
	var staged []byte
	save := func(data []byte) error {
		if bytes.Contains(data, []byte(`"kind":"nonce"`)) {
			staged = bytes.Clone(data)
		}
		return os.WriteFile(path, data, 0600)
	}
	j, code := OpenDurableJournal(model.head.JournalID, scope, nil, w, save, root)
	if code != "" {
		t.Fatal(code)
	}
	body := M{"scope": "owner-command", "nonce": strings.Repeat("23", 32), "invocation_id": strings.Repeat("81", 32), "expires_at": 100}
	if code = j.Append(scope, "nonce", body, root); code != "JOURNAL_LOST" {
		t.Fatalf("expected interrupted witness write, got %s", code)
	}
	if w.Read().Pos != 0 || j.Nonce("owner-command", Str(body["nonce"])) != nil {
		t.Fatal("published state before witness CAS")
	}
	local, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	restored, code := OpenDurableJournal(model.head.JournalID, scope, local, w, save, root)
	if code != "" {
		t.Fatal(code)
	}
	if w.Read().Pos != 0 || restored.Coordinate().Pos != 0 || restored.Nonce("owner-command", Str(body["nonce"])) != nil {
		t.Fatal("rejected CAS left an outstanding staged write")
	}
	// A power loss after staging and before issuing CAS is independently
	// recoverable via the one-entry Pending rule.
	restored, code = OpenDurableJournal(model.head.JournalID, scope, staged, w, save, root)
	if code != "" {
		t.Fatal(code)
	}
	if w.Read().Pos != 1 || restored.Nonce("owner-command", Str(body["nonce"])) == nil {
		t.Fatal("failed to complete pending entry")
	}
}

func TestJournalDelegationBudgetAndRealReceipt(t *testing.T) {
	root := journalTestRoot(t)
	trace, e := readSuite(root, "trace-03-delegation-pool-single-use")
	if e != nil {
		t.Fatal(e)
	}
	for _, c := range []struct{ key, code string }{{"parent_grant", ""}, {"r85_negative_parent", "GRANT_CHILD_WIDER"}, {"r86_negative_parent", "GRANT_ROW_INVALID"}} {
		p := Obj(Obj(Obj(trace[c.key])["object"])["payload"])
		if code := DelegationBudget(p); code != c.code {
			t.Fatalf("%s got %s, expected %s", c.key, code, c.code)
		}
	}
	scenario := Obj(trace["child_1_trace"])
	execute := Obj(scenario["step_c_confirmed_execute"])
	writes := Arr(execute["journal_chain"])
	first := Obj(Obj(Obj(writes[0])["entry"])["object"])
	res := Obj(first["body"])
	scope := ChainScope{"main", journalMainGenesis}
	j, code := NewFencedJournal(Str(trace["station_a_journal_id"]), scope)
	if code != "" {
		t.Fatal(code)
	}
	if code = j.Append(scope, "reservation", res, root); code != "" {
		t.Fatal(code)
	}
	usage, code := journalMeters(Obj(scenario["actual_quota_usage"]), reservationQuotaKeys(res))
	if code != "" {
		t.Fatal(code)
	}
	receipt := Obj(Obj(execute["receipt"])["object"])
	id := Str(res["invocation_id"])
	gid := Str(res["grant_id"])
	executor := Obj(trace["station_a_config"])
	if code = j.CommitResult(scope, executor, id, gid, receipt, usage, root); code != "" {
		t.Fatal(code)
	}
	if code = j.CommitResult(scope, executor, id, gid, receipt, usage, root); code != "" || j.head.Pos != 2 {
		t.Fatalf("idempotent commit %s pos %d", code, j.head.Pos)
	}
	restarted, r := journalRestart(j, root)
	if r.Verdict != "ADMIT" {
		t.Fatal(r)
	}
	if got, found := restarted.InvocationReplay(gid, id, Str(res["nonce"]), true); !found || got.Verdict != "ADMIT" || !sameDoc(Obj(got.Evidence["receipt"]), receipt) {
		t.Fatalf("lost cached receipt %v", got)
	}
	parent := Obj(Obj(Obj(writes[1])["entry"])["object"])
	want := Obj(parent["body"])
	got := Obj(journalDecode(restarted.entries[1])["body"])
	if journalHash(got) != journalHash(want) {
		t.Fatalf("settlement body disagrees with trace: %v", got)
	}
}

func TestJournalRejectsDebitAfterConcurrentSessionClose(t *testing.T) {
	j, scope, root := journalTestNew(t)
	sid := strings.Repeat("ab", 32)
	gid := strings.Repeat("98", 32)
	body := M{"nonce": strings.Repeat("33", 32), "request_id": sid, "session_id": sid, "grant_id": gid, "slot_binding": "slot:1", "op": "open", "expires_at": 100, "recorded_at": 20, "token_sha256": strings.Repeat("76", 32)}
	if code := j.AppendSessionState(scope, body, nil, root); code != "" {
		t.Fatal(code)
	}
	old := journalClone(j.sessions[sid])
	close := journalClone(body)
	close["op"] = "close"
	close["nonce"] = strings.Repeat("44", 32)
	close["request_id"] = strings.Repeat("55", 32)
	delete(close, "token_sha256")
	if code := j.AppendSessionState(scope, close, old, root); code != "" {
		t.Fatal(code)
	}
	use := M{"session_id": sid, "grant_id": gid, "action": "mail/read", "recorded_at": 21, "debits": []any{}}
	if code := j.ReserveSessionUse(scope, use, map[BalanceKey]uint64{}, root, old); code != "SESSION_INVALID" {
		t.Fatalf("stale snapshot authorized session use: %s", code)
	}
	if j.Coordinate().Pos != 2 {
		t.Fatal("stale debit advanced witness")
	}
}

func TestJournalFixtureTupleBindings(t *testing.T) {
	j, scope, root := journalTestNew(t)
	grant := strings.Repeat("34", 32)
	for _, s := range []struct {
		resource, unit string
		count          int
	}{
		{"books|rare", "pages", 2}, {"books", "rare|pages", 3},
	} {
		k := []any{"seallink/count", s.resource, s.unit, "term"}
		seed := M{"journal_id": j.head.JournalID, "quotas_used": []any{M{
			"scope": "own:" + grant, "quota_key": k, "bucket_id": "term", "used": s.count,
		}}}
		restored, code := JournalFromSeed(seed, scope, root)
		if code != "" {
			t.Fatal(code)
		}
		if msg := journalBalanceAsserts(restored, []any{M{"scope": "own:" + grant, "qkey": k, "bucket_id": "term", "expected": s.count}}); msg != "" {
			t.Fatal(msg)
		}
	}
	known := []QuotaKey{
		{"seallink/count", "books|rare", "pages", "term"},
		{"seallink/count", "books", "rare|pages", "term"},
		{"seallink/count", "books", "pages", "term"},
	}
	for _, bad := range []M{
		{"seallink/count|books|rare|pages|term": json.Number("1")},
		{"seallink/count|unreserved|pages|term": json.Number("2")},
		{"seallink/count|books|pages|term": json.Number("1.5")},
	} {
		if _, code := journalMeters(bad, known); code != "WIRE_MEMBER" {
			t.Fatalf("unbound or malformed meter accepted: %s", code)
		}
	}
	usage, code := journalMeters(M{"seallink/count|books|pages|term": json.Number("1")}, known)
	if code != "" || len(usage) != 1 || usage[known[2]] != json.Number("1") {
		t.Fatal("meter failed to bind its known structured key")
	}

}

func TestJournalDeclarativeCAS(t *testing.T) {
	j, scope, root := journalTestNew(t)
	body := M{"scope": "invocation", "nonce": strings.Repeat("22", 32), "invocation_id": strings.Repeat("33", 32), "expires_at": 100}
	in := M{"journal_id": j.head.JournalID, "chain_scope": []any{scope.Network, scope.Genesis}, "append_kind": "nonce", "append_body": body}
	if code := journalCAS(in, scope, root); code != "" {
		t.Fatal(code)
	}
	in["replica_b_advance"] = M{"new_write_token": 2, "append_kind": "nonce", "append_body": body}
	if code := journalCAS(in, scope, root); code != "JOURNAL_FENCED" {
		t.Fatalf("stale writer after replica B: %s", code)
	}
	delete(in, "replica_b_advance")
	in["chain_scope"] = nil
	if code := journalCAS(in, scope, root); code != "JOURNAL_LOST" {
		t.Fatalf("direct append must reject an unbound journal: %s", code)
	}
}

func TestAttendedRecoveryBurnAndCutoffSurviveRestart(t *testing.T) {
	j, scope, root := journalTestNew(t)
	grant, invocationID := strings.Repeat("34", 32), strings.Repeat("56", 32)
	sealSpend := strings.Repeat("89", 32)
	line := M{"account": "own", "grant_id": grant, "quota_kind": "seallink/count", "resource": "mailbox:id/demo:inbox", "unit": "reads", "window": "term", "bucket_id": "term", "amount": "2"}
	body := M{"invocation_id": invocationID, "grant_id": grant, "nonce": strings.Repeat("78", 32), "action": "mail/read", "expires_at": 100, "recorded_at": 1, "single_use": true, "use_txid": sealSpend, "reservations": []any{line}}
	if c := j.Append(scope, "reservation", body, root); c != "" {
		t.Fatal(c)
	}
	if c := j.Append(scope, "recovery", M{"fenced_at": 5, "boundary_header_time": 7206, "boundary_height": 101, "prev_write_token": 0, "new_write_token": 1}, root, recoveryTestChain(scope, 101, 7206)); c != "" {
		t.Fatal(c)
	}
	restarted, r := journalRestart(j, root)
	if restarted == nil {
		t.Fatalf("replay: %+v", r)
	}
	for _, state := range []*FencedJournal{j, restarted} {
		if !state.BeforeRecoveryTime(7205) || state.BeforeRecoveryTime(7206) || !state.consumedBeforeRecovery(M{"confirmed_height": 101}) || state.consumedBeforeRecovery(M{"confirmed_height": 102}) {
			t.Fatal("recovery cutoff changed")
		}
		if state.Balance(quotaBalanceKey(line)) != 2 || state.singleUses[grant] != sealSpend || state.outcomes[invocationID] != "uncertain" {
			t.Fatal("recovery lost debit, attribution or uncertain state")
		}
		if c := state.CommitResult(scope, nil, invocationID, grant, nil, nil, root); c != "INVOKE_REPLAY" {
			t.Fatalf("settled permanently consumed reservation: %s", c)
		}
	}
}

func TestSessionNonceAndTokenReplay(t *testing.T) {
	j, scope, root := journalTestNew(t)
	digest := strings.Repeat("c2", 32)
	request, nonce := strings.Repeat("b1", 32), strings.Repeat("e4", 32)
	grant := strings.Repeat("91", 32)
	body := M{"session_id": request, "request_id": request, "grant_id": grant, "slot_binding": "slot:1", "op": "open", "nonce": nonce, "expires_at": 200, "recorded_at": 20, "token_sha256": digest}
	if c := j.AppendSessionState(scope, body, nil, root); c != "" {
		t.Fatal(c)
	}
	next, r := journalRestart(j, root)
	if next == nil || next.Nonce(grant, nonce)["request_id"] != request || next.sessions[request]["token_sha256"] != digest {
		t.Fatalf("verified session changed on restart: %+v", r)
	}
	other := journalClone(body)
	other["grant_id"] = strings.Repeat("94", 32)
	other["session_id"] = strings.Repeat("21", 32)
	other["request_id"] = other["session_id"]
	if c := next.AppendSessionState(scope, other, nil, root); c != "SESSION_INVALID" {
		t.Fatalf("remapped previous token: %q", c)
	}
}

package seallink

import (
	"encoding/json"
	"os"
	"testing"
)

// These are synthetic ChainView controls. The published vector itself is run
// separately without adding the missing output amount.
func TestInvocationAnchorAmountAndAtomicReplay(t *testing.T) {
	doc, e := os.Open("../../vectors/security-conformance.json")
	if e != nil {
		t.Fatal(e)
	}
	defer doc.Close()
	dec := json.NewDecoder(doc)
	dec.UseNumber()
	var suite struct {
		Cases []struct {
			ID     string
			Inputs M
		}
	}
	if e := dec.Decode(&suite); e != nil {
		t.Fatal(e)
	}
	var in M
	for _, c := range suite.Cases {
		if c.ID == "d7-b01-control-owner-mailbox-admit" {
			in = c.Inputs
			break
		}
	}
	if in == nil {
		t.Fatal("missing control input")
	}
	chain := Obj(in["chain"])
	inv := docPayload(Obj(in["invocation"]))
	hop := Obj(Arr(inv["proof_path"])[0])
	anchor := Obj(Obj(chain["txs"])[Str(hop["issuance_txid"])])
	script := anchor["opreturn_hex"]
	if script == nil {
		t.Fatal("missing anchor")
	}
	scope := journalRunnerScope(in)
	j, c := JournalFromSeed(Obj(in["journal"]), scope, "../..")
	if c != "" {
		t.Fatal(c)
	}
	base := j.Coordinate()
	out := M{"script_pubkey_hex": script, "value_sat": 1}
	anchor["opreturns"] = []any{out}
	if r := invocation(in, []string{"core"}, "../..", j); r.Refusal != badFrame {
		t.Fatalf("nonzero SLNK amount: %+v", r)
	}
	if j.Coordinate().Pos != base.Pos {
		t.Fatal("failed anchor reserved quota")
	}
	out["value_sat"] = 0
	if r := invocation(in, []string{"core"}, "../..", j); r.Verdict != "ADMIT" {
		t.Fatalf("zero-valued verified anchor: %+v", r)
	}
	after := j.Coordinate()
	if after.Pos <= base.Pos {
		t.Fatal("successful admission missing journal entries")
	}
	snapshot, e := j.Snapshot()
	if e != nil {
		t.Fatal(e)
	}
	stored := journalDecode(snapshot)
	entries := Arr(stored["entries"])
	reservations := 0
	for _, entry := range entries {
		if Obj(entry)["kind"] == "reservation" {
			reservations++
		}
	}
	if reservations != 1 {
		t.Fatalf("successful admission emitted %d reservations", reservations)
	}
	if r := invocation(in, []string{"core"}, "../..", j); r.Verdict != "UNCERTAIN" {
		t.Fatalf("in-flight replay: %+v", r)
	}
	if j.Coordinate() != after {
		t.Fatal("replay changed the journal")
	}
}

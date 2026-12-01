package seallink

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
)

// Read the single published transaction transcript, without importing its
// expected verdict, explanatory note or postconditions into the state machine.
func rescueTranscript(t *testing.T) M {
	t.Helper()
	f, err := os.Open(filepath.Join("..", "..", "vectors", "security-conformance.json"))
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	dec := json.NewDecoder(f)
	dec.UseNumber()
	if _, err = dec.Token(); err != nil {
		t.Fatal(err)
	}
	for dec.More() {
		k, e := dec.Token()
		if e != nil {
			t.Fatal(e)
		}
		if k != "cases" {
			var x json.RawMessage
			if e = dec.Decode(&x); e != nil {
				t.Fatal(e)
			}
			continue
		}
		if _, e = dec.Token(); e != nil {
			t.Fatal(e)
		}
		for dec.More() {
			var c struct {
				ID     string
				Inputs json.RawMessage
			}
			if e = dec.Decode(&c); e != nil {
				t.Fatal(e)
			}
			if c.ID == "d17-dec2-0x13-forged-b2-rescued-by-0x0c-shown-admit" {
				var in M
				dec := json.NewDecoder(bytes.NewReader(c.Inputs))
				dec.UseNumber()
				if e = dec.Decode(&in); e != nil {
					t.Fatal(e)
				}
				return in
			}
		}
		break
	}
	t.Fatal("missing draft.17 rescue transcript")
	return nil
}

func TestMatureVoluntaryRebindAndRecovery(t *testing.T) {
	inputs := rescueTranscript(t)
	chain, b := Obj(inputs["chain"]), Obj(inputs["origin_bundle"])
	if code := CheckConfirmedTransactions(chain); code != "" {
		t.Fatalf("chain evidence: %s", code)
	}
	// This independent control adds explicit zero-value OP_RETURN output
	// records to the transcript's shortcut encodings. The published vector
	// is checked separately and is never rewritten by the suite runner.
	attestZero := func(m M) {
		if op, ok := m["opreturn_hex"].(string); ok {
			m["opreturns"] = []any{M{"script_pubkey_hex": op, "value_sat": 0}}
		}
	}
	for _, v := range Obj(chain["txs"]) {
		attestZero(Obj(v))
	}
	for _, l := range originLines(chain) {
		for _, v := range l.updates() {
			attestZero(Obj(v))
		}
	}
	// 0x13 and the 0x0c recovery have complete W witnesses in this
	// transcript. Its unrelated 0x09 origin anchor does not. Test the
	// binding automaton at its already-authenticated initial binding.
	lines := originLines(chain)
	initial := Obj(b["name_binding"])
	firstReg := originPoint(initial["registration"])
	var frame M
	var h13 int64
	for _, v := range lines[firstReg].updates() {
		u := Obj(v)
		f, c := txFrame(u)
		if c != "" {
			t.Fatal(c)
		}
		if f["action"] == "0x13" {
			raw, e := hex.DecodeString(Str(u["opreturn_hex"]))
			if e != nil || len(raw) != 80 {
				t.Fatal("expected 80-byte 0x13 script")
			}
			tx := Obj(Obj(chain["txs"])[Str(u["txid"])])
			if c = CheckWitness(chain, tx); c != "" {
				t.Fatal(c)
			}
			h13 = Int(u["confirmed_height"])
			frame = f
		}
	}
	if frame == nil {
		t.Fatal("no 0x13 frame")
	}
	disclosed := Arr(b["voluntary_rebind_bindings"])
	if len(disclosed) != 1 || objectSHA(disclosed[0]) != frame["commitment"] {
		t.Fatal("expected committed, malformed B2 preimage")
	}
	malformed := Obj(disclosed[0])
	if malformed["supersedes_binding_id"] == objectSHA(initial) {
		t.Fatal("fixture B2 is no longer malformed")
	}
	candidate := bindingPoint{Str(frame["b2_reg_txid"]), Int(frame["b2_reg_vout"])}
	mature := h13 + Int(frame["delay_blocks"])
	start := Int(Obj(Obj(chain["txs"])[Str(b["name_binding_txid"])])["confirmed_height"])
	third := Obj(Arr(b["recovery_bindings"])[0])
	if third["supersedes_binding_id"] != frame["commitment"] {
		t.Fatal("rescue does not extend ledger-selected candidate")
	}
	for _, tc := range []struct {
		name   string
		hidden bool
		height int64
		code   string
		seq    int64
		id     string
		reg    bindingPoint
	}{
		{"pre-maturity", true, mature - 1, "RECOVERY_FORBIDDEN", 1, objectSHA(initial), firstReg},
		{"shown-at-maturity", false, mature, bindingInvalid, 2, Str(frame["commitment"]), candidate},
		{"withheld-at-maturity", true, mature, originIncomplete, 2, Str(frame["commitment"]), candidate},
		{"shown-rescued", false, Int(chain["tip_height"]), "", 3, objectSHA(third), originPoint(third["registration"])},
		{"withheld-rescued", true, Int(chain["tip_height"]), "", 3, objectSHA(third), originPoint(third["registration"])},
	} {
		t.Run(tc.name, func(t *testing.T) {
			presentation := make(M, len(b))
			for k, v := range b {
				presentation[k] = v
			}
			if tc.hidden {
				delete(presentation, "voluntary_rebind_bindings")
			}
			w := newOriginWalk(chain, presentation, []string{"core"}, "../..")
			actual := w.walk(start, tc.height, 1024)
			if actual != tc.code || w.active.seq != tc.seq || w.active.reg != tc.reg || w.active.id != tc.id {
				t.Fatalf("verdict=%q seq=%d reg=%v id=%s, wanted %q %d %v %s", actual, w.active.seq, w.active.reg, w.active.id, tc.code, tc.seq, tc.reg, tc.id)
			}
		})
	}
	originAnchor := Obj(Obj(chain["txs"])[Str(b["origin_anchor_txid"])])
	if code := CheckWitness(chain, originAnchor); code != "CHAIN_TX_CONSTRUCTION" {
		t.Fatalf("missing 0x09 anchor witness: got %q", code)
	}
}

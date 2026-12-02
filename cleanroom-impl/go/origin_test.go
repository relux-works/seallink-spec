package seallink

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"maps"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// Read the single published transaction transcript, without importing its
// expected verdict, explanatory note or postconditions into the state machine.
func originFixture(t *testing.T, id string) M {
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
			if c.ID == id {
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
	t.Fatal("missing origin fixture", id)
	return nil
}

func TestMatureVoluntaryRebindAndRecovery(t *testing.T) {
	inputs := originFixture(t, "d17-dec2-0x13-forged-b2-rescued-by-0x0c-shown-admit")
	chain, b := Obj(inputs["chain"]), Obj(inputs["origin_bundle"])
	if code := CheckConfirmedTransactions(chain); code != "" {
		t.Fatalf("chain evidence: %s", code)
	}
	lines := originLines(chain)
	initial := Obj(b["name_binding"])
	firstReg := originPoint(initial["registration"])
	var frame M
	var h13 int64
	for _, v := range lines[firstReg].updates() {
		u := Obj(v)
		f, c := nameFrame(chain, u)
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

	// A second validly-funded proposal must be inert when the first binding
	// remains undisclosed and has no activation. Use the same validated
	// consent and a fresh, same-owner registration to isolate the gate.
	w := newOriginWalk(chain, b, []string{"core"}, "../..")
	hidden := M{}
	for k, v := range b {
		if k != "voluntary_rebind_bindings" {
			hidden[k] = v
		}
	}
	w.bundle = hidden
	if got := w.walk(start, mature, 1024); got != originIncomplete || !w.active.awaitingActivation {
		t.Fatalf("withheld B2: %s, awaiting %v", got, w.active.awaitingActivation)
	}
	p := w.active.candidate
	dst := bindingPoint{Tx: strings.Repeat("e7", 32), N: 0}
	original := w.lines[p.target.reg]
	first := maps.Clone(original.first())
	first["txid"] = dst.Tx
	l := originLine{name: original.name, reg: dst, obj: M{"updates": []any{first}, "registration": M{"txid": dst.Tx, "vout": 0}}}
	w.lines[dst] = l
	next := maps.Clone(frame)
	next["b2_reg_txid"] = dst.Tx
	if c := w.propose13(next, p.tx, p.prev, mature+1); c != "" || w.pending != nil || w.active.id != p.target.id {
		t.Fatalf("B2 -> B3 accepted while awaiting activation: %s", c)
	}
	// The same destination and consent pass the proposal filter when started
	// from a binding without outstanding presentation or activation gates.
	w.active = originBinding{id: p.target.id, seq: 2, reg: p.target.reg}
	if c := w.propose13(next, p.tx, p.prev, mature+1); c != "" || w.pending == nil || w.pending.target.reg != dst {
		t.Fatalf("positive proposal control: %s", c)
	}
}

func TestVoluntaryMaturityAndConsent(t *testing.T) {
	for _, tc := range []struct {
		id, outcome string
		seq         int64
		hidden      bool
		code        string
	}{
		{"d11-0x13-b2-owner-changed-in-delay-restores-b1", "aborted_b2_invalid", 1, false, ""},
		{"d18-dec2-0x13-unconsented-t-offer-rejected", "rejected", 1, false, ""},
		{"d18-dec2-0x13-same-height-phase2b-activation-admit", "promoted", 2, false, ""},
		{"d18-dec2-0x13-same-height-phase2b-activation-admit", "promoted", 2, true, originIncomplete},
	} {
		t.Run(tc.id, func(t *testing.T) {
			in := originFixture(t, tc.id)
			ch, b := Obj(in["chain"]), Obj(in["origin_bundle"])
			if tc.hidden {
				delete(b, "voluntary_rebind_bindings")
			}
			w := newOriginWalk(ch, b, []string{"core"}, "../..")
			start := Int(Obj(Obj(ch["txs"])[Str(b["name_binding_txid"])])["confirmed_height"])
			if got := w.walk(start, Int(ch["tip_height"]), 1024); got != tc.code || w.active.seq != tc.seq || w.rebindOutcome != tc.outcome || w.active.awaitingActivation {
				t.Fatalf("code=%s seq=%d outcome=%s awaiting=%v", got, w.active.seq, w.rebindOutcome, w.active.awaitingActivation)
			}
		})
	}
}

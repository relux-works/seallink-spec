package seallink

import (
	"bytes"
	"testing"
)

// Consensus negative zero applies only to the last byte; NULLDUMMY stays exact.
func TestDraft20Selectors(t *testing.T) {
	for _, tc := range []struct {
		raw  string
		want bool
	}{{"", false}, {"00", false}, {"0080", false}, {"8000", true}, {"02", true}, {"81", true}} {
		if !selectorIs(tc.raw, tc.want) || selectorIs(tc.raw, !tc.want) {
			t.Fatalf("selector %q", tc.raw)
		}
	}
	if selectorIs("not hex", false) || selectorIs(lHex(bytes.Repeat([]byte{0}, 521)), false) {
		t.Fatal("invalid selector accepted")
	}
	if _, ok := (witnessClause{signatures: 1, multi: true}).take([]any{"00", "300602010102010101"}); ok {
		t.Fatal("nonempty NULLDUMMY")
	}
}

// Binding identity includes its whole uint32 output index. Legacy 42-byte
// frames cannot stand in for the new authenticated registration outpoint.
func TestDraft20BindingFrameOutpoint(t *testing.T) {
	f := M{"action": "0x0c", "commitment": ledgerMainGenesis, "version": 1, "reg_txid": ledgerMainGenesis, "reg_vout": int64(0xfedcba98), "loc_type": "0x00"}
	b, c := EncodeFrame(f)
	if c != "" || len(b) != 78 || !bytes.Equal(b[73:77], []byte{0x98, 0xba, 0xdc, 0xfe}) {
		t.Fatal(b, c)
	}
	got, c := DecodeFrame(b)
	if c != "" || !lEqual(got, f) {
		t.Fatal(got, c)
	}
	legacy := append([]byte(nil), b[:42]...)
	legacy[7] = 34
	legacy[41] = 0
	if _, c := DecodeFrame(legacy); c != badFrame {
		t.Fatal("accepted a binding without registration")
	}
}

// Omitting superseded B1 does not change B2. Withholding the final binding
// preimage never admits the subject under the prior name.
func TestDraft20RecoveryBackup(t *testing.T) {
	in := originFixture(t, "d20-dec8-minimal-backup-active-b2-without-b1-json-admit")
	b := Obj(in["origin_bundle"])
	if b["name_binding"] != nil {
		t.Fatal("fixture unexpectedly supplies B1")
	}
	if r, _ := VerifyOrigin(in, []string{"core"}, "../../.."); r.Verdict != "ADMIT_WARD" {
		t.Fatalf("minimal backup: %+v", r)
	}
	delete(b, "recovery_bindings")
	if r, _ := VerifyOrigin(in, []string{"core"}, "../../.."); r.Refusal != originIncomplete {
		t.Fatalf("missing active binding: %+v", r)
	}
}

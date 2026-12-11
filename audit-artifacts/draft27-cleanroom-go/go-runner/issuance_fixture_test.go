package seallink

import "testing"

// The seven repaired issuance fixtures reach their downstream decision with the
// indexed frame. Removing monetary evidence from each private copy must change
// the refusal even when the same script remains available as a legacy hint.
func TestDraft27IssuanceOutputPrerequisite(t *testing.T) {
	const root = "../../.."
	cases := []struct{ id, downstream string }{
		{"d26m-s7-grant-eref-preauth-bad-prov-of-0w", "SEAL_SPENT"},
		{"d26m-s7-grant-eref-preauth-miss-hman-0w", "SEAL_SPENT"},
		{"d26m-s7-grant-eref-preauth-bad-lbl-0w", "SEAL_SPENT"},
		{"d26m-s7-grant-eref-preauth-bad-ecfg-pin-0w", "SEAL_SPENT"},
		{"d26m-s7-grant-eref-preauth-miss-prov-name-0w", "SEAL_SPENT"},
		{"d26m-s7-grant-eref-preauth-miss-pman-0w", "SEAL_SPENT"},
		{"d26m-s10-inv-spent-seal-write-race-fence-refuse", "JOURNAL_FENCED"},
	}
	for _, tc := range cases {
		t.Run(tc.id, func(t *testing.T) {
			in := originFixture(t, tc.id)
			observe := func() Result { return dispatch("invocation", in, []string{"core"}, root) }
			if r := observe(); r.Verdict != "REFUSE" || r.Refusal != tc.downstream {
				t.Fatalf("published snapshot: %+v", r)
			}
			hop := Obj(Arr(docPayload(Obj(in["invocation"]))["proof_path"])[0])
			id := Str(hop["issuance_txid"])
			tx := Obj(Obj(Obj(in["chain"])["txs"])[id])
			out := lOut(tx, 0)
			if lNum(out["value_sat"]) != 0 || Str(out["script_pubkey_hex"]) == "" {
				t.Fatalf("missing indexed zero-value issuance at %s", id)
			}
			tx["opreturn_hex"] = out["script_pubkey_hex"]
			tx["outputs"] = M{}
			if r := observe(); r.Verdict != "REFUSE" || r.Refusal != badFrame {
				t.Fatalf("bare issuance hint at %s: %+v", id, r)
			}
		})
	}
}

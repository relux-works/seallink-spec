package seallink

import "testing"

// Compare the published snapshots with private copies that materialize the
// issuance output required by RUNNERS §2.3. The live runner always reads
// the original snapshot. Its observed refusal must respond to this change.
func TestDraft26IssuanceOutputPrerequisite(t *testing.T) {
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
			if r := observe(); r.Verdict != "REFUSE" || r.Refusal != "CHAIN_FRAME_INVALID" {
				t.Fatalf("published snapshot: %+v", r)
			}
			hop := Obj(Arr(docPayload(Obj(in["invocation"]))["proof_path"])[0])
			id := Str(hop["issuance_txid"])
			tx := Obj(Obj(Obj(in["chain"])["txs"])[id])
			if len(Obj(tx["outputs"])) != 0 || tx["opreturn_hex"] == nil {
				t.Fatalf("issuance output premise changed: %s", id)
			}
			tx["outputs"] = M{"0": M{"value_sat": 0, "script_pubkey_hex": tx["opreturn_hex"]}}
			if r := observe(); r.Verdict != "REFUSE" || r.Refusal != tc.downstream {
				t.Fatalf("materialized issuance at %s: %+v", id, r)
			}
		})
	}
}

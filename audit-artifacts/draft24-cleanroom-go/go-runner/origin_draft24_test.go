package seallink

import "testing"

func TestSupersededBindingErrorAtMaturity(t *testing.T) {
	in := originFixture(t, "d11-0x13-first-error-height-at-exact-deadline-isolated-admit")
	old := Obj(Obj(Obj(in["chain"])["names"])["id/alice-v1"])
	cutoff := Int(old["first_error_height"])
	for _, tt := range []struct {
		offset           int64
		verdict, refusal string
	}{{-1, "REFUSE", originIncomplete}, {0, "REFUSE", originIncomplete}, {1, "ADMIT_AUTONOMOUS", ""}} {
		old["first_error_height"] = cutoff + tt.offset
		got, _ := VerifyOrigin(in, []string{"core"}, "../../..")
		if got.Verdict != tt.verdict || got.Refusal != tt.refusal {
			t.Errorf("first_error_height = maturity %+d: got %s %s", tt.offset, got.Verdict, got.Refusal)
		}
	}
}

func TestSignedTransferToUnsupportedScript(t *testing.T) {
	in := originFixture(t, "d19-mc2-resolve-role-future-unsup-script-refuse")
	l := Obj(Obj(Obj(in["chain"])["names"])[Str(in["name"])])
	u := Obj(Arr(l["updates"])[1])
	for _, tt := range []struct {
		sighash int
		stopped bool
		refusal string
	}{{1, false, "NAME_OWNER_MISMATCH"}, {2, true, ""}} {
		Obj(u["prev_input"])["sighash_bytes"] = []any{tt.sighash}
		_, breakHeight := historicalPrefix(Obj(in["chain"]), l, Str(in["name"]), Int(in["at_height"]), 16384, "../../..")
		if (breakHeight >= 0) != tt.stopped {
			t.Errorf("sighash %d: unexpected break height %d", tt.sighash, breakHeight)
		}
		got, _ := ResolveName(in, []string{"core"}, "../../..", nil)
		if got.Refusal != tt.refusal {
			t.Errorf("sighash %d: got %s %s", tt.sighash, got.Verdict, got.Refusal)
		}
	}
}

func TestReadOnlyClosedIssuerRole(t *testing.T) {
	in := originFixture(t, "d24-fix12-m7-preauth-zero-write-issuer-role-refuse")
	chain := Obj(in["chain"])
	j, code := JournalFromSeed(Obj(in["journal"]), ChainScope{Str(chain["network"]), Str(chain["genesis"])}, "../../..")
	if code != "" {
		t.Fatal(code)
	}
	check := observeJournal(j, in)
	if got := check(VerifyHistoricalIssuer(in, []string{"core"}, "../../..", j)); got.Verdict != "REFUSE" || got.Refusal != "CRED_ISSUER_CLOSED" {
		t.Fatal(got)
	}
}

package seallink

import "testing"

// Reusing the same corrupted snapshot with unrelated, related and absent
// claim evidence distinguishes a void snapshot from an invalid log path.
func TestLogConflictIsScopedToPresentedProof(t *testing.T) {
	in := originFixture(t, "d19-mc5-fraud-anc-m2-same-seq-diff-sid-refuse")
	chain := Obj(in["chain"])
	if got := checkConfirmedTransactions(chain, in); got != badFrame {
		t.Fatalf("conflict in submitted log proof: %s", got)
	}
	if got := CheckConfirmedTransactions(chain); got != "CHAIN_OBSERVATION_VOID" {
		t.Fatalf("snapshot with contradictory confirmed spends: %s", got)
	}
	unrelated := M{"checkpoint_txid": ledgerMainGenesis, "checkpoint": M{"payload": M{"genesis_seal_outpoint": M{"txid": ledgerMainGenesis, "vout": 0}}}}
	if got := checkConfirmedTransactions(chain, unrelated); got != "CHAIN_OBSERVATION_VOID" {
		t.Fatalf("conflict outside submitted log proof: %s", got)
	}
}

func TestTier2TransferCursorReset(t *testing.T) {
	in := originFixture(t, "d13-blk8-tier2-p2wsh-cold-rotation-page1-ends-on-transfer-admit")
	p := Obj(Obj(in["page"])["next_cursor"])
	if p["writer_verified"] != false || p["tip_value_validated"] != true {
		t.Fatal("pinned inconsistent cursor changed")
	}
	run := func() Result {
		r, _ := SPVRun("tier2_name_history", in, []string{"core", "artifact-notarization"}, "../../..")
		return r
	}
	if got := run(); got.Refusal != badSPV {
		t.Fatal(got)
	}
	p["tip_value_validated"] = false
	if got := run(); got.Verdict != "ADMIT" {
		t.Fatal(got)
	}
}

func TestStateThreeRequiresFreshObservation(t *testing.T) {
	in := originFixture(t, "d17-mut-state3-truncated-tail-maj-eq-bt-lock-refuse")
	chain := Obj(in["chain"])
	if got := ObserveChain(chain, in); got != "CHAIN_TIP_STALE" {
		t.Fatal(got)
	}
	chain["tip_first_sight"] = chain["now"]
	r, _ := OriginRun("origin_status", in, []string{"core"}, "../../..")
	if r.Refusal != originIncomplete {
		t.Fatalf("fresh snapshot with truncated history: %+v", r)
	}
}

// A FIRSTUPDATE can offer consent only when its actual parent commits the
// name reveal and pays the registering owner, even if the history says it did.
func TestVoluntaryFirstUpdateNeedsNameNewParent(t *testing.T) {
	in := originFixture(t, "d19-mc3-cand-fin-bad-owner-policy-refuse")
	chain := Obj(in["chain"])
	bundle := Obj(in["origin_bundle"])
	binding := Obj(Arr(bundle["voluntary_rebind_bindings"])[0])
	line := originLines(chain)[originPoint(binding["registration"])]
	u := line.first()
	offer := Obj(Obj(chain["txs"])[Str(u["txid"])])
	parentInput := Obj(Arr(offer["inputs"])[0])
	parentOutput := lOut(Obj(Obj(chain["txs"])[Str(parentInput["prev_txid"])]), parentInput["prev_vout"])
	w := newOriginWalk(chain, bundle, []string{"core"}, "../../..")
	if w.matchesOffer(offer, u, nil) {
		t.Fatal("ordinary payment counted as a NAME_NEW commitment")
	}
	result, _ := OriginRun("origin_status", in, []string{"core"}, "../../..")
	if result.Verdict != "ADMIT_AUTONOMOUS" {
		t.Fatal(result)
	}
	parsed, code := originHistoryScript(u)
	if code != "" {
		t.Fatal(code)
	}
	rand, _ := lBytes(parsed["rand"])
	commitment := lHash160(append(rand, []byte(Str(parsed["name"]))...))
	nameNew := "5114" + lHex(commitment) + "6d" + Str(parsed["trailing_script_pubkey"])
	parentOutput["script_pubkey_hex"] = nameNew
	parentInput["prevout_script_pubkey_hex"] = nameNew
	witness := Arr(parentInput["witness"])
	witness[len(witness)-1] = Obj(u["owner_policy"])["pk"]
	if !w.matchesOffer(offer, u, nil) {
		t.Fatal("matching NAME_NEW did not authenticate offer")
	}
	result, _ = OriginRun("origin_status", in, []string{"core"}, "../../..")
	if result.Refusal != bindingInvalid {
		t.Fatal(result)
	}
}

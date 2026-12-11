package seallink

import "testing"

func TestOriginMissingRegistrationBlockPrecedence(t *testing.T) {
	in := originFixture(t, "d21-fix28-orig-b1-missing-block-hash-refuse")
	run := func() string {
		r, _ := VerifyOrigin(in, []string{"core"}, "../../..")
		return r.Refusal
	}
	if code := run(); code != originIncomplete {
		t.Fatal(code)
	}
	Obj(Obj(in["chain"])["observation_bracket"])["consistent"] = false
	if code := run(); code != "CHAIN_OBSERVATION_VOID" {
		t.Fatal(code)
	}
}

func TestVoluntaryActivationAtMaturityWithInertSibling(t *testing.T) {
	in := originFixture(t, "d23-fix12-s3-inert-non-sighash-all-same-block-admit")
	bundle := Obj(in["origin_bundle"])
	w := newOriginWalk(Obj(in["chain"]), bundle, []string{"core"}, "../../..")
	bind := Obj(Arr(bundle["voluntary_rebind_bindings"])[0])
	pt := originPoint(bind["registration"])
	line := w.lines[pt]
	updates := line.updates()
	activation := Obj(updates[2])
	sibling := Obj(updates[3])
	p := rebindProposal{deadline: Int(activation["confirmed_height"]), offerHeight: Int(Obj(updates[1])["confirmed_height"]), ownerScript: originScriptHex(bind["owner_policy"]), target: originBinding{reg: pt}}
	if Int(sibling["confirmed_height"]) != p.deadline || originAuthor(sibling, activation) {
		t.Fatal("expected an inert update in the activation block")
	}
	if ok, code := w.candidateInvariant(&p); !ok || code != "" {
		t.Fatalf("inert post-activation update changed maturity: %v %s", ok, code)
	}
}

package seallink

import (
	"strings"
	"testing"
)

func TestUnknownIncomingPolicyTransfer(t *testing.T) {
	const root = "../../.."
	in := originFixture(t, "d17-mut-name-target-unknown-spk-refuse")
	in["require_writer"] = false
	in["require_custody_chain"] = true
	updates := Arr(Obj(Obj(Obj(in["chain"])["names"])[Str(in["name"])])["updates"])
	last := Obj(updates[len(updates)-1])
	unknown := Obj(last["owner_policy"])
	oldSPK := Str(unknown["spk_hex"])
	newSPK := "0014" + strings.Repeat("99", 20)
	raw := Str(last["output_script_hex"])
	if oldSPK == "" || !strings.HasSuffix(raw, oldSPK) {
		t.Fatal("expected the projected output to carry the previous script")
	}
	last["output_script_hex"] = strings.TrimSuffix(raw, oldSPK) + newSPK
	unknown["spk_hex"] = newSPK
	input := Obj(last["prev_input"])
	for _, tc := range []struct {
		name   string
		hashes []any
		want   string
	}{
		{"authorized transfer", []any{1}, ""},
		{"broken custody", []any{129}, "NAME_WRITER_UNVERIFIED"},
		{"missing witness authorization", []any{}, "NAME_HISTORY_UNAVAILABLE"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			input["sighash_bytes"] = tc.hashes
			result, _ := ResolveName(in, []string{"core"}, root, nil)
			if result.Refusal != tc.want || tc.want == "" && result.Verdict != "ADMIT" {
				t.Fatalf("got %+v", result)
			}
		})
	}
}

func TestAssentPartyPolicyRefusals(t *testing.T) {
	c := contractCheck{}
	party := M{}
	env := M{"payload": M{"type": "seallink-assent/1"}, "signatures": M{"policy": M{"m": 1}}}
	if r := c.verifyPartyBinding(env, party, false); r.Refusal != invalidAssent {
		t.Fatal(r)
	}
	party["signing_policy"] = M{"m": 2}
	if r := c.verifyPartyBinding(env, party, false); r.Refusal != "WIRE_SIGNATURE" {
		t.Fatal(r)
	}
	if isPropagatedAssentCode("WIRE_SIGNATURE") || !isPropagatedAssentCode("GUARDIAN_INACTIVE") {
		t.Fatal("unexpected aggregate refusal mapping")
	}
}

func TestGatekeeperDotSegments(t *testing.T) {
	for _, field := range []string{"release_floor", "allowed_product_prefixes"} {
		t.Run(field, func(t *testing.T) {
			in := originFixture(t, "d23-fix01-gatekeeper-longest-prefix-specific-issuer-admit")
			policy := Obj(in["policy"])
			if field == "release_floor" {
				policy[field] = M{"app/../sibling": 1}
			} else {
				Obj(Arr(policy["trusted_release_issuers"])[0])[field] = []any{"app/./"}
			}
			if r := logTicket(in, []string{"core", "artifact-notarization"}, "../../..", nil); r.Refusal != "WIRE_MEMBER" {
				t.Fatal(r)
			}
		})
	}
}

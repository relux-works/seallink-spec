package seallink

import "testing"

func TestDraft27OriginPreimageRefusals(t *testing.T) {
	const root = "../../.."
	mods := []string{"core"}
	t.Run("initial binding", func(t *testing.T) {
		in := originFixture(t, "disposer-rotation-with-new-vacant-admits")
		bundle := Obj(in["origin_bundle"])
		body := Obj(bundle["name_binding"])
		if r, _ := VerifyOrigin(in, mods, root); r.Verdict != "ADMIT_WARD" {
			t.Fatal(r)
		}
		delete(bundle, "name_binding")
		if r, _ := VerifyOrigin(in, mods, root); r.Refusal != bindingInvalid {
			t.Fatalf("missing initial binding: %+v", r)
		}
		body["genesis"] = "invalid"
		bundle["name_binding"] = body
		if r, _ := VerifyOrigin(in, mods, root); r.Refusal != bindingInvalid {
			t.Fatalf("wire-invalid initial binding: %+v", r)
		}
	})
	t.Run("promoted recovery binding", func(t *testing.T) {
		in := originFixture(t, "d20-dec8-minimal-backup-active-b2-without-b1-json-admit")
		bundle := Obj(in["origin_bundle"])
		if r, _ := VerifyOrigin(in, mods, root); r.Verdict != "ADMIT_WARD" {
			t.Fatal(r)
		}
		delete(bundle, "recovery_bindings")
		if r, _ := VerifyOrigin(in, mods, root); r.Refusal != originIncomplete {
			t.Fatalf("missing promoted binding: %+v", r)
		}
	})
}

func TestDraft27OptionalProvisionalRP(t *testing.T) {
	in := originFixture(t, "d15-hw-auth-upgrade-fido2-es256-admit")
	delete(in, "expected_provisional_rp_id")
	if r := authWithJournal("auth_upgrade", in, []string{"core", "webauthn-fido2"}, "../../..", nil); r.Verdict != "ADMIT" {
		t.Fatal(r)
	}
}

func TestDraft27DurableEndPrecedesBinding(t *testing.T) {
	in := originFixture(t, "disposer-rotation-with-new-vacant-admits")
	bundle := Obj(in["origin_bundle"])
	chain := Obj(in["chain"])
	bundle["name_binding_txid"] = bundle["origin_anchor_txid"]
	j, scope, root := journalTestNew(t)
	if r, _ := VerifyOriginJournal(in, []string{"core"}, root, j); r.Refusal != bindingInvalid {
		t.Fatalf("open origin: %+v", r)
	}
	sub := M{"subject_kind": "origin", "subject_id": contentID(docPayload(Obj(bundle["origin"])))}
	if code := j.RecordClosure(scope, M{"subject": sub, "cause": "SUBJECT_ENDED", "observed_at": chain["now"], "observed_height": chain["tip_height"]}, root); code != "" {
		t.Fatal(code)
	}
	if r, _ := VerifyOriginJournal(in, []string{"core"}, root, j); r.Refusal != "SUBJECT_ENDED" {
		t.Fatalf("closed origin: %+v", r)
	}
}

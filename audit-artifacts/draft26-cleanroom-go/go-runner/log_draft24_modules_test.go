package seallink

import (
	"strings"
	"testing"
)

func TestDraft24DocumentAndFraudControls(t *testing.T) {
	const root = "../../.."
	doc, err := readSuite(root, "security-conformance-02-logs-contracts-spv")
	if err != nil {
		t.Fatal(err)
	}
	for _, value := range Arr(doc["cases"]) {
		row := Obj(value)
		if !strings.HasPrefix(Str(row["id"]), "d24-") {
			continue
		}
		switch row["runner"] {
		case "artifact_ticket", "log_fraud", "notary_act", "release", "credential":
		default:
			continue
		}
		t.Run(Str(row["id"]), func(t *testing.T) {
			r := dispatch(Str(row["runner"]), Obj(row["inputs"]), suiteModules(row), root)
			if r.Verdict != Str(row["expected_verdict"]) || r.Refusal != Str(row["expected_refusal"]) {
				t.Fatalf("got %+v, want %v %v", r, row["expected_verdict"], row["expected_refusal"])
			}
		})
	}
}

func TestReleasePolicyEntrySelection(t *testing.T) {
	in := originFixture(t, "d23-fix01-gatekeeper-longest-prefix-specific-issuer-admit")
	pol := Obj(in["policy"])
	entries := Arr(pol["trusted_release_issuers"])
	issuer := Obj(entries[1])["issuer_pin"]
	// This different product scope has its own lifecycle authorization.
	separate := M{"issuer_pin": issuer, "allowed_product_prefixes": []any{"elsewhere/"}}
	pol["trusted_release_issuers"] = append(entries, separate)
	modules := []string{"core", "artifact-notarization"}
	if got := logTicket(in, modules, "../../..", nil); got.Verdict != "ADMIT" {
		t.Fatalf("disjoint scopes on one issuer: %+v", got)
	}
	separate["allowed_product_prefixes"] = []any{"elsewhere/", "elsewhere/"}
	if got := logTicket(in, modules, "../../..", nil); got.Refusal != "ARTIFACT_POLICY_DENIED" {
		t.Fatalf("duplicate in unselected scope: %+v", got)
	}
}

func TestPlainDocumentSealClosureSurvivesEviction(t *testing.T) {
	const root = "../../.."
	for _, id := range []string{"d18-neg-revocable-credential-seal-spent-refuse", "d18-neg-revocable-notary-act-seal-spent-refuse"} {
		t.Run(id, func(t *testing.T) {
			in := originFixture(t, id)
			d := logDocuments["notary_act"]
			sealField := "notary_seal"
			if in["credential"] != nil {
				d = logDocuments["credential"]
				sealField = "revocation_seal"
			}
			s, code := JournalFromSeed(Obj(in["journal"]), journalRunnerScope(in), root)
			if code != "" {
				t.Fatal(code)
			}
			mod := []string{"core", "artifact-notarization"}
			if got := logDocumentRun(d, in, mod, root, s); got.Refusal != "SEAL_SPENT" {
				t.Fatalf("live: %+v", got)
			}
			seal := Obj(Obj(Obj(in[d.field])["payload"])[sealField])
			sub := M{"subject_kind": "seal", "outpoint": M{"txid": seal["txid"], "vout": seal["vout"]}}
			if s.Closure("SEAL_SPENT", sub) == nil {
				t.Fatal("missing durable plain-spend closure")
			}
			ch := Obj(in["chain"])
			id := observedSpender(ch, Str(seal["txid"]), Int(seal["vout"]))
			delete(Obj(ch["txs"]), id)
			o := lOut(Obj(Obj(ch["txs"])[Str(seal["txid"])]), seal["vout"])
			delete(o, "spent_by_txid")
			delete(o, "absent_from_utxo")
			restored, res := journalRestart(s, root)
			if res.Verdict != "ADMIT" {
				t.Fatalf("restart: %+v", res)
			}
			if got := logDocumentRun(d, in, mod, root, restored); got.Refusal != "SEAL_SPENT" {
				t.Fatalf("eviction after restore: %+v", got)
			}
		})
	}
}

// A trusted notary can veto a target across handover while its new log
// is still maturing (PROFILE-artifact-notarization §3, D26-FIX-07).
func TestNotaryGossipFollowsRegistration(t *testing.T) {
	const root = "../../.."
	in := originFixture(t, "d11-artf-provisional-gossip-deny-wins-refuse")
	policy, ticket := Obj(in["policy"]), Obj(in["ticket"])
	policy["mode"], policy["quorum_m"] = "standard", 1
	rolePin := Obj(Obj(Obj(Arr(in["provisional_revocations"])[0])["payload"])["issuer"])
	for _, v := range Arr(policy["trusted_notaries"]) {
		entry := Obj(v)
		if logActorEqual(Obj(entry["notary_pin"]), rolePin) {
			entry["log_id"] = logTestHash("distinct local log")
		}
	}
	var keep []any
	for _, v := range Arr(ticket["notarizations"]) {
		pin := Obj(Obj(Obj(Obj(v)["notary_act"])["payload"])["notary"])
		if !logActorEqual(pin, rolePin) {
			keep = append(keep, v)
		}
	}
	ticket["notarizations"] = keep
	if got := logTicket(in, []string{"core", "artifact-notarization"}, root, nil); got.Refusal != "ARTIFACT_POLICY_DENIED" {
		t.Fatalf("trusted notary gossip: %+v", got)
	}
}

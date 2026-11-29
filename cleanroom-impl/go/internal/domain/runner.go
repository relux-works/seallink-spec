package domain

import (
	"seallink.audit/go/internal/protocol"
	"strings"
)

// Run never interprets a vector ID, description, expected verdict, or expected
// effects. Missing evaluator stages yield an incomplete observation, never success.
func Run(root, runner string, i, cfg M) protocol.Observation {
	e := env{root: root, i: i, cfg: cfg, c: obj(i["chain"])}
	var code string
	var effects M
	verdict := "ADMIT"
	switch runner {
	case "init_verifier":
		code = e.initVerifier()
	case "chain_obs":
		code = e.observation(i["rebracket"] == true)
	case "seal", "single_use_seal":
		code, _ = e.seal(obj(i["seal"]), runner == "single_use_seal")
	case "name_resolve":
		code = e.nameRunner()
	case "issuer_role":
		envelope := obj(i["envelope"])
		p := obj(envelope["payload"])
		code = e.wire(envelope, s(p["type"]))
		if code == "" {
			code = e.issuer(obj(i["issuer_pin"]), envelope, s(i["role"]), n(i["anchor_height"], -1), true)
		}
	case "set_entry", "cert_entry_proof", "member_entry_proof":
		code = e.setRunner(runner)
	case "auth_challenge", "auth_upgrade":
		effects, code = e.auth(runner == "auth_upgrade")
	case "statement":
		code = e.statement()
	case "owner_command":
		effects, code = e.command()
	case "origin_status":
		var capacity string
		capacity, code = e.origin(obj(i["origin_bundle"]))
		if code == "" {
			if capacity == "ward" {
				verdict = "ADMIT_WARD"
			} else if capacity == "autonomous" {
				verdict = "ADMIT_AUTONOMOUS"
			} else {
				code = incomplete + "historical origin capacity verdict convention"
			}
		}
	case "credential", "notary_act", "release":
		code = e.credential(runner)
	case "assent", "contract_assents", "termination", "verdict":
		code = e.contract(runner)
	case "delegation_budget":
		effects, code = e.budget(obj(i["grant"]))
	case "commit_result":
		effects, code = e.commit()
	case "invocation":
		effects, code = e.invocation()
	default:
		return pending("no independent domain evaluator for " + runner)
	}
	if strings.HasPrefix(code, incomplete) {
		return pending(strings.TrimPrefix(code, incomplete))
	}
	if code == "~uncertain" {
		code = ""
		verdict = "UNCERTAIN"
	}
	if code != "" {
		verdict = "REFUSE"
	}
	if effects == nil {
		effects = M{"zero_writes": true, "zero_closures": true, "journal_writes": 0}
	}
	return protocol.Observation{Verdict: verdict, Code: code, Effects: effects}
}

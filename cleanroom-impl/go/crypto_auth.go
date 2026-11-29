package main

import (
	"strings"
)

// SPEC-03 §5. Both authentication messages consume a verifier-issued nonce.
func authRunner(runner string, in obj) (string, bool) {
	if runner == "owner_command" {
		return ownerCommand(in, false)
	}
	upgrade := runner == "auth_upgrade"
	field := "challenge"
	if upgrade {
		field = "upgrade"
	} else if runner != "auth_challenge" {
		return "", false
	}
	env := object(in[field])
	p := object(env["payload"])
	if code := wireCheck(env, in, "seallink-auth-"+field+"/1"); code != "" {
		return code, true
	}
	j := authJournal(in)
	if code := continuity(j); code != "" {
		return code, true
	}
	c := object(in["chain"])
	if p["network"] != c["network"] || p["genesis"] != c["genesis"] {
		return "CHAIN_MISMATCH", true
	}
	service := in["service_id"]
	if upgrade {
		service = in["expected_service_id"]
	}
	if p["service_id"] != service {
		return "AUTH_CHALLENGE_INVALID", true
	}
	issued := object(object(j["auth_nonces"])[str(p["nonce"])])
	if issued == nil || issued["used"] != false {
		return "AUTH_CHALLENGE_INVALID", true
	}
	for _, k := range []string{"service_id", "issued_at", "expires_at", "audience", "channel_binding"} {
		if !coreEqual(issued[k], p[k]) {
			return "AUTH_CHALLENGE_INVALID", true
		}
	}
	for _, k := range []string{"audience", "channel_binding", "account_id", "rp_id"} {
		if v, specified := in["expected_"+k]; specified && !coreEqual(v, p[k]) {
			return "AUTH_CHALLENGE_INVALID", true
		}
	}
	from, to, now := num(p["issued_at"]), num(p["expires_at"]), num(c["now"])
	if to <= from || to-from > 120 || now < from || now >= to {
		return "AUTH_CHALLENGE_EXPIRED", true
	}
	alg := str(p["auth_alg"])
	rp, key := str(p["rp_id"]), str(p["auth_pubkey"])
	if strings.HasPrefix(alg, "fido2-") && in["expected_rp_id"] == nil {
		host := str(service)
		if !strings.Contains(host, "://") {
			host = "https://" + host
		}
		if !cryptoOrigin(host, rp, nil) {
			return "AUTH_CHALLENGE_INVALID", true
		}
	}
	if upgrade {
		expectedAlg := str(in["expected_provisional_auth_alg"])
		if expectedAlg == "" {
			expectedAlg = "bip340"
		}
		if alg != expectedAlg || key != in["expected_provisional_auth_pubkey"] || p["rp_id"] != in["expected_provisional_rp_id"] {
			return "AUTH_CHALLENGE_INVALID", true
		}
	}
	expected := obj{"m": jNumber(1), "pks": []any{key}}
	if alg != "bip340" {
		expected["alg"] = alg
	}
	if rp != "" {
		expected["rp_id"] = rp
	}
	set := object(env["signatures"])
	if !coreEqual(expected, set["policy"]) {
		return "WIRE_SIGNATURE", true
	}

	name := str(p["name"])
	if name != "" {
		request := shallow(in)
		request["name"] = name
		value, code := coreName(request)
		if code != "" {
			return code, true
		}
		if code, ok := coreOriginGate(request, value, true); !ok || code != "ADMIT" {
			return code, ok
		}
		if upgrade {
			lineage := object(object(c["names"])[name])
			if p["firstupdate_txid"] != object(lineage["registration"])["txid"] {
				return "NAME_OWNER_MISMATCH", true
			}
			updates := list(lineage["updates"])
			if len(updates) == 0 {
				return "NAME_HISTORY_UNAVAILABLE", true
			}
			h, valid := uintVal(object(updates[0])["confirmed_height"])
			tip := num(c["tip_height"])
			if !valid || h > tip || tip-h+1 < uint64(coreInt(in["operator_min_depth"], 1)) {
				return "CHAIN_DEPTH_INSUFFICIENT", true
			}
		}
		proof := object(in["auth_proof"])
		if proof == nil {
			return "AUTH_KEY_UNPINNED", true
		}
		entry := object(proof["entry"])
		lineage := object(object(c["names"])[name])
		updates := list(lineage["updates"])
		if len(updates) == 0 {
			return "NAME_HISTORY_UNAVAILABLE", true
		}
		manifest, cause := coreManifest(request, value, name, object(lineage["registration"]), object(object(updates[len(updates)-1])["owner_policy"]))
		if cause != "" {
			return cause, true
		}
		checkEntry := func() string {
			entryAlg := str(entry["alg"])
			if entryAlg == "" {
				entryAlg = "bip340"
			}
			if key != entry["key"] || rp != str(entry["rp_id"]) || alg != entryAlg {
				return "AUTH_KEY_UNPINNED"
			}
			if strings.HasPrefix(alg, "fido2-") {
				d := tagged(str(p["type"]), wireJCS(p))
				if code := cryptoVerifySet(d, set, str(entry["presence"]), stringList(in["allowed_fido2_origins"])); code != "" {
					return code
				}
			}
			return ""
		}
		if code, ok := coreSetChecked(request, proof, "auth", name, nil, manifest, checkEntry); !ok || code != "ADMIT" {
			if code == "MANIFEST_MISMATCH" {
				return "AUTH_KEY_UNPINNED", true
			}
			if code == "SEAL_SPENT" {
				return authSealClosure(in, object(entry["seal"])), true
			}
			return code, ok
		}

	}
	body := obj{"scope": "auth", "nonce": p["nonce"], "invocation_id": digest(wireJCS(p)), "expires_at": p["expires_at"]}
	if code := appendJournal(in, j, "nonce", body); code != "" {
		return code, true
	}
	issued["used"] = true
	return "ADMIT", true
}

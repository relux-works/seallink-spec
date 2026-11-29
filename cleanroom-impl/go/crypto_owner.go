package main

import (
	"crypto/rand"
	"encoding/hex"
)

func authSealClosure(in, seal obj) string {
	j := object(in["journal"])
	closures := object(j["closures"])
	key := "seal:" + coreRegKey(seal)
	if closures[key] != nil {
		return "SEAL_SPENT"
	}
	c := object(in["chain"])
	body := obj{"subject": obj{"subject_kind": "seal", "outpoint": corePoint(seal)}, "cause": "SEAL_SPENT", "observed_at": c["now"], "observed_height": c["tip_height"]}
	if code := appendJournal(in, j, "closure", body); code != "" {
		return code
	}
	if closures == nil {
		closures = obj{}
		j["closures"] = closures
	}
	closures[key] = body
	return "SEAL_SPENT"
}

// RUNNERS §2 creates a fresh verifier per standalone case. Composite runners pass
// their own journal and keep the model state across multiple requests.
func authJournal(in obj) obj {
	if j := object(in["journal"]); j != nil {
		return j
	}
	var id [32]byte
	rand.Read(id[:])
	j := obj{"journal_id": hex.EncodeToString(id[:])}
	in["journal"] = j
	return j
}

func ownerCommand(in obj, readOnly bool) (string, bool) {
	env := object(in["command"])
	if code := wireCheck(env, in, "seallink-owner-command/1"); code != "" {
		return code, true
	}
	p := payload(env)
	if p["command"] == "approve-pii-disclosure" && !enabled(in)["federated-screening"] {
		return "ACTION_UNSUPPORTED", true
	}
	if in["is_foreign_service"] == true {
		return "DEVICE_UNAUTHORIZED", true
	}
	j := authJournal(in)
	if code := continuity(j); code != "" {
		return code, true
	}
	c := object(in["chain"])
	if c["network"] != p["network"] || c["genesis"] != p["genesis"] {
		return "CHAIN_MISMATCH", true
	}
	if code := coreObserve(in); code != "" {
		return code, true
	}
	if expected, specified := in["expected_target_executor"]; specified && !coreEqual(expected, p["target_executor"]) {
		return "DEVICE_UNAUTHORIZED", true
	}
	t := num(c["now"])
	if t < num(p["iat"]) || t >= num(p["exp"]) {
		return "INVOKE_TIME_INVALID", true
	}
	for _, v := range list(j["entries"]) {
		e := object(v)
		b := object(e["body"])
		if e["kind"] == "nonce" && b["scope"] == "owner-command" && b["nonce"] == p["nonce"] {
			return "INVOKE_REPLAY", true
		}
	}
	if object(in["owner_manifest"]) == nil {
		return "MANIFEST_MISMATCH", true
	}
	name := str(p["owner"])
	request := shallow(in)
	request["name"] = name
	value, code := coreName(request)
	if code != "" {
		return code, true
	}
	if code, ok := coreOriginGate(request, value, true); !ok || code != "ADMIT" {
		return code, ok
	}
	proof := object(in["device_proof"])
	entry := object(proof["entry"])
	checkDevice := func() string {
		set := object(env["signatures"])
		policy := corePolicy1(entry["key"])
		for _, k := range []string{"alg", "rp_id"} {
			if e, ok := entry[k]; ok {
				policy[k] = e
			}
		}
		if !coreEqual(policy, set["policy"]) || num(entry["ceiling"]) < num(p["level"]) {
			return "DEVICE_UNAUTHORIZED"
		}
		switch p["command"] {
		case "policy-apply", "keyholder-halt", "approve-pii-disclosure":
			if num(p["level"]) != 2 || entry["presence"] == "none" {
				return "DEVICE_UNAUTHORIZED"
			}
		case "session-terminate":
			if num(p["level"]) < 1 {
				return "DEVICE_UNAUTHORIZED"
			}
		}
		if code := cryptoVerifySet(coreTag(p), set, str(entry["presence"]), stringList(in["allowed_fido2_origins"])); code != "" {
			return code
		}
		// No local identity can be inferred from a self-asserted target_executor value.
		if str(in["expected_target_executor"]) == "" {
			return "DEVICE_UNAUTHORIZED"
		}
		return ""
	}
	if code, ok := coreSetChecked(request, proof, "devices", name, nil, object(in["owner_manifest"]), checkDevice); !ok || code != "ADMIT" {
		if code == "SEAL_SPENT" && !readOnly {
			return authSealClosure(in, object(entry["seal"])), true
		}
		return code, ok
	}
	if !readOnly {
		body := obj{"scope": "owner-command", "nonce": p["nonce"], "invocation_id": digest(wireJCS(p)), "expires_at": p["exp"]}
		if code := appendJournal(in, j, "nonce", body); code != "" {
			return code, true
		}
	}
	return "ADMIT", true
}

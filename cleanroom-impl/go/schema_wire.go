package main

import (
	"encoding/binary"
	"strings"
)

func wireValidate(doc map[string]any, enabled map[string]bool) string {
	return wireValidateOrigins(doc, enabled, nil)
}
func schemaContainsFIDO(v any) bool {
	switch x := v.(type) {
	case map[string]any:
		for k, child := range x {
			s := schemaStr(child)
			if k == "authenticator_data_hex" || k == "client_data_hex" || (k == "alg" || k == "auth_alg") && (s == "fido2-es256" || s == "fido2-eddsa") || (k == "presence" || k == "min_presence") && (s == "up" || s == "uv") {
				return true
			}
			if schemaContainsFIDO(child) {
				return true
			}
		}
	case []any:
		for _, child := range x {
			if schemaContainsFIDO(child) {
				return true
			}
		}
	}
	return false
}
func schemaDistinctRows(rows []any, a, b string) bool {
	seen := map[[2]string]bool{}
	for _, r := range rows {
		m := schemaObj(r)
		k := [2]string{schemaStr(m[a]), schemaStr(m[b])}
		if seen[k] {
			return false
		}
		seen[k] = true
	}
	return true
}
func schemaMembership(t string, p map[string]any) bool {
	switch t {
	case "seallink-receipt/1":
		if code, ok := p["refusal_code"]; ok && !schemaStore.refusals[schemaStr(code)] {
			return false
		}
	case "seallink-contract/1":
		return schemaDistinctRows(schemaArr(p["parties"]), "party_id", "")
	case "seallink-manifest/1":
		return schemaDistinctRows(schemaArr(p["providers"]), "service_type", "label")
	case "seallink-notary/1":
		return p["act_kind"] != "contract-ruling" || p["target_sha256"] == schemaObj(p["details"])["contract_id"]
	case "seallink-invocation/1":
		if a := schemaAction(schemaStr(p["action"])); a != nil {
			return schemaValid(schemaStr(a["args_schema"]), p["arguments"])
		}
	}
	return true
}
func schemaIndices(indices []any, bound int) bool {
	last := int64(-1)
	for _, x := range indices {
		n := schemaInt(x)
		if n <= last || bound >= 0 && n >= int64(bound) {
			return false
		}
		last = n
	}
	return true
}
func schemaIntegerRules(t string, p map[string]any) bool {
	window := func(w map[string]any) bool {
		_, hasEnd := w["not_after_height"]
		_, hasStart := w["not_before_height"]
		return !hasEnd || !hasStart || schemaInt(w["not_after_height"]) > schemaInt(w["not_before_height"])
	}
	switch t {
	case "seallink-grant/1":
		return window(p) && (schemaObj(p["revocation"])["mode"] != "window_only" || schemaInt(p["not_after_height"])-schemaInt(p["not_before_height"]) <= 12)
	case "seallink-contract/1":
		return window(schemaObj(p["window"])) && schemaIndices(schemaArr(p["machine_clause_indices"]), len(schemaArr(p["clause_commitments"])))
	case "seallink-notary/1":
		return p["act_kind"] != "contract-ruling" || schemaIndices(schemaArr(schemaObj(p["details"])["disclosed_clause_indices"]), -1)
	case "seallink-credential/1":
		return window(p)
	case "seallink-receipt/1":
		for _, x := range schemaArr(p["settlements"]) {
			m := schemaObj(x)
			r, a := constraintUint(m["reserved"])
			s, b := constraintUint(m["settled"])
			l, c := constraintUint(m["released"])
			if !a || !b || !c || r < s || r-s != l {
				return false
			}
		}
	}
	return true
}
func schemaValidateKeys(uses []schemaUse) bool {
	algs := map[string]string{"XOnlyPubkey64": "bip340", "CompressedPubkey66": "secp256k1", "P256Pubkey66": "p256", "Ed25519Pubkey64": "ed25519", "X25519Pubkey64": "x25519"}
	valid := true
	for _, u := range uses {
		if alg, ok := algs[u.name]; ok && !cryptoKeyValid(alg, schemaStr(u.value)) {
			valid = false
		}
		if u.name == "DeviceSignatureSet" {
			m := schemaObj(u.value)
			alg := schemaStr(schemaObj(m["policy"])["alg"])
			for _, s := range schemaArr(m["sigs"]) {
				if !cryptoKeyValid(alg, schemaStr(schemaObj(s)["pk"])) {
					valid = false
				}
			}
		}
	}
	return valid
}
func schemaVerifyEnvelope(doc, p map[string]any, t string, origins []string) string {
	set := schemaObj(doc["signatures"])
	guardians := schemaArr(doc["guardian_approvals"])
	if set == nil && guardians == nil {
		return ""
	}
	digest := wireTag(t, wireJCS(p))
	if set != nil {
		pol := schemaObj(set["policy"])
		if (t == "seallink-auth-challenge/1" || t == "seallink-auth-upgrade/1") && strings.HasPrefix(schemaStr(pol["alg"]), "fido2-") && p["rp_id"] != pol["rp_id"] {
			return "WIRE_SIGNATURE"
		}
		return cryptoVerifySet(digest, set, "", origins)
	}
	prev := int64(0)
	for _, g := range guardians {
		s := schemaObj(g)
		n := schemaInt(s["slot"])
		if n <= prev {
			return "WIRE_SIGNATURE"
		}
		prev = n
		var slot [4]byte
		binary.BigEndian.PutUint32(slot[:], uint32(n))
		d := wireTag("seallink-guardian-approval/1", digest, slot[:], []byte(schemaStr(s["guardian_name"])))
		if code := cryptoVerifySet(d, schemaObj(s["signatures"]), "", origins); code != "" {
			return code
		}
	}
	return ""
}
func wireValidateOrigins(doc map[string]any, enabled map[string]bool, origins []string) string {
	p := wirePayload(doc)
	t := schemaStr(p["type"])
	entry := schemaTypeRecord(t)
	if entry == nil {
		return "WIRE_TYPE"
	}
	result := schemaCheckRef(schemaStr(entry["schema"]), "", doc)
	if !result.valid || !schemaMembership(t, p) {
		return "WIRE_MEMBER"
	}
	if !enabled["webauthn-fido2"] && schemaContainsFIDO(doc) {
		return "ACTION_UNSUPPORTED"
	}
	if !schemaIntegerRules(t, p) {
		return "WIRE_INTEGER"
	}
	for _, u := range result.uses {
		if u.name == "LocatorUri" && !schemaLocator(schemaStr(u.value)) {
			return "WIRE_STRING"
		}
	}
	if !schemaValidateKeys(result.uses) {
		return "WIRE_KEY"
	}
	for _, u := range result.uses {
		if u.name == "ThresholdPolicy" || u.name == "DeviceThresholdPolicy" {
			m := schemaObj(u.value)
			keys := schemaArr(m["pks"])
			n := schemaInt(m["m"])
			if n < 1 || n > int64(len(keys)) || !constraintOrdered(keys) {
				return "WIRE_SIGNATURE"
			}
		}
	}
	if code := schemaVerifyEnvelope(doc, p, t, origins); code != "" {
		return code
	}
	for _, u := range result.uses {
		if u.name == "Capability" && !constraintCapabilityValid(schemaObj(u.value)) {
			return "WIRE_CONSTRAINT"
		}
	}
	for _, u := range result.uses {
		switch u.name {
		case "BranchKeySpec":
			if m := schemaObj(u.value); m != nil {
				keys := schemaArr(m["pks"])
				xs := map[string]bool{}
				for _, k := range keys {
					x := schemaStr(k)[2:]
					if xs[x] {
						return "CHAIN_SCRIPT_UNSUPPORTED"
					}
					xs[x] = true
				}
				if schemaInt(m["m"]) > int64(len(keys)) || !constraintOrdered(keys) {
					return "CHAIN_SCRIPT_UNSUPPORTED"
				}
			}
		case "ScriptPolicy", "OwnerScriptPolicy", "ContractSealScriptPolicy", "P2wpkhScriptPolicy", "SingleUseScriptPolicy":
			if _, _, code := ledgerCompile(schemaObj(u.value)); code != "" {
				return code
			}
		}
	}
	if t == "seallink-tier2-name-history/1" {
		for _, v := range []any{p["final_owner_policy"], p["cursor_owner_policy"], schemaObj(p["next_cursor"])["owner_policy"]} {
			if schemaObj(v)["kind"] == "branch" {
				return "CHAIN_SCRIPT_UNSUPPORTED"
			}
		}
	}
	return ""
}

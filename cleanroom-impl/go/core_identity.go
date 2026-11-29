package main

import (
	"encoding/hex"
	"encoding/json"
	"strconv"
)

func corePoint(v map[string]any) map[string]any {
	return map[string]any{"txid": v["txid"], "vout": v["vout"]}
}
func coreTag(p map[string]any) []byte { return wireTag(coreStr(p["type"]), wireJCS(p)) }
func coreRegKey(p map[string]any) string {
	return coreStr(p["txid"]) + ":" + strconv.FormatInt(coreInt(p["vout"], -1), 10)
}
func corePinInputs(in, pin map[string]any) map[string]any {
	a := coreCopy(in)
	a["name"] = pin["name"]
	a["expected_owner_policy"] = pin["owner_policy"]
	a["expected_registration"] = pin["registration"]
	return a
}
func coreBreak(in, pin, policy map[string]any, role string, h uint64) string {
	return coreBreakChecked(in, pin, policy, role, h, false)
}
func coreBreakChecked(in, pin, policy map[string]any, role string, h uint64, persist bool) string {
	ch := coreMap(in["chain"])
	name := coreStr(pin["name"])
	reg := coreMap(pin["registration"])
	j := coreMap(in["journal"])
	for _, v := range coreMap(j["closures"]) {
		r := coreMap(v)
		p := coreMap(r["subject"])
		if r["cause"] == "CRED_ISSUER_CLOSED" && p["name"] == name && coreEqual(p["registration"], reg) && p["role"] == role && p["policy_sha256"] == coreAddr(policy) && int64(h) >= coreInt(p["cutoff_height"], coreInt(r["cutoff_height"], 1<<53)) {
			return "CRED_ISSUER_CLOSED"
		}
	}
	lines := append([]any{coreMap(ch["names"])[name]}, coreList(coreMap(ch["name_registrations"])[name])...)
	for _, v := range lines {
		line := coreMap(v)
		if !coreSamePoint(reg, coreMap(line["registration"])) {
			continue
		}
		var prev map[string]any
		for _, v := range coreList(line["updates"]) {
			u := coreMap(v)
			if prev != nil && coreSamePoint(coreMap(u["prev_input"]), prev) {
				pi := coreMap(u["prev_input"])
				all := len(coreList(pi["sighash_bytes"])) > 0 && coreEqual(pi["witness_policy"], prev["owner_policy"])
				for _, s := range coreList(pi["sighash_bytes"]) {
					all = all && coreInt(s, -1) == 1
				}
				if all {
					hh := uint64(coreInt(u["confirmed_height"], 0))
					frame, code := coreTxFrame(u, &hh)
					if code == "" && frame["action"] == "0x0b" && int64(h) >= coreInt(frame["h_c"], 1<<53) {
						p := map[string]any{"type": "seallink-credential-break/1", "genesis": ch["genesis"], "role": role, "issuer": map[string]any{"name": name, "registration": reg}, "compromised_policy": policy, "name_input": corePoint(prev), "h_c": frame["h_c"]}
						if hex.EncodeToString(coreTag(p)) == frame["commitment"] {
							if persist && j != nil {
								subject := obj{"subject_kind": "role", "role": role, "name": name, "registration": reg, "policy_sha256": coreAddr(policy), "cutoff_height": frame["h_c"]}
								body := obj{"subject": subject, "cause": "CRED_ISSUER_CLOSED", "observed_at": ch["now"], "observed_height": ch["tip_height"]}
								if code := stateRecordClosure(in, j, body); code != "" {
									return code
								}
							}
							return "CRED_ISSUER_CLOSED"
						}
					}
				}
			}
			prev = u
		}
	}
	return ""
}
func coreIssuer(in, env, pin map[string]any, role string, atHeight uint64) (string, bool) {
	a := corePinInputs(in, pin)
	a["check_role"] = role
	a["presented_role_policy"] = pin["role_policy"]
	if in["resolve_at_tip"] != true {
		a["at_height"] = int64(atHeight)
	}
	v, code := coreName(a)
	if code != "" {
		return code, true
	}
	if code := coreBreakChecked(in, pin, coreMap(pin["role_policy"]), role, atHeight, coreEqual(coreMap(env["signatures"])["policy"], pin["role_policy"])); code != "" {
		return code, true
	}
	if res, ok := coreOriginGate(a, v, false); !ok || res != "ADMIT" {
		return res, ok
	}
	sig := coreMap(env["signatures"])
	if !coreEqual(sig["policy"], pin["role_policy"]) {
		return "WIRE_SIGNATURE", true
	}
	return coreResult(cryptoVerifySet(coreTag(wirePayload(env)), sig, "", nil))
}
func coreOriginGate(in, value map[string]any, forbidWard bool) (string, bool) {
	c := coreMap(in["chain"])
	name := coreStr(in["name"])
	oid := coreStr(coreMap(value["link"])["origin"])
	line := coreMap(coreMap(c["names"])[name])
	registered := coreStr(coreMap(c["registered_bindings"])[coreRegKey(coreMap(line["registration"]))])
	if registered != "" {
		if oid != "" && oid != registered {
			return "ORIGIN_UNVERIFIED", true
		}
		oid = registered
	}
	if oid == "" {
		var prev map[string]any
		at := coreInt(in["at_height"], coreInt(c["tip_height"], 0))
		for _, v := range coreList(line["updates"]) {
			u := coreMap(v)
			if coreInt(u["confirmed_height"], at+1) > at {
				break
			}
			if coreNameAuth(u, prev) {
				nv, e := coreNameValue(u, name)
				if e != "" {
					return e, true
				}
				if id := coreStr(coreMap(nv["link"])["origin"]); id != "" {
					oid = id
					break
				}
			}
			prev = u
		}
	}
	if oid == "" {
		return "ADMIT", true
	}
	b := coreMap(coreMap(in["origin_bundles_by_oid"])[oid])
	if b == nil {
		b = coreMap(in["origin_bundle"])
	}
	if b == nil || coreAddr(wirePayload(coreMap(b["origin"]))) != oid {
		return "ORIGIN_UNVERIFIED", true
	}
	a := coreCopy(in)
	a["origin_bundle"] = b
	result, ok := coreOrigin(a)
	if !ok {
		return "", false
	}
	if result == "ADMIT_AUTONOMOUS" || result == "ADMIT_WARD" {
		// The implemented positive state is the unchanged initial binding.
		binding := coreMap(b["name_binding"])
		if name != coreStr(binding["name"]) || !coreSamePoint(coreMap(binding["registration"]), coreMap(line["registration"])) {
			return "ORIGIN_BINDING_INVALID", true
		}
		if op := coreMap(in["expected_owner_policy"]); op != nil && !coreEqual(op, binding["owner_policy"]) {
			return "ORIGIN_BINDING_INVALID", true
		}
	}
	switch result {
	case "ADMIT_WARD":
		if forbidWard {
			return "WARD_AUTONOMOUS_FORBIDDEN", true
		}
		return "ADMIT", true
	case "ADMIT_AUTONOMOUS":
		return "ADMIT", true
	default:
		return result, true
	}
}
func coreSet(in, proof map[string]any, kind, name string, pin, manifest map[string]any) (string, bool) {
	return coreSetChecked(in, proof, kind, name, pin, manifest, nil)
}

func coreSetChecked(in, proof map[string]any, kind, name string, pin, manifest map[string]any, beforeSeal func() string) (string, bool) {
	typ := map[string]string{"auth": "auth", "devices": "device", "members": "member", "certs": "cert"}[kind]
	depth := map[string]int{"auth": 16, "devices": 16, "members": 34, "certs": 20}[kind]
	if typ == "" || len(proof) != 3 || proof["entry"] == nil || proof["head"] == nil || proof["proof"] == nil {
		return "WIRE_MEMBER", true
	}
	h := coreMap(proof["head"])
	e := coreMap(proof["entry"])
	p := coreMap(proof["proof"])
	for _, v := range []struct {
		v map[string]any
		t string
	}{{h, "seallink-set-head/1"}, {e, "seallink-" + typ + "-entry/1"}} {
		if code := wireCheck(v.v, in, v.t); code != "" {
			return code, true
		}
	}
	if !schemaValid("schemas/common.schema.json#/$defs/SetEntryMerkleProof", p) {
		return "WIRE_MEMBER", true
	}
	a := coreCopy(in)
	a["name"] = name
	if pin != nil {
		a = corePinInputs(a, pin)
	}
	val, code := coreName(a)
	if code != "" {
		return code, true
	}
	if v, ok := coreOriginGate(a, val, false); !ok || v != "ADMIT" {
		return v, ok
	}
	c := coreMap(in["chain"])
	line := coreMap(coreMap(c["names"])[name])
	us := coreList(line["updates"])
	if len(us) == 0 {
		return "NAME_HISTORY_UNAVAILABLE", true
	}
	owner := coreMap(coreMap(us[len(us)-1])["owner_policy"])
	if manifest != nil {
		if coreAddr(manifest) != coreMap(val["m"])["h"] {
			return "MANIFEST_MISMATCH", true
		}
		a["manifests"] = map[string]any{coreAddr(manifest): manifest}
	}
	m, code := coreManifest(a, val, name, coreMap(line["registration"]), owner)
	if code != "" {
		return code, true
	}
	set := coreMap(coreMap(m["sets"])[kind])
	steps := coreList(p["steps"])
	leaf := coreTag(e)
	if h["set_kind"] != kind || h["network"] != m["network"] || h["owner"] != name || e["owner"] != name || e["network"] != m["network"] || set["sha256"] != coreAddr(h) || !coreEqual(set["seq"], h["seq"]) || len(steps) != depth || p["root"] != h["merkle_root"] || p["leaf_digest"] != hex.EncodeToString(leaf) {
		return "MANIFEST_MISMATCH", true
	}
	cur := wireTag("seallink-merkle-leaf/1", leaf)
	for _, v := range steps {
		s := coreMap(v)
		b, _ := hex.DecodeString(coreStr(s["hash"]))
		if s["side"] == "L" {
			cur = wireTag("seallink-merkle-node/1", b, cur)
		} else {
			cur = wireTag("seallink-merkle-node/1", cur, b)
		}
	}
	if hex.EncodeToString(cur) != h["merkle_root"] {
		return "MANIFEST_MISMATCH", true
	}
	if (kind == "auth" || kind == "devices") && (e["alg"] == nil || e["alg"] == "bip340") && !coreDisjoint(val, owner, coreMap(m["role_policies"]), coreStr(e["key"])) {
		return "NAME_VALUE_INVALID", true
	}
	if kind == "certs" {
		st := coreMap(in["statement"])
		if st == nil {
			return "", false
		}
		if code := wireCheck(st, in, "seallink-statement/1"); code != "" {
			return code, true
		}
		sp := wirePayload(st)
		if coreAddr(sp) != e["statement_id"] || coreAddr(st) != e["statement_content_addr"] || e["statement_kind"] != sp["statement_kind"] || !coreEqual(e["seq"], sp["seq"]) || coreMap(sp["issuer"])["name"] != name {
			return "MANIFEST_MISMATCH", true
		}
		return coreStatement(in, st)
	}
	if kind == "members" && in["member_pin"] != nil {
		p := coreMap(in["member_pin"])
		for _, k := range []string{"name", "owner_policy", "registration"} {
			if !coreEqual(p[k], e[k]) {
				return "MANIFEST_MISMATCH", true
			}
		}
	}
	if beforeSeal != nil {
		if code := beforeSeal(); code != "" {
			return code, true
		}
	}
	seal := coreMap(e["seal"])
	j := coreMap(in["journal"])
	if coreMap(j["closures"])["seal:"+coreRegKey(seal)] != nil {
		return "SEAL_SPENT", true
	}
	a["seal"] = seal
	return coreSeal(a, false)
}
func corePolicy1(k any) map[string]any { return map[string]any{"m": json.Number("1"), "pks": []any{k}} }

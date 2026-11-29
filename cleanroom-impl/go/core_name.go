package main

import (
	"encoding/hex"
	"encoding/json"
	"strconv"
	"strings"
)

func coreRoleKeyHash(key string) string {
	return coreAddr(map[string]any{"m": json.Number("1"), "pks": []any{key}})
}
func coreRoleHash(v any) string {
	if k, ok := v.(string); ok {
		return coreRoleKeyHash(k)
	}
	return coreStr(coreMap(v)["p"])
}
func coreOwnerKeys(v any) []string {
	switch x := v.(type) {
	case map[string]any:
		var all []string
		for _, k := range []string{"pk", "pks", "keys", "a", "b", "arbiter", "issuer", "grantee", "guardian", "disposer", "challenger"} {
			all = append(all, coreOwnerKeys(x[k])...)
		}
		return all
	case []any:
		var a []string
		for _, i := range x {
			a = append(a, coreOwnerKeys(i)...)
		}
		return a
	case string:
		if coreHex(x, 33) {
			return []string{x[2:]}
		}
	}
	return nil
}

// Policy pins reserve their hash even if their preimage has not been disclosed.
func coreDisjoint(val, owner, policies map[string]any, extra string) bool {
	roles := coreMap(val["link"])
	seenKeys := map[string]string{}
	seenPins := map[string]string{}
	addKey := func(k, role string) bool {
		if k == "" {
			return true
		}
		if old := seenKeys[k]; old != "" && old != role {
			return false
		}
		seenKeys[k] = role
		return true
	}
	for _, k := range coreOwnerKeys(owner) {
		if !addKey(k, "owner") {
			return false
		}
	}
	nostr := val["nostr"]
	k := coreStr(nostr)
	if k == "" {
		k = coreStr(coreMap(coreMap(nostr)["names"])["_"])
	}
	if !addKey(k, "nostr") || !addKey(extra, "entry") {
		return false
	}
	for _, role := range []string{"cred", "grant", "notary", "release"} {
		v := roles[role]
		if v == nil {
			continue
		}
		h := coreRoleHash(v)
		if old := seenPins[h]; old != "" && old != role {
			return false
		}
		seenPins[h] = role
		if !addKey(coreStr(v), role) {
			return false
		}
		for _, pk := range coreList(coreMap(policies[role])["pks"]) {
			if !addKey(coreStr(pk), role) {
				return false
			}
		}
	}
	for k, role := range seenKeys {
		if owner := seenPins[coreRoleKeyHash(k)]; owner != "" && owner != role {
			return false
		}
	}
	return true
}
func coreNameValue(u map[string]any, name string) (map[string]any, string) {
	raw, e := hex.DecodeString(coreStr(u["output_script_hex"]))
	if e != nil {
		return nil, "CHAIN_SCRIPT_UNSUPPORTED"
	}
	p, code := ledgerName(raw)
	if code != "" || p == nil || p["name"] != name || p["op"] != u["op"] {
		return nil, "CHAIN_SCRIPT_UNSUPPORTED"
	}
	s := coreStr(p["value"])
	if len(s) > 520 {
		return nil, "NAME_VALUE_INVALID"
	}
	val, code := wireParse([]byte(s))
	if code != "" {
		if code == "WIRE_DUPLICATE" {
			return nil, code
		}
		return nil, "NAME_VALUE_INVALID"
	}
	for k := range val {
		for _, r := range []string{"link", "m", "nostr"} {
			if k != r && strings.EqualFold(k, r) {
				return nil, "WIRE_DUPLICATE"
			}
		}
	}
	if !schemaValid("schemas/name-value.schema.json", val) {
		return nil, "NAME_VALUE_INVALID"
	}
	policy := coreMap(u["owner_policy"])
	spk, _, err := ledgerCompile(policy)
	if err != "" || hex.EncodeToString(spk) != p["trailing_script_pubkey"] {
		return nil, "CHAIN_SCRIPT_UNSUPPORTED"
	}
	if !coreDisjoint(val, policy, nil, "") {
		return nil, "NAME_VALUE_INVALID"
	}
	return val, ""
}
func coreNameAuth(u, prev map[string]any) bool {
	if prev == nil {
		return u["firstupdate_self_funded"] == true
	}
	pi := coreMap(u["prev_input"])
	if !coreEqual(pi["witness_policy"], prev["owner_policy"]) || !coreEqual(prev["owner_policy"], u["owner_policy"]) {
		return false
	}
	sigs := coreList(pi["sighash_bytes"])
	if len(sigs) == 0 {
		return false
	}
	for _, sig := range sigs {
		if coreInt(sig, 0) != 1 {
			return false
		}
	}
	return true
}
func coreSamePoint(a, b map[string]any) bool {
	return coreHex(a["txid"], 32) && a["txid"] == b["txid"] && coreInt(a["vout"], -1) >= 0 && coreInt(a["vout"], -1) == coreInt(b["vout"], -2)
}
func coreName(in map[string]any) (map[string]any, string) {
	if code := coreObserve(in); code != "" {
		return nil, code
	}
	c := coreMap(in["chain"])
	name := coreStr(in["name"])
	line := coreMap(coreMap(c["names"])[name])
	reg := coreMap(in["expected_registration"])
	historical := in["at_height"] != nil
	if historical && reg != nil {
		for _, v := range coreList(coreMap(c["name_registrations"])[name]) {
			p := coreMap(v)
			if coreSamePoint(reg, coreMap(p["registration"])) {
				line = p
				break
			}
		}
	}
	if line == nil {
		return nil, "NAME_NOT_FOUND"
	}
	lineageReg := coreMap(line["registration"])
	if reg != nil && !coreSamePoint(reg, lineageReg) {
		return nil, "NAME_OWNER_MISMATCH"
	}
	at := coreInt(in["at_height"], coreInt(c["tip_height"], -1))
	if line["history_truncated"] == true || coreInt(line["first_error_height"], at+1) <= at {
		return nil, "NAME_HISTORY_UNAVAILABLE"
	}
	us := coreList(line["updates"])
	maxN := coreInt(in["max_history_steps"], 4096)
	var updates []map[string]any
	for _, v := range us {
		u := coreMap(v)
		h := coreInt(u["confirmed_height"], -1)
		if h < 0 {
			return nil, "NAME_HISTORY_UNAVAILABLE"
		}
		if h <= at {
			updates = append(updates, u)
		}
	}
	if len(updates) == 0 || int64(len(updates)) > maxN || !coreSamePoint(updates[0], lineageReg) || updates[0]["op"] != "NAME_FIRSTUPDATE" {
		return nil, "NAME_HISTORY_UNAVAILABLE"
	}
	var prev, val map[string]any
	writer := false
	origin := ""
	role := coreStr(in["check_role"])
	recent := coreInt(in["recent_block_height"], -1)
	var states []map[string]any
	for i, u := range updates {
		h := coreInt(u["confirmed_height"], -1)
		if prev != nil && (u["op"] != "NAME_UPDATE" || !coreSamePoint(coreMap(u["prev_input"]), prev) || h < coreInt(prev["confirmed_height"], -1)) {
			return nil, "NAME_HISTORY_UNAVAILABLE"
		}
		v, code := coreNameValue(u, name)
		if code != "" {
			if code == "CHAIN_SCRIPT_UNSUPPORTED" && i < len(updates)-1 {
				code = "NAME_HISTORY_UNAVAILABLE"
			}
			return nil, code
		}
		writer = coreNameAuth(u, prev)
		if writer {
			uh := uint64(h)
			frame, code := coreTxFrame(u, &uh)
			if code != "" {
				return nil, code
			}
			a := coreStr(frame["action"])
			if a == "0x13" || a >= "0x15" && a <= "0x1f" {
				return nil, "ORIGIN_STATUS_INCOMPLETE"
			}
			if oid := coreStr(coreMap(v["link"])["origin"]); oid != "" {
				if origin != "" && origin != oid {
					return nil, "ORIGIN_UNVERIFIED"
				}
				origin = oid
			}
		}
		val = v
		prev = u
		states = append(states, v)
	}
	exp := int64(36000)
	if c["network"] == "regtest" {
		exp = 30
	}
	if at >= coreInt(prev["confirmed_height"], -1)+exp || !historical && line["expired"] == true {
		return nil, "NAME_EXPIRED"
	}
	ep := coreMap(in["expected_owner_policy"])
	if ep != nil {
		if _, _, e := ledgerCompile(ep); e != "" {
			return nil, "CHAIN_SCRIPT_UNSUPPORTED"
		}
		if !coreEqual(ep, prev["owner_policy"]) {
			return nil, "NAME_OWNER_MISMATCH"
		}
	}
	if in["require_writer"] != false && !writer {
		return nil, "NAME_WRITER_UNVERIFIED"
	}
	if role != "" {
		roleVal := coreMap(val["link"])[role]
		if roleVal == nil {
			return nil, "NAME_ROLE_CHANGED"
		}
		if recent >= 0 {
			for i, u := range updates {
				if i+1 < len(updates) && coreInt(updates[i+1]["confirmed_height"], -1) <= recent {
					continue
				}
				if !coreEqual(u["owner_policy"], prev["owner_policy"]) {
					return nil, "NAME_OWNER_MISMATCH"
				}
				if coreRoleHash(coreMap(states[i]["link"])[role]) != coreRoleHash(roleVal) {
					return nil, "NAME_ROLE_CHANGED"
				}
			}
		}
		presented := coreMap(in["presented_role_policy"])
		if (presented != nil || coreMap(roleVal) != nil) && (presented == nil || !schemaValid("schemas/common.schema.json#/$defs/ThresholdPolicy", presented) || coreAddr(presented) != coreRoleHash(roleVal)) {
			return nil, "WIRE_SIGNATURE"
		}
		if presented != nil && !coreDisjoint(val, coreMap(prev["owner_policy"]), map[string]any{role: presented}, "") {
			return nil, "NAME_VALUE_INVALID"
		}
	}
	if !historical && role != "" {
		for _, v := range coreList(line["mempool_updates"]) {
			u := coreMap(v)
			if u["unparseable"] == true {
				return nil, "NAME_HISTORY_UNAVAILABLE"
			}
			pv := coreMap(u["prev_input"])
			if !coreSamePoint(pv, prev) {
				continue
			}
			value, code := coreNameValue(u, name)
			if code != "" {
				return nil, code
			}
			if coreNameAuth(u, prev) && coreRoleHash(coreMap(val["link"])[role]) != coreRoleHash(coreMap(value["link"])[role]) {
				return nil, "NAME_ROLE_CHANGED"
			}
		}
	}
	if in["check_manifest"] == true {
		_, code := coreManifest(in, val, name, lineageReg, coreMap(prev["owner_policy"]))
		if code != "" {
			return nil, code
		}
	}
	return val, ""
}
func coreManifest(in, val map[string]any, name string, reg, owner map[string]any) (map[string]any, string) {
	c := coreMap(in["chain"])
	pin := coreMap(val["m"])
	h := coreStr(pin["h"])
	if h == "" {
		return nil, "MANIFEST_UNAVAILABLE"
	}
	m := coreMap(coreMap(in["manifests"])[h])
	if m == nil {
		m = coreMap(coreMap(c["manifests"])[h])
	}
	if m == nil {
		return nil, "MANIFEST_UNAVAILABLE"
	}
	if coreAddr(m) != h || !coreEqual(m["seq"], pin["s"]) || m["owner"] != name || m["network"] != c["network"] || !schemaValid("schemas/manifest.schema.json", m) {
		return nil, "MANIFEST_MISMATCH"
	}
	if !coreDisjoint(val, owner, coreMap(m["role_policies"]), "") {
		return nil, "NAME_VALUE_INVALID"
	}
	for role, v := range coreMap(m["role_policies"]) {
		if coreAddr(v) != coreRoleHash(coreMap(val["link"])[role]) {
			return nil, "MANIFEST_MISMATCH"
		}
	}
	regKey := coreStr(reg["txid"]) + ":" + strconv.FormatInt(coreInt(reg["vout"], -1), 10)
	for _, v := range coreList(coreMap(in["journal"])["manifest_heads"]) {
		prior := coreMap(v)
		if prior["name"] != name || prior["reg_key"] != regKey {
			continue
		}
		s := coreInt(prior["seq"], 0)
		seq := coreInt(m["seq"], -1)
		if s > seq || s == seq && prior["sha256"] != h {
			return nil, "MANIFEST_ROLLBACK"
		}
		for k, v := range coreMap(m["sets"]) {
			set := coreMap(v)
			p := coreMap(coreMap(prior["sets"])[k])
			n := coreInt(set["seq"], 0)
			old := coreInt(p["seq"], 0)
			if n < old || p != nil && n == old && set["sha256"] != p["sha256"] || n <= coreInt(coreMap(prior["removed_sets"])[k], -1) {
				return nil, "MANIFEST_ROLLBACK"
			}
		}
	}
	return m, ""
}

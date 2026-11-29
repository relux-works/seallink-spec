package main

import (
	"encoding/hex"
	"strconv"
)

func coreObject(in, doc map[string]any, typ string) string {
	if code := wireCheck(doc, in, typ); code != "" {
		return code
	}
	if code := coreObserve(in); code != "" {
		return code
	}
	ch := coreMap(in["chain"])
	p := wirePayload(doc)
	if p["network"] != ch["network"] || p["genesis"] != nil && p["genesis"] != ch["genesis"] {
		return "CHAIN_MISMATCH"
	}
	return ""
}
func coreOut(c, seal map[string]any) map[string]any {
	tx := coreMap(coreMap(c["txs"])[coreStr(seal["txid"])])
	return coreMap(coreMap(tx["outputs"])[strconv.FormatInt(coreInt(seal["vout"], -1), 10)])
}
func coreOrigin(in map[string]any) (string, bool) {
	b := coreMap(in["origin_bundle"])
	env := coreMap(b["origin"])
	if env == nil {
		return "ORIGIN_UNVERIFIED", true
	}
	p := wirePayload(env)
	oid := coreAddr(p)
	ancestors, _ := in["__origin_ancestors"].(map[string]bool)
	if ancestors[oid] {
		return "", false
	}
	next := map[string]bool{oid: true}
	for k, v := range ancestors {
		next[k] = v
	}
	in = coreCopy(in)
	in["__origin_ancestors"] = next
	if code := coreObject(in, env, "seallink-origin/1"); code != "" {
		return code, true
	}
	claim := coreMap(p["claims"])
	pin := coreMap(p["issuer"])
	trusted := false
	for _, v := range coreList(in["trusted_origin_issuer_pins"]) {
		c := coreMap(v)
		if corePin(c) && c["name"] == pin["name"] && coreEqual(c["registration"], pin["registration"]) && coreEqual(c["owner_policy"], pin["owner_policy"]) {
			trusted = true
			break
		}
	}
	if !trusted {
		return "ORIGIN_UNVERIFIED", true
	}
	c := coreMap(in["chain"])
	txs := coreMap(c["txs"])
	anchor := coreMap(txs[coreStr(b["origin_anchor_txid"])])
	ah := coreInt(anchor["confirmed_height"], -1)
	at := coreInt(in["at_height"], coreInt(c["tip_height"], -1))
	frame, code := coreTxFrame(anchor, nil)
	if code != "" || ah < 0 || ah > at || frame["action"] != "0x09" || frame["commitment"] != coreAddr(env) {
		return "ORIGIN_UNVERIFIED", true
	}
	floor := max(coreInt(in["operator_min_depth"], 1), coreInt(in["required_depth"], 1))
	if d, _ := coreTxDepth(c, anchor); d < floor {
		return "CHAIN_DEPTH_INSUFFICIENT", true
	}
	if v, ok := coreIssuer(in, env, pin, "cred", uint64(ah)); !ok || v != "ADMIT" {
		switch v {
		case "NAME_NOT_FOUND", "NAME_OWNER_MISMATCH", "NAME_ROLE_CHANGED":
			return "ORIGIN_UNVERIFIED", true
		}
		return v, ok
	}
	for _, field := range []string{"binding_seal", "status_seal"} {
		seal := coreMap(p[field])
		out := coreOut(c, seal)
		t := coreMap(txs[coreStr(seal["txid"])])
		height := coreInt(t["confirmed_height"], -1)
		spk, _, code := ledgerCompile(coreMap(seal["script_policy"]))
		if code != "" || height < 0 || height > at || out["script_pubkey_hex"] != hex.EncodeToString(spk) {
			return "ORIGIN_STATUS_INCOMPLETE", true
		}
	}
	historical := in["historical_existence_only"] == true
	binding := coreMap(b["name_binding"])
	if binding != nil || !historical {
		if binding == nil {
			return "ORIGIN_BINDING_INVALID", true
		}
		if code := coreObject(in, binding, "seallink-name-binding/1"); code != "" {
			return code, true
		}
		btx := coreMap(txs[coreStr(b["name_binding_txid"])])
		bh := coreInt(btx["confirmed_height"], -1)
		bf, code := coreTxFrame(btx, nil)
		if code != "" || bf["action"] != "0x0c" || bf["commitment"] != coreAddr(binding) || binding["origin_id"] != oid || binding["name"] != claim["intended_name"] || binding["binding_mode"] != "initial" || !coreEqual(binding["owner_policy"], claim["intended_owner_policy"]) || coreInt(binding["seq"], -1) != 1 {
			return "ORIGIN_BINDING_INVALID", true
		}
		reg := coreMap(binding["registration"])
		name := coreStr(binding["name"])
		line := coreMap(coreMap(c["names"])[name])
		if !coreSamePoint(reg, coreMap(line["registration"])) {
			for _, v := range coreList(coreMap(c["name_registrations"])[name]) {
				l := coreMap(v)
				if coreSamePoint(reg, coreMap(l["registration"])) {
					line = l
					break
				}
			}
		}
		us := coreList(line["updates"])
		if len(us) == 0 || !coreSamePoint(reg, coreMap(line["registration"])) || !coreSamePoint(reg, coreMap(us[0])) {
			return "ORIGIN_BINDING_INVALID", true
		}
		first := coreMap(us[0])
		fh := coreInt(first["confirmed_height"], -1)
		val, code := coreNameValue(first, name)
		if code != "" || fh <= ah || fh > bh || bh > at || first["op"] != "NAME_FIRSTUPDATE" || !coreEqual(first["owner_policy"], binding["owner_policy"]) || coreMap(val["link"])["origin"] != oid {
			return "ORIGIN_BINDING_INVALID", true
		}
		if d, _ := coreTxDepth(c, btx); d < floor {
			return "CHAIN_DEPTH_INSUFFICIENT", true
		}
		prev := coreMap(p["binding_seal"])
		spent := false
		for _, v := range coreList(btx["inputs"]) {
			u := coreMap(v)
			if u["prev_txid"] == prev["txid"] && coreEqual(u["prev_vout"], prev["vout"]) {
				spent = true
				break
			}
		}
		if !spent {
			return "ORIGIN_BINDING_INVALID", true
		}
	}
	for _, rec := range []struct{ k, t string }{{"capacity_record", "capacity"}, {"end_record", "end"}} {
		if e := coreMap(b[rec.k]); e != nil {
			if code := coreObject(in, e, "seallink-"+rec.t+"/1"); code != "" {
				return code, true
			}
		}
	}
	if card, ok := b["card"]; ok {
		obj := coreMap(card)
		if obj == nil || obj["kind"] != p["origin_class"] {
			return "ORIGIN_UNVERIFIED", true
		}
	}
	if claim["majority_commitment"] != nil && !historical {
		salt, e := hex.DecodeString(coreStr(b["majority_salt_hex"]))
		if b["opened_majority_unix"] == nil || len(salt) == 0 {
			return "ORIGIN_STATUS_INCOMPLETE", true
		}
		if e != nil || len(salt) != 32 || hex.EncodeToString(wireTag("seallink-clause/1", salt, wireJCS(map[string]any{"majority_unix": b["opened_majority_unix"]}))) != claim["majority_commitment"] {
			return "ORIGIN_UNVERIFIED", true
		}
		if c["tip_median_time_past"] == nil {
			return "GUARDIAN_TIME_BOUNDARY", true
		}
	}
	if !historical {
		if code, ok := coreSpine(in, b, p, oid, at, floor); !ok || code != "" {
			return code, ok
		}
	}
	if !historical {
		if code, ok := coreRecovery(in, b, p, at); !ok || code != "" {
			return code, ok
		}
		if code, ok := coreHandover(in, b, p, at); !ok || code != "" {
			return code, ok
		}
		if code, ok := coreConsent(in, b, p, at); !ok || code != "" {
			return code, ok
		}
	}
	return coreInitialState(in, b, p, at)
}

func coreStatement(in, env map[string]any) (string, bool) {
	if code := coreObject(in, env, "seallink-statement/1"); code != "" {
		return code, true
	}
	p := wirePayload(env)
	ch := coreMap(in["chain"])
	now := coreInt(ch["now"], -1)
	if now < coreInt(p["not_before"], 0) || now >= coreInt(p["not_after"], 0) {
		return "INVOKE_TIME_INVALID", true
	}
	pin := coreMap(p["issuer"])
	a := corePinInputs(in, pin)
	val, code := coreName(a)
	if code != "" {
		return code, true
	}
	if v, ok := coreOriginGate(a, val, env["guardian_approvals"] == nil); !ok || v != "ADMIT" {
		return v, ok
	}
	if env["guardian_approvals"] != nil {
		return "", false
	}
	kind := coreStr(p["statement_kind"])
	sg := coreMap(env["signatures"])
	policy := coreMap(sg["policy"])
	device := coreMap(in["device_proof"])
	if device != nil {
		if in["is_foreign_service"] == true || !(kind == "config-section" || kind == "transport-binding" || kind == "identity-link" || kind == "profile-section") {
			return "DEVICE_UNAUTHORIZED", true
		}
		e := coreMap(device["entry"])
		cap := coreInt(e["ceiling"], -1)
		if cap < 1 || kind == "config-section" && (cap != 2 || e["presence"] == "none") {
			return "DEVICE_UNAUTHORIZED", true
		}
		keys := coreList(policy["pks"])
		if len(keys) != 1 || keys[0] != e["key"] || policy["alg"] != e["alg"] || policy["rp_id"] != e["rp_id"] {
			return "DEVICE_UNAUTHORIZED", true
		}
		verifySignature := func() string {
			return cryptoVerifySet(coreTag(p), sg, coreStr(e["presence"]), stringList(in["allowed_fido2_origins"]))
		}
		if v, ok := coreSetChecked(a, device, "devices", coreStr(pin["name"]), pin, coreMap(in["owner_manifest"]), verifySignature); !ok || v != "ADMIT" {
			return v, ok
		}
	} else {
		if alg := coreStr(policy["alg"]); alg != "" && alg != "bip340" {
			return "DEVICE_UNAUTHORIZED", true
		}
		if kind == "migration-fence" {
			return "", false
		}
		a["presented_role_policy"] = policy
		a["check_role"] = "grant"
		if _, e := coreName(a); e != "" {
			return e, true
		}
		if in["expected_policy"] != nil && !coreEqual(in["expected_policy"], policy) {
			return "WIRE_SIGNATURE", true
		}
		if e := coreBreak(in, pin, policy, "grant", uint64(coreInt(ch["tip_height"], 0))); e != "" {
			return e, true
		}
		if e := cryptoVerifySet(coreTag(p), sg, "", nil); e != "" {
			return e, true
		}
	}
	if kind == "profile-section" && coreMap(p["subject"])["visibility"] == "private" && (in["private_body_hex"] != nil || in["private_body_salt_hex"] != nil) {
		raw, e := hex.DecodeString(coreStr(in["private_body_hex"]))
		s, se := hex.DecodeString(coreStr(in["private_body_salt_hex"]))
		if e != nil || se != nil || len(s) != 32 || in["private_body_hex"] == nil || hex.EncodeToString(wireTag("seallink-clause/1", s, raw)) != p["body_sha256"] {
			return "MANIFEST_MISMATCH", true
		}
	}
	if p["seal"] != nil {
		a["seal"] = p["seal"]
		return coreSeal(a, false)
	}
	return "ADMIT", true
}

func coreVerdict(in map[string]any) (string, bool) {
	e := coreMap(in["verdict"])
	contract := coreMap(in["contract"])
	if code := coreObject(in, e, "seallink-verdict/1"); code != "" {
		return code, true
	}
	if code := coreObject(in, contract, "seallink-contract/1"); code != "" {
		return code, true
	}
	p := wirePayload(e)
	m := coreMap(contract["moderation"])
	if coreAddr(contract) != p["contract_id"] || m == nil || p["rules_sha256"] != m["rules_sha256"] {
		return "CONTRACT_TERMS_MISMATCH", true
	}
	ord := coreInt(p["ordinal"], -1)
	if ord > 1 {
		prev := coreMap(in["prev_verdict"])
		v := wirePayload(prev)
		if prev == nil || coreInt(v["ordinal"], -1) != ord-1 || p["prev_verdict_id"] != coreAddr(v) || v["contract_id"] != p["contract_id"] || v["grant_id"] != p["grant_id"] {
			return "CONTRACT_TERMS_MISMATCH", true
		}
		if code := coreObject(in, prev, "seallink-verdict/1"); code != "" {
			return code, true
		}
		sig := coreMap(prev["signatures"])
		if !coreEqual(sig["policy"], corePolicy1(m["moderator_key"])) || cryptoVerifySet(coreTag(v), sig, "", nil) != "" {
			return "WIRE_SIGNATURE", true
		}
	} else if p["prev_verdict_id"] != nil {
		return "CONTRACT_TERMS_MISMATCH", true
	}
	sig := coreMap(e["signatures"])
	if !coreEqual(sig["policy"], corePolicy1(m["moderator_key"])) {
		return "WIRE_SIGNATURE", true
	}
	if code := cryptoVerifySet(coreTag(p), sig, "", nil); code != "" {
		return code, true
	}
	if id := in["anchor_txid"]; id != nil {
		c := coreMap(in["chain"])
		tx := coreMap(coreMap(c["txs"])[coreStr(id)])
		f, code := coreTxFrame(tx, nil)
		if code != "" || f["action"] != "0x03" || f["commitment"] != hex.EncodeToString(coreTag(p)) {
			return "CHAIN_FRAME_INVALID", true
		}
		d, ok := coreTxDepth(c, tx)
		if d < 1 {
			return "CHAIN_FRAME_INVALID", true
		}
		if !ok {
			return "", false
		}
	}
	return "ADMIT", true
}
func runCoreObjects(runner string, in map[string]any) (string, bool) {
	switch runner {
	case "historical_rereg":
		return coreHistoricalRereg(in)
	case "origin_status":
		return coreOrigin(in)
	case "issuer_role":
		return coreIssuer(in, coreMap(in["envelope"]), coreMap(in["issuer_pin"]), coreStr(in["role"]), uint64(coreInt(in["anchor_height"], 0)))
	case "statement":
		return coreStatement(in, coreMap(in["statement"]))
	case "verdict":
		return coreVerdict(in)
	case "set_entry":
		return coreSet(in, coreMap(in["entry_proof"]), coreStr(in["set_kind"]), coreStr(in["owner_name"]), nil, coreMap(in["owner_manifest"]))
	case "member_entry_proof":
		return coreSet(in, coreMap(in["member_proof"]), "members", coreStr(in["operator_name"]), nil, coreMap(in["operator_manifest"]))
	case "cert_entry_proof":
		proof := coreMap(in["cert_proof"])
		return coreSet(in, proof, "certs", coreStr(coreMap(proof["head"])["owner"]), nil, coreMap(in["owner_manifest"]))
	}
	return "", false
}

// Verify the status chain only to the evaluation height. A closure needs a
// confirmed active-chain anchor, the exact predecessor seal and issuer policy.
func coreSpine(in, b, origin map[string]any, oid string, at, floor int64) (string, bool) {
	c := coreMap(in["chain"])
	txs := coreMap(c["txs"])
	seal := coreMap(origin["status_seal"])
	seen := map[string]bool{}
	for i := 0; i <= 256; i++ {
		key := coreRegKey(seal)
		if seen[key] {
			return "ORIGIN_STATUS_INCOMPLETE", true
		}
		seen[key] = true
		out := coreOut(c, seal)
		if out == nil {
			return "ORIGIN_STATUS_INCOMPLETE", true
		}
		sid := coreStr(out["spent_by_txid"])
		if sid == "" {
			if out["absent_from_utxo"] == true {
				return "ORIGIN_STATUS_INCOMPLETE", true
			}
			break
		}
		spend := coreMap(txs[sid])
		if spend == nil {
			return "ORIGIN_STATUS_INCOMPLETE", true
		}
		h := coreInt(spend["confirmed_height"], -1)
		if h > at {
			break
		}
		dep, active := coreTxDepth(c, spend)
		frame, code := coreTxFrame(spend, nil)
		if code != "" || frame["action"] != "0x09" {
			return "ORIGIN_STATUS_INCOMPLETE", true
		}
		var env map[string]any
		for _, rec := range []string{"end_record", "capacity_record"} {
			e := coreMap(b[rec])
			if e != nil && coreAddr(e) == frame["commitment"] {
				env = e
				break
			}
		}
		if env == nil || dep == 0 {
			return "ORIGIN_STATUS_INCOMPLETE", true
		}
		record := wirePayload(env)
		authority := coreMap(origin["issuer"])
		if a := coreMap(origin["capacity_authority"]); a != nil {
			authority = a
		}
		end := record["type"] == "seallink-end/1"
		if end {
			if a := coreMap(origin["end_authority"]); a != nil {
				authority = a
			}
		}
		issued := coreMap(record["issuer"])
		for _, k := range []string{"name", "registration", "owner_policy"} {
			if !coreEqual(authority[k], issued[k]) {
				return "ORIGIN_STATUS_INCOMPLETE", true
			}
		}
		if record["origin_id"] != oid || !coreSamePoint(coreMap(record["status_prev_outpoint"]), seal) {
			return "ORIGIN_STATUS_INCOMPLETE", true
		}
		links := 0
		for _, v := range coreList(spend["inputs"]) {
			p := coreMap(v)
			if p["prev_txid"] == seal["txid"] && coreEqual(p["prev_vout"], seal["vout"]) {
				links++
			}
		}
		if links != 1 {
			return "ORIGIN_STATUS_INCOMPLETE", true
		}
		if dep < floor {
			return "CHAIN_DEPTH_INSUFFICIENT", true
		}
		if v, ok := coreIssuer(in, env, issued, "cred", uint64(h)); !ok || v != "ADMIT" {
			return v, ok
		}
		if end {
			if !active {
				return "", false
			}
			return "SUBJECT_ENDED", true
		}
		seal = map[string]any{"txid": sid, "vout": record["next_status_vout"], "script_policy": record["next_status_policy"]}
		spk, _, code := ledgerCompile(coreMap(seal["script_policy"]))
		if code != "" || coreOut(c, seal)["script_pubkey_hex"] != hex.EncodeToString(spk) {
			return "ORIGIN_STATUS_INCOMPLETE", true
		}
		if i == 256 {
			return "ORIGIN_STATUS_INCOMPLETE", true
		}
	}
	if t := coreInt(b["opened_majority_unix"], -1); t >= 0 {
		interval := coreList(c["credible_utc_interval"])
		if len(interval) != 2 {
			return "GUARDIAN_TIME_BOUNDARY", true
		}
		low := coreInt(interval[0], -1)
		high := coreInt(interval[1], -1)
		mtp := coreInt(c["tip_median_time_past"], -1)
		if low < 0 || high < low || mtp < 0 || (low < t && (high >= t || mtp >= t)) {
			return "GUARDIAN_TIME_BOUNDARY", true
		}
	}
	return "", true
}

func coreHistoricalRereg(in map[string]any) (string, bool) {
	for _, holder := range []string{"new", "old"} {
		a := coreCopy(in)
		a["expected_registration"] = in[holder+"_registration"]
		a["expected_owner_policy"] = in[holder+"_owner_policy"]
		_, code := coreName(a)
		if holder == "new" && code != "" || holder == "old" && code != "NAME_OWNER_MISMATCH" {
			return "ASSERTION_FAILED", true
		}
	}
	for _, era := range []string{"old", "post_expiry"} {
		a := coreCopy(in)
		a["credential"] = in[era+"_credential"]
		a["anchor_txid"] = in[era+"_anchor_txid"]
		v, ok := logRunner("credential", a)
		if !ok {
			return "", false
		}
		if era == "old" && v != "ADMIT" || era == "post_expiry" && v != "NAME_EXPIRED" {
			return "ASSERTION_FAILED", true
		}
	}
	return "ADMIT", true
}

package main

import (
	"bytes"
	"encoding/hex"
	"fmt"
	"reflect"
	"strconv"
	"strings"
)

// grantContract runs presentation and seal checks before any machine terms can authorize an effect.
func grantContract(in, root, b, contract obj) (string, bool) {
	i := shallow(in)
	i["contract"] = contract
	i["assents"] = b["contract_assents"]
	i["contract_anchor_txid"] = b["contract_anchor_txid"]
	i["origin_bundle"] = b["origin_bundle"]
	i["origin_bundles_by_oid"] = b["origin_bundles_by_oid"]
	if code, ok := contractRunner("contract_assents", i); !ok || code != "ADMIT" {
		return code, ok
	}
	chain := object(in["chain"])
	tip, now := num(chain["tip_height"]), num(chain["now"])
	contracts := []obj{contract}
	if id := contract["framework_id"]; id != nil {
		fw := object(b["framework_contract"])
		if fw == nil {
			return "CONTRACT_NOT_PRESENTED", true
		}
		if digest(wireJCS(fw)) != id {
			return "CONTRACT_ID_MISMATCH", true
		}
		if fw["framework_id"] != nil {
			return "CONTRACT_TERMS_MISMATCH", true
		}
		if object(object(in["journal"])["closures"])["contract:"+str(id)] != nil {
			return "SEAL_SPENT", true
		}
		contracts = append(contracts, fw)
	}
	for _, c := range contracts {
		seal := object(c["seal"])
		out := contractOutput(in, seal)
		if seal == nil || !contractMatchesScript(out, object(seal["script_policy"])) {
			return "CONTRACT_SEAL_MISSING", true
		}
		i["seal"] = seal
		if code, ok := coreSeal(i, false); !ok || code != "ADMIT" {
			return code, ok
		}
		w := object(c["window"])
		if tip < num(w["not_before_height"]) || w["not_after_height"] != nil && tip >= num(w["not_after_height"]) || w["not_after_unix"] != nil && now >= num(w["not_after_unix"]) {
			return "GRANT_WINDOW_CLOSED", true
		}
		if num(root["not_before_height"]) < num(w["not_before_height"]) || w["not_after_height"] != nil && num(root["not_after_height"]) > num(w["not_after_height"]) {
			return "CONTRACT_TERMS_MISMATCH", true
		}
	}
	vals := list(contract["clause_commitments"])
	for _, idx := range list(contract["machine_clause_indices"]) {
		n := num(idx)
		d := object(object(b["disclosed_clauses"])[fmt.Sprint(idx)])
		if d == nil || n >= uint64(len(vals)) || hex.EncodeToString(wireTag("seallink-clause/1", decodeHex(d["salt_hex"]), wireJCS(d["clause"]))) != vals[n] {
			return "CONTRACT_TERMS_MISMATCH", true
		}
	}
	p := payload(object(in["invocation"]))
	args := object(p["arguments"])
	if p["action"] == "agent/session" && args["op"] == "start" && (contract["config_sha256"] == nil || contract["config_sha256"] != args["config_sha256"] || args["config_sha256"] != object(in["executor_cfg"])["runtime_config_sha256"]) {
		return "CONTRACT_CONFIG_MISMATCH", true
	}
	return "", false // Scope comparison against disclosed clauses and all framework participants is required.
}

func namedRecipient(in, env, g, b obj) (string, bool) {
	rec := object(g["recipient"])
	pr := object(b["recipient_auth_proof"])
	entry := object(pr["entry"])
	m := object(b["recipient_manifest"])
	if m == nil {
		return "MANIFEST_UNAVAILABLE", true
	}
	if pr == nil {
		return "AUTH_KEY_UNPINNED", true
	}
	if c, ok := coreSet(in, pr, "auth", str(rec["name"]), rec, m); !ok || c != "ADMIT" {
		return c, ok
	}
	expected := obj{"m": jNumber(1), "pks": []any{entry["key"]}}
	if alg := entry["alg"]; alg != nil && alg != "bip340" {
		expected["alg"] = alg
	}
	if rp := entry["rp_id"]; rp != nil {
		expected["rp_id"] = rp
	}
	signatures := object(env["signatures"])
	if !reflect.DeepEqual(expected, signatures["policy"]) || !presentAtLeast(entry["presence"], rec["min_presence"]) {
		return "WIRE_SIGNATURE", true
	}
	p := payload(env)
	if code := cryptoVerifySet(tagged(str(p["type"]), wireJCS(p)), signatures, str(entry["presence"]), stringList(in["allowed_fido2_origins"])); code != "" {
		return code, true
	}
	if code, found := stateCached(object(in["journal"]), digest(wireJCS(p)), str(p["nonce"])); found {
		return code, true
	}
	return "", true
}
func mailAuthority(in, g, p, b, value obj) string {
	t := strings.Split(str(p["target"]), ":")
	issuer := object(g["issuer"])
	if len(t) != 3 || t[0] != "mailbox" || t[1] != issuer["name"] {
		return "GRANT_TARGET_UNAUTHORIZED"
	}
	cfg := object(in["executor_cfg"])
	ref := object(g["executor_ref"])
	i := shallow(in)
	i["manifests"] = b["manifests"]
	if ref != nil && (ref["provider_of"] != issuer["name"] || ref["service_type"] != "mail" || ref["label"] != t[2]) {
		return "GRANT_TARGET_UNAUTHORIZED"
	}
	manifest, c := coreManifest(i, value, t[1], object(issuer["registration"]), object(issuer["owner_policy"]))
	if c != "" {
		return c
	}
	var provider obj
	for _, v := range list(manifest["providers"]) {
		pair := object(v)
		if pair["service_type"] == "mail" && pair["label"] == t[2] {
			provider = object(pair["provider"])
			break
		}
	}
	if provider == nil || !reflect.DeepEqual(provider, cfg["pin"]) {
		return "SERVICE_PROVIDER_UNBOUND"
	}
	pinIn := corePinInputs(i, provider)
	val, c := coreName(pinIn)
	if c != "" {
		return c
	}
	m, c := coreManifest(i, val, str(provider["name"]), object(provider["registration"]), object(provider["owner_policy"]))
	if c != "" {
		return c
	}
	service := object(m["service"])
	if provider["name"] != cfg["name"] || service["receipt_key"] != cfg["key"] {
		return "GRANT_EXECUTOR_MISMATCH"
	}
	if service["service_type"] != "mail" || !optPresent(list(service["actions"]), p["action"]) {
		return "INVOKE_ACTION_DENIED"
	}
	return ""
}
func reserveAmount(action string, args, q obj) (uint64, bool) {
	var fields []string
	switch q["kind"] {
	case "seallink/count":
		if action == "agent/session" && q["unit"] == "starts" && (args["op"] == "halt" || args["op"] == "checkpoint") {
			return 0, true
		}
		return 1, true
	case "seallink/bytes":
		fields = []string{"size_bytes", "max_output_bytes", "max_bytes"}
	case "seallink/duration":
		fields = []string{"max_duration_sec", "max_wall_sec"}
	case "seallink/coins":
		return constraintUint(args["amount"])
	case "seallink/tokens":
		return constraintUint(args["max_tokens"])
	case "seallink/cost":
		return constraintUint(args["max_cost"])
	default:
		return 0, false
	}
	for _, k := range fields {
		if v, ok := args[k]; ok {
			return constraintUint(v)
		}
	}
	return 1, true
}
func reserveDirect(in, p, g, capability obj, now uint64) string {
	j := object(in["journal"])
	id := digest(wireJCS(g))
	inv := digest(wireJCS(p))
	args := object(p["arguments"])
	spec := schemaAction(str(p["action"]))
	quotas := list(capability["quotas"])
	for _, v := range list(spec["required_quotas"]) {
		q := object(v)
		resource := q["resource"]
		if resource == "{target}" {
			resource = p["target"]
		}
		ok := false
		for _, v := range quotas {
			t := object(v)
			if t["kind"] == q["kind"] && t["resource"] == resource && t["unit"] == q["unit"] {
				ok = true
			}
		}
		if !ok {
			return "QUOTA_EXCEEDED"
		}
	}
	balances, ok := stateBalances(j)
	if !ok {
		return "JOURNAL_LOST"
	}
	lines := []any{}
	tip := num(object(in["chain"])["tip_height"])
	for _, v := range quotas {
		q := object(v)
		n, ok := reserveAmount(str(p["action"]), args, q)
		if !ok {
			return "QUOTA_EXCEEDED"
		}
		maxValue, ok := constraintUint(q["max"])
		if !ok {
			return "QUOTA_EXCEEDED"
		}
		bucket := "term"
		win := str(q["window"])
		if win != "term" {
			parts := strings.Split(win, ":")
			if len(parts) != 2 {
				return "QUOTA_EXCEEDED"
			}
			span, e := strconv.ParseUint(parts[1], 10, 64)
			if e != nil || span == 0 {
				return "QUOTA_EXCEEDED"
			}
			switch parts[0] {
			case "seconds":
				bucket = fmt.Sprintf("sec:%d", now/span*span)
				for _, evt := range list(j["entries"]) {
					event := object(evt)
					body := object(event["body"])
					for _, line := range list(body["reservations"]) {
						l := object(line)
						if l["grant_id"] == id && stateQKey(l) == stateQKey(q) && num(body["recorded_at"]) > now {
							return "QUOTA_CLOCK_REGRESSION"
						}
					}
				}
			case "blocks":
				from := num(g["not_before_height"])
				if tip < from {
					return "GRANT_WINDOW_CLOSED"
				}
				bucket = fmt.Sprintf("blk:%d", from+(tip-from)/span*span)
			default:
				return "QUOTA_EXCEEDED"
			}
		}
		used := balances[stateAccount{"own:" + id, stateQKey(q), bucket}]
		if used > maxValue || n > maxValue-used {
			return "QUOTA_EXCEEDED"
		}
		lines = append(lines, obj{"account": "own", "grant_id": id, "quota_kind": q["kind"], "resource": q["resource"], "unit": q["unit"], "window": q["window"], "bucket_id": bucket, "amount": strconv.FormatUint(n, 10)})
	}
	body := obj{"invocation_id": inv, "grant_id": id, "action": p["action"], "nonce": p["nonce"], "expires_at": p["exp"], "recorded_at": jNumber(now), "reservations": lines}
	if object(g["revocation"])["kind"] == "single_use" {
		body["single_use"] = true
		body["use_txid"] = in["use_txid"]
	}
	return appendJournal(in, j, "reservation", body)
}

// Finish a single root mail grant only after its complete anchored issuance checks.
func finishRoot(in, g, p, env, b, value obj) (string, bool) {
	cfg := object(in["executor_cfg"])
	c := object(in["chain"])
	ref := object(g["executor_ref"])
	if ref != nil {
		if g["delegate"] != nil || object(g["revocation"])["kind"] == "single_use" {
			return "GRANT_EXECUTOR_REF_FORBIDDEN", true
		}
		for _, v := range list(g["capabilities"]) {
			cap := object(v)
			a := schemaAction(str(cap["action"]))
			if len(list(cap["quotas"])) != 0 || a["external_mutation"] == true || a["allows_executor_ref"] != true {
				return "GRANT_EXECUTOR_REF_FORBIDDEN", true
			}
		}
	} else if !reflect.DeepEqual(g["executor"], p["executor"]) {
		return "GRANT_EXECUTOR_MISMATCH", true
	}
	if object(g["recipient"])["mode"] == "name" {
		if code, ok := namedRecipient(in, env, g, b); !ok || code != "" {
			return code, ok
		}
	}
	action := str(p["action"])
	var caps []obj
	for _, v := range list(g["capabilities"]) {
		cap := object(v)
		if cap["action"] == action {
			caps = append(caps, cap)
		}
	}
	a := schemaAction(action)
	if a == nil || !optPresent(list(cfg["actions"]), action) || len(caps) == 0 {
		return "INVOKE_ACTION_DENIED", true
	}
	if g["terms_text"] != nil && a["mechanical"] == true {
		return "GRANT_TEXT_FORBIDDEN", true
	}
	if !strings.HasPrefix(action, "mail/") {
		return "", false
	}
	if code := mailAuthority(in, g, p, b, value); code != "" {
		return code, true
	}
	args := object(p["arguments"])
	meta := object(in["actual_message_meta"])
	var matching []obj
	for _, cap := range caps {
		if cap["target"] != p["target"] {
			continue
		}
		ok := true
		for k, v := range object(cap["where"]) {
			if !predicateMatch(object(v), args[k]) {
				ok = false
			}
			if action == "mail/read" && (k == "folder" || k == "sender_domain" || k == "max_bytes") {
				field := k
				if k == "max_bytes" {
					field = "size_bytes"
				}
				if !predicateMatch(object(v), meta[field]) {
					ok = false
				}
			}
		}
		if ok {
			matching = append(matching, cap)
		}
	}
	if len(matching) == 0 {
		return "INVOKE_CONSTRAINT_FAILED", true
	}
	if len(matching) > 1 {
		return "", false
	}
	ri := shallow(in)
	ri["rebracket"] = true
	if code := coreObserve(ri); code != "" {
		return code, true
	}
	now := num(c["now"])
	if t, ok := uintVal(object(c["rebracket_tip"])["now"]); ok {
		now = t
	}
	if now < num(p["iat"]) || now >= num(p["exp"]) {
		return "INVOKE_TIME_INVALID", true
	}
	if g["not_after_unix"] != nil && now >= num(g["not_after_unix"]) {
		return "GRANT_WINDOW_CLOSED", true
	}
	// Projections carrying additional operational recheck observations need a live adapter.
	if c["pre_effect_recheck"] != nil || object(in["journal"])["quotas_used"] != nil || object(in["journal"])["quota_watermarks"] != nil {
		return "", false
	}
	if in["write_race"] != nil {
		return "", false
	}
	return coreResult(reserveDirect(in, p, g, matching[0], now))
}
func validFundingKey(spk []byte, w []any) bool {
	if len(w) != 2 {
		return false
	}
	pub := decodeHex(w[1])
	return len(pub) == 33 && bytes.Equal(spk[2:], ledgerHash160(pub))
}

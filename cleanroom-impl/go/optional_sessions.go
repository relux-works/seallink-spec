package main

import (
	"crypto/rand"
	"crypto/subtle"
	"encoding/hex"
	"reflect"
	"strings"
)

func sessionRandom() string { var b [32]byte; rand.Read(b[:]); return hex.EncodeToString(b[:]) }
func sessionRecord(j obj, key string) obj {
	m := object(j[key])
	if m == nil {
		m = obj{}
		j[key] = m
	}
	return m
}
func sessionByID(j obj, id any) obj {
	for _, v := range object(j["sessions"]) {
		if a := object(v); a["session_id"] == id {
			return a
		}
	}
	return nil
}
func sessionQuotaMatch(cap, objQuota obj) bool {
	return grantQuota(cap) == grantQuota(objQuota) && amount(objQuota["max"]).Cmp(amount(cap["max"])) <= 0
}
func sessionRequired(cap obj, sq []any, act obj) bool {
	for _, v := range list(act["required_quotas"]) {
		required := object(v)
		for _, set := range [][]any{list(cap["quotas"]), sq} {
			found := false
			for _, v := range set {
				q := object(v)
				if q["kind"] == required["kind"] && q["unit"] == required["unit"] && q["resource"] == cap["target"] {
					found = true
					break
				}
			}
			if !found {
				return false
			}
		}
	}
	return true
}
func sessionQuotasFit(small, large []any) bool {
	for _, q := range small {
		found := false
		for _, p := range large {
			if sessionQuotaMatch(object(p), object(q)) {
				found = true
				break
			}
		}
		if !found {
			return false
		}
	}
	return true
}
func sessionContract(in, g, contract, framework obj, opening bool, exp uint64) string {
	bad := "SESSION_INVALID"
	if opening {
		bad = "GRANT_WINDOW_CLOSED"
	}
	if g["contract_id"] == nil {
		return ""
	}
	if contract == nil || digest(wireJCS(payload(contract))) != g["contract_id"] {
		return "SESSION_INVALID"
	}
	chain := object(in["chain"])
	cfg := object(in["executor_cfg"])
	for _, doc := range []obj{contract, framework} {
		if doc == nil {
			continue
		}
		c := payload(doc)
		w := object(c["window"])
		if msg := wireCheck(doc, in, str(c["type"])); msg != "" {
			return msg
		}
		h, now := num(chain["tip_height"]), num(chain["now"])
		if h < num(w["not_before_height"]) || w["not_after_height"] != nil && h >= num(w["not_after_height"]) || w["not_after_unix"] != nil && now >= num(w["not_after_unix"]) {
			return bad
		}
		if opening && w["not_after_unix"] != nil && exp > num(w["not_after_unix"]) {
			return "SESSION_INVALID"
		}
		if c["framework_id"] != nil && (framework == nil || digest(wireJCS(payload(framework))) != c["framework_id"]) {
			return "SESSION_INVALID"
		}
		if c["config_sha256"] != nil && cfg["runtime_config_sha256"] != c["config_sha256"] {
			return "CONTRACT_CONFIG_MISMATCH"
		}
		if len(list(c["machine_clause_indices"])) > 0 && len(object(in["disclosed_clauses"])) == 0 && len(object(object(in["bundle"])["disclosed_clauses"])) == 0 {
			return "CONTRACT_TERMS_MISMATCH"
		}
	}
	return ""
}
func sessionAction(cfg obj, key string) obj {
	if a := schemaAction(key); a != nil {
		return a
	}
	return object(object(cfg["action_profiles"])[key])
}
func sessionCapabilityChecks(in, g obj, sq []any) string {
	var all []any
	cfg := object(in["executor_cfg"])
	for _, v := range list(g["capabilities"]) {
		cap := object(v)
		act := sessionAction(cfg, str(cap["action"]))
		if act == nil || !optPresent(cfg["actions"], cap["action"]) {
			return "INVOKE_ACTION_DENIED"
		}
		if act["allows_bearer_session"] != true {
			return "SESSION_INVALID"
		}
		if act["mechanical"] == true && g["terms_text"] != nil {
			return "GRANT_TEXT_FORBIDDEN"
		}
		if act["requires_contract"] == true && g["contract_id"] == nil {
			return "GRANT_CONTRACT_REQUIRED"
		}
		if !sessionRequired(cap, sq, act) {
			return "QUOTA_EXCEEDED"
		}
		all = append(all, list(cap["quotas"])...)
	}
	if !sessionQuotasFit(sq, all) {
		return "SESSION_INVALID"
	}
	return ""
}

// Verify the backing issuer, session recipient, live issuer epoch and UTXO evidence.
// A session with a partially verified domain dependency remains unsupported.
func sessionAuthority(in obj, grants, paths []any) string {
	chain := object(in["chain"])
	j := object(in["journal"])
	if c := invocationClosures(j, grants); c != "" {
		return c
	}
	rootEnv := object(grants[0])
	root := payload(rootEnv)
	pin := object(root["issuer"])
	recent, ok := uintVal(object(chain["blocks"])[str(root["recent_block"])])
	if !ok {
		return "CHAIN_RECENCY_INVALID"
	}
	probe := shallow(in)
	probe["recent_block_height"] = jNumber(recent)
	probe["resolve_at_tip"] = true
	if code, ok := coreIssuer(probe, rootEnv, pin, "grant", recent); !ok {
		return "UNIMPLEMENTED_ORIGIN"
	} else if code != "ADMIT" {
		return code
	}
	for n, v := range grants {
		env := object(v)
		p := payload(env)
		rev := object(p["revocation"])
		if !optGrantWindow(chain, p) {
			return "GRANT_WINDOW_CLOSED"
		}
		if n > 0 {
			if c, ok := childGrant(in, root, p, env, object(paths[n])); !ok {
				return "UNIMPLEMENTED_CHILD_GRANT"
			} else if c != "ADMIT" && c != "" {
				return c
			}
		}
		if len(paths) > 0 {
			path := object(paths[n])
			if path["grant_id"] != digest(wireJCS(p)) {
				return "SESSION_INVALID"
			}
			if code := optAnchor(in, env, path); code != "" {
				return code
			}
			tx := object(object(chain["txs"])[str(path["issuance_txid"])])
			if d, ok := coreTxDepth(chain, tx); !ok {
				return "UNIMPLEMENTED_ANCHOR_EVIDENCE"
			} else if d < max(int64(1), coreInt(in["operator_min_depth"], 1), coreInt(p["min_depth"], 1)) {
				return "CHAIN_DEPTH_INSUFFICIENT"
			}
		}
		probe["seal"] = rev["seal"]
		probe["required_depth"] = max(int64(1), coreInt(p["min_depth"], 1))
		if code, ok := coreSeal(probe, false); !ok {
			return "UNIMPLEMENTED_SEAL_EVIDENCE"
		} else if code != "ADMIT" {
			return code
		}
	}
	return ""
}

func sessionExecutor(in, leaf, root obj) string {
	cfg := object(in["executor_cfg"])
	local := object(cfg["pin"])
	if cfg == nil || local == nil {
		return "GRANT_EXECUTOR_MISMATCH"
	}
	concrete := object(leaf["executor"])
	if concrete != nil && (cfg["name"] != concrete["name"] || cfg["key"] != concrete["key"]) {
		return "GRANT_EXECUTOR_MISMATCH"
	}
	ref := object(leaf["executor_ref"])
	for _, v := range list(leaf["capabilities"]) {
		cap := object(v)
		act := sessionAction(cfg, str(cap["action"]))
		if ref != nil && (act["allows_executor_ref"] != true || len(list(cap["quotas"])) != 0 || leaf["delegate"] != nil) {
			return "GRANT_EXECUTOR_MISMATCH"
		}
		t := strings.Split(str(cap["target"]), ":")
		if len(t) == 3 && t[0] == "station" {
			if t[1] != cfg["name"] {
				return "GRANT_TARGET_UNAUTHORIZED"
			}
			owner := object(root["issuer"])
			issuerPin := obj{"name": owner["name"], "registration": owner["registration"], "owner_policy": owner["owner_policy"]}
			if !coreEqual(issuerPin, local) && !optPresent(object(cfg["station_slot_bindings"])[str(cap["target"])], issuerPin) {
				return "GRANT_TARGET_UNAUTHORIZED"
			}
			if v, c := optResolve(in, local); c != "" {
				return c
			} else if v == nil {
				return "NAME_NOT_FOUND"
			}
			continue
		}
		if len(t) != 3 || t[0] != "mailbox" {
			return "UNIMPLEMENTED_TARGET_AUTHORITY"
		}
		owner := object(root["issuer"])
		if owner["name"] != t[1] {
			return "GRANT_TARGET_UNAUTHORIZED"
		}
		if ref != nil && (ref["provider_of"] != t[1] || ref["label"] != t[2] || ref["service_type"] != "mail") {
			return "GRANT_EXECUTOR_MISMATCH"
		}
		holder, code := optResolve(in, owner)
		if code != "" {
			return code
		}
		m, c := optManifest(in, owner, holder)
		if c != "" {
			return c
		}
		pin := obj{"service_type": "mail", "label": t[2], "provider": local}
		if !optPresent(m["providers"], pin) {
			return "SERVICE_PROVIDER_UNBOUND"
		}
		provider, c := optResolve(in, local)
		if c != "" {
			return c
		}
		pm, c := optManifest(in, local, provider)
		if c != "" {
			return c
		}
		service := object(pm["service"])
		if service["receipt_key"] != cfg["key"] || service["service_type"] != "mail" || !optPresent(service["actions"], cap["action"]) {
			return "GRANT_EXECUTOR_MISMATCH"
		}
	}
	return ""
}

func sessionRecipient(in, signed, leaf, root, bundle obj) string {
	rec := object(leaf["recipient"])
	set := object(signed["signatures"])
	policy := corePolicy1(rec["key"])
	presence := str(rec["presence"])
	if payload(signed)["op"] == "close" && reflect.DeepEqual(set["policy"], object(root["issuer"])["role_policy"]) {
		return ""
	}
	switch rec["mode"] {
	case "key":
		for _, k := range []string{"alg", "rp_id"} {
			if v, ok := rec[k]; ok {
				policy[k] = v
			}
		}
	case "group":
		policy = object(rec["policy"])
	case "name":
		proof := object(bundle["recipient_auth_proof"])
		pin := corePinInputs(in, rec)
		if _, c := coreName(pin); c != "" {
			return c
		}
		if proof == nil {
			return "AUTH_KEY_UNPINNED"
		}
		entry := object(proof["entry"])
		policy = corePolicy1(entry["key"])
		presence = str(entry["presence"])
		for _, k := range []string{"alg", "rp_id"} {
			if v, ok := entry[k]; ok {
				policy[k] = v
			}
		}
		if !presentAtLeast(entry["presence"], rec["min_presence"]) {
			return "WIRE_SIGNATURE"
		}
		v, ok := coreSet(in, proof, "auth", str(rec["name"]), rec, object(bundle["recipient_manifest"]))
		if !ok {
			return "UNIMPLEMENTED_AUTH_PROOF"
		}
		if v != "ADMIT" {
			return v
		}
	default:
		return "UNIMPLEMENTED_RECIPIENT"
	}
	if !reflect.DeepEqual(set["policy"], policy) {
		return "WIRE_SIGNATURE"
	}
	return cryptoVerifySet(coreTag(payload(signed)), set, presence, stringList(in["allowed_fido2_origins"]))
}

// Each case gets its own journal. A supplied bearer_token is the harness's RNG value.
func sessionOpen(in obj) (string, string) {
	if !enabled(in)["bearer-sessions"] {
		return "ACTION_UNSUPPORTED", ""
	}
	doc := object(in["session_open"])
	p := payload(doc)
	if code := wireCheck(doc, in, "seallink-session-open/1"); code != "" {
		return code, ""
	}
	j := authJournal(in)
	if code := continuity(j); code != "" {
		return code, ""
	}
	chain := object(in["chain"])
	if !optNet(in, p) || p["network"] != chain["network"] || p["genesis"] != chain["genesis"] {
		return "CHAIN_MISMATCH", ""
	}
	if code := coreObserve(in); code != "" {
		return code, ""
	}
	cfg := object(in["executor_cfg"])
	exe := object(p["executor"])
	if cfg["name"] != exe["name"] || cfg["key"] != exe["key"] {
		return "GRANT_EXECUTOR_MISMATCH", ""
	}
	now, exp := num(chain["now"]), num(p["exp"])
	if now < num(p["iat"]) || exp <= now || exp-now > 3600 {
		return "SESSION_INVALID", ""
	}
	bundle := object(in["bundle"])
	grants := list(bundle["grants"])
	path := list(p["proof_path"])
	if len(grants) == 0 || len(grants) != len(path) || len(path) > 2 {
		return "SESSION_INVALID", ""
	}
	for n, v := range grants {
		env := object(v)
		g := payload(env)
		if code := wireCheck(env, in, "seallink-grant/1"); code != "" {
			return code, ""
		}
		if !optNet(in, g) {
			return "CHAIN_MISMATCH", ""
		}
		if n == 0 && g["parent"] != nil {
			return "GRANT_NOT_DELEGABLE", ""
		}
		if object(path[n])["grant_id"] != digest(wireJCS(g)) {
			return "SESSION_INVALID", ""
		}
		if !optGrantWindow(chain, g) {
			return "GRANT_WINDOW_CLOSED", ""
		}
		if g["not_after_unix"] != nil && exp > num(g["not_after_unix"]) {
			return "SESSION_INVALID", ""
		}
		rev := object(g["revocation"])
		if rev["mode"] != "seal" || rev["kind"] == "single_use" {
			return "SESSION_INVALID", ""
		}
	}
	root, leaf := payload(object(grants[0])), payload(object(grants[len(grants)-1]))
	for _, v := range list(leaf["capabilities"]) {
		if object(v)["action"] == "agent/session" && leaf["contract_id"] != nil {
			c := payload(object(bundle["contract"]))
			if c["config_sha256"] == nil || cfg["runtime_config_sha256"] != c["config_sha256"] {
				return "CONTRACT_CONFIG_MISMATCH", ""
			}
		}
	}
	if code := sessionCapabilityChecks(in, leaf, list(p["quotas"])); code != "" {
		return code, ""
	}
	if c := sessionContract(in, leaf, object(bundle["contract"]), object(bundle["framework_contract"]), true, exp); c != "" {
		return c, ""
	}
	if c := invocationClosures(j, grants); c != "" {
		return c, ""
	}
	for _, v := range list(j["entries"]) {
		e := object(v)
		if object(e["body"])["nonce"] == p["nonce"] {
			return "INVOKE_REPLAY", ""
		}
	}
	if c := sessionRecipient(in, doc, leaf, root, bundle); c != "" {
		return c, ""
	}
	if code := sessionExecutor(in, leaf, root); code != "" {
		return code, ""
	}
	if code := sessionAuthority(in, grants, path); code != "" {
		return code, ""
	}
	if leaf["contract_id"] != nil {
		return "UNIMPLEMENTED_CONTRACT_ADMISSION", ""
	}
	gid := digest(wireJCS(leaf))
	sid, token := str(p["session_id"]), ""
	ss := sessionByID(j, sid)
	op := str(p["op"])
	body := obj{"grant_id": gid, "slot_binding": p["slot_binding"], "op": op, "nonce": p["nonce"], "expires_at": p["exp"], "recorded_at": chain["now"], "quotas": p["quotas"], "proof_path": p["proof_path"], "root_recent_height": object(chain["blocks"])[str(root["recent_block"])]}
	if op == "open" {
		sid = sessionRandom()
		token = sessionRandom()
		if t, exists := in["bearer_token"]; exists {
			token = str(t)
			if !coreHex(token, 32) {
				return "SESSION_INVALID", ""
			}
		}
		body["token_sha256"] = digest([]byte(token))
		ss = obj{"token_sha256": body["token_sha256"]}
	} else {
		if ss == nil || ss["closed"] == true || ss["grant_id"] != gid || ss["slot_binding"] != p["slot_binding"] {
			return "SESSION_INVALID", ""
		}
		if op == "extend" && !sessionQuotasFit(list(p["quotas"]), list(ss["quotas"])) {
			return "SESSION_INVALID", ""
		}
	}
	body["session_id"] = sid
	if c := appendJournal(in, j, "session-state", body); c != "" {
		return c, ""
	}
	for k, v := range body {
		ss[k] = v
	}
	ss["exp"] = p["exp"]
	ss["closed"] = op == "close"
	sessionRecord(j, "sessions")[str(ss["token_sha256"])] = ss
	return "ADMIT", token
}

// Compare token digests without interpreting the token's hex as message bytes.
func sessionLookup(j obj, token string) obj {
	if !coreHex(token, 32) {
		return nil
	}
	want := []byte(digest([]byte(token)))
	for hash, v := range object(j["sessions"]) {
		if subtle.ConstantTimeCompare(want, []byte(hash)) == 1 {
			return object(v)
		}
	}
	return nil
}

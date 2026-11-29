package main

import (
	"bytes"
	"fmt"
)

const optFedDeny = "FEDERATION_POLICY_DENIED"

func optClosures(j optMap) []optMap {
	var ret []optMap
	for _, v := range optObj(j["closures"]) {
		ret = append(ret, optObj(v))
	}
	for _, v := range append(append([]any{}, optList(j["initial_entries"])...), optList(j["entries"])...) {
		e := optObj(v)
		if e["kind"] == "closure" {
			ret = append(ret, optObj(e["body"]))
		}
	}
	return ret
}
func optClosure(j optMap, env optMap, rb, tip int64) string {
	p := wirePayload(env)
	issuer := optObj(p["issuer"])
	seal := optObj(optObj(p["revocation"])["seal"])
	h := optHash(issuer["role_policy"])
	id := optHash(p)
	rotated := false
	for _, cl := range optClosures(j) {
		s := optObj(cl["subject"])
		switch s["subject_kind"] {
		case "grant":
			if s["subject_id"] == id {
				return "GRANT_CLOSED"
			}
		case "seal":
			if optOutpoint(optObj(s["outpoint"])) == optOutpoint(seal) {
				return "SEAL_SPENT"
			}
		case "role":
			if s["name"] != issuer["name"] || !optEqual(s["registration"], issuer["registration"]) || s["role"] != "grant" || s["policy_sha256"] != h {
				continue
			}
			if cl["cause"] == "CRED_ISSUER_CLOSED" && tip >= optInt(s["cutoff_height"]) {
				return "CRED_ISSUER_CLOSED"
			}
			if cl["cause"] == "NAME_ROLE_CHANGED" && rb < optInt(s["retired_before_height"]) {
				rotated = true
			}
		}
	}
	if rotated {
		return "NAME_ROLE_CHANGED"
	}
	return ""
}
func optPresent(arr any, want any) bool {
	for _, v := range optList(arr) {
		if optEqual(v, want) {
			return true
		}
	}
	return false
}
func optGrantWindow(c, p optMap) bool {
	tip := optInt(c["tip_height"])
	now := optInt(c["now"])
	return optInt(p["not_before_height"]) <= tip && tip < optInt(p["not_after_height"]) && (p["not_after_unix"] == nil || now < optInt(p["not_after_unix"]))
}
func optWInputs(txs, tx optMap) string {
	inputs := optList(tx["inputs"])
	if len(inputs) == 0 {
		return "CHAIN_TX_CONSTRUCTION"
	}
	for _, v := range inputs {
		in := optObj(v)
		if in["script_sig_hex"] != "" {
			return "CHAIN_TX_CONSTRUCTION"
		}
		wit := optList(in["witness"])
		if len(wit) == 0 {
			return "CHAIN_TX_CONSTRUCTION"
		}
		prev := optObj(txs[optString(in["prev_txid"])])
		o := optObj(optObj(prev["outputs"])[fmt.Sprint(in["prev_vout"])])
		if o == nil {
			return "UNIMPLEMENTED_MISSING_PREVOUT"
		}
		prog := optHex(o["script_pubkey_hex"])
		switch {
		case len(prog) == 22 && prog[0] == 0 && prog[1] == 20:
			if len(wit) != 2 || !coreDER(wit[0]) || !bytes.Equal(ledgerHash160(optHex(wit[1])), prog[2:]) {
				return "CHAIN_TX_CONSTRUCTION"
			}
		case len(prog) == 34 && prog[0] == 0 && prog[1] == 32:
			if len(wit) < 2 || !bytes.Equal(wireSHA(optHex(wit[len(wit)-1])), prog[2:]) {
				return "CHAIN_TX_CONSTRUCTION"
			}
			// Classifying arbitrary script stack elements needs the script interpreter.
			return "UNIMPLEMENTED"
		default:
			return "CHAIN_TX_CONSTRUCTION"
		}
	}
	return ""
}
func optAnchor(i, env, path optMap) string {
	chain := optObj(i["chain"])
	txs := optObj(chain["txs"])
	p := optObj(env["payload"])
	rev := optObj(p["revocation"])
	seal := optObj(rev["seal"])
	a := optObj(txs[optString(path["issuance_txid"])])
	h := optInt(a["confirmed_height"])
	rb := optInt(optObj(chain["blocks"])[optString(p["recent_block"])])
	if h < 0 || rb >= h {
		return "CHAIN_FRAME_INVALID"
	}
	if rb < 0 || h-rb > 432 {
		return "CHAIN_RECENCY_INVALID"
	}
	prep := optMap{"type": "seallink-issuance/1", "genesis": p["genesis"], "grant_id": optHash(p), "grant_content_addr": optHash(env)}
	if p["contract_id"] != nil {
		prep["contract_id"] = p["contract_id"]
	}
	leaf := wireTag("seallink-issuance/1", wireJCS(prep))
	f, err := coreTxFrame(a, nil)
	if err != "" {
		return err
	}
	if f["action"] == "0x01" {
		if f["commitment"] != optEnc(leaf) {
			return "CHAIN_FRAME_INVALID"
		}
	} else if f["action"] == "0x02" && p["parent"] == nil {
		proof := optObj(path["batch_proof"])
		if proof["leaf_digest"] != optEnc(leaf) || proof["root"] != f["commitment"] {
			return "CHAIN_FRAME_INVALID"
		}
		hash := wireTag("seallink-merkle-leaf/1", leaf)
		for _, v := range optList(proof["steps"]) {
			s := optObj(v)
			b := optHex(s["hash"])
			if len(b) != 32 {
				return "CHAIN_FRAME_INVALID"
			}
			switch s["side"] {
			case "L":
				hash = wireTag("seallink-merkle-node/1", b, hash)
			case "R":
				hash = wireTag("seallink-merkle-node/1", hash, b)
			default:
				return "CHAIN_FRAME_INVALID"
			}
		}
		if optEnc(hash) != f["commitment"] {
			return "CHAIN_FRAME_INVALID"
		}
	} else {
		return "CHAIN_FRAME_INVALID"
	}
	depth := max(int64(1), optInt(i["operator_min_depth"]), optInt(p["min_depth"]))
	if optInt(chain["tip_height"])-h+1 < depth {
		return "CHAIN_DEPTH_INSUFFICIENT"
	}
	t := optObj(txs[optString(seal["txid"])])
	if rev["construction"] != "W" || optInt(t["confirmed_height"]) < 0 || optInt(t["confirmed_height"]) > h {
		return "CHAIN_TX_CONSTRUCTION"
	}
	found := false
	for _, v := range optList(a["inputs"]) {
		in := optObj(v)
		if in["prev_txid"] == seal["txid"] && optInt(in["prev_vout"]) == optInt(seal["vout"])+1 {
			found = true
			continue
		}
		ph := optInt(optObj(txs[optString(in["prev_txid"])])["confirmed_height"])
		if ph < 0 || ph >= h {
			return "CHAIN_TX_CONSTRUCTION"
		}
	}
	if !found {
		return "CHAIN_TX_CONSTRUCTION"
	}
	if s := optWInputs(txs, a); s != "" {
		return s
	}
	if s := optWInputs(txs, t); s != "" {
		return s
	}
	for _, tx := range []optMap{a, t} {
		depth, active := coreTxDepth(chain, tx)
		if !active {
			return "UNIMPLEMENTED_MISSING_BLOCK_HASH"
		}
		if depth < 1 {
			return "CHAIN_FRAME_INVALID"
		}
	}
	return ""
}
func optFederation(i optMap) string {
	c, j := optObj(i["chain"]), optObj(i["journal"])
	if c == nil || j == nil {
		return optFedDeny
	}
	if s := continuity(j); s != "" {
		return s
	}
	if s := coreObserve(i); s != "" {
		return s
	}
	env := optObj(i["grant"])
	p := optObj(env["payload"])
	peer, policy := optObj(i["peer_ctx"]), optObj(i["policy"])
	phase := peer["phase"]
	if !optNet(i, p) {
		return "CHAIN_MISMATCH"
	}
	if s := optWire(i, env); s != "" {
		return s
	}
	if phase != "screening" && phase != "pii_disclosure" {
		return optFedDeny
	}
	executor := optObj(p["executor"])
	rev := optObj(p["revocation"])
	if executor == nil || rev["mode"] != "seal" || rev["kind"] == "single_use" {
		return optFedDeny
	}
	if cfg := policy["local_executor"]; cfg != nil && !optEqual(cfg, executor) {
		return "GRANT_EXECUTOR_MISMATCH"
	}
	if !optGrantWindow(c, p) {
		return "GRANT_WINDOW_CLOSED"
	}
	rb := optInt(optObj(c["blocks"])[optString(p["recent_block"])])
	tip := optInt(c["tip_height"])
	if s := optClosure(j, env, rb, tip); s != "" {
		return s
	}
	issuer := optObj(p["issuer"])
	sigPol := optObj(issuer["role_policy"])
	a := optCopy(i)
	a["name"] = issuer["name"]
	a["expected_registration"] = issuer["registration"]
	a["expected_owner_policy"] = issuer["owner_policy"]
	if sigPol != nil {
		a["check_role"] = "grant"
		a["presented_role_policy"] = sigPol
		if rb >= 0 {
			a["recent_block_height"] = optNum(rb)
		}
	}
	if sigPol != nil {
		if code := coreBreak(a, issuer, sigPol, "grant", uint64(tip)); code != "" {
			return code
		}
	}
	val, s := coreName(a)
	if s != "" {
		return s
	}
	a["origin_bundle"] = peer["origin_bundle"]
	if s := optOriginGuard(a, issuer, val); s != "" {
		return s
	}
	if !optSigned(env, sigPol) {
		return "WIRE_SIGNATURE"
	}
	if rb < 0 {
		return "CHAIN_RECENCY_INVALID"
	}
	a["seal"] = rev["seal"]
	a["required_depth"] = p["min_depth"]
	sealCode, sealOK := coreSeal(a, false)
	if sealOK && sealCode != "ADMIT" {
		return sealCode
	}
	rec := optObj(p["recipient"])
	var peerID any
	var cmd optMap
	if phase == "screening" {
		peerID = peer["peer_id"]
		if !optPresent(policy["trusted_peers"], peerID) || (rec["mode"] == "name" && rec["name"] != peerID) {
			return optFedDeny
		}
	} else {
		cmd = optObj(peer["approval_command"])
		cp := optObj(cmd["payload"])
		arg := optObj(cp["arguments"])
		peerID = rec["name"]
		hops := optList(peer["route_hops"])
		if rec["mode"] != "name" || !optPresent(policy["trusted_peers"], peerID) || cp["command"] != "approve-pii-disclosure" || optInt(cp["level"]) != 2 || !optEqual(cp["owner"], issuer["name"]) || arg["grant_id"] != optHash(p) || arg["recipient_name"] != peerID || arg["route_mode"] != "direct" || peer["fields_sha256"] == nil || arg["fields_sha256"] != peer["fields_sha256"] || len(hops) != 1 {
			return optFedDeny
		}
		hop := optObj(hops[0])
		if hop["actor"] != peerID || hop["role"] != "counterparty" {
			return optFedDeny
		}
		if cp["target_executor"] != executor["name"] {
			return "DEVICE_UNAUTHORIZED"
		}
		if optObj(peer["manifests"])[optString(optObj(val["m"])["h"])] == nil {
			return "MANIFEST_UNAVAILABLE"
		}
		if peer["device_proof"] == nil {
			return "DEVICE_UNAUTHORIZED"
		}
	}
	// Verify the 0x01/0x02 anchor before accepting an otherwise unbounded peer grant.
	code := optAnchor(i, env, peer)
	if code == "CHAIN_FRAME_INVALID" || code == "CHAIN_RECENCY_INVALID" {
		return code
	}
	if p["contract_id"] != nil {
		co := optObj(peer["contract"])
		if co == nil {
			return "CONTRACT_NOT_PRESENTED"
		}
		if optHash(wirePayload(co)) != p["contract_id"] {
			return "CONTRACT_ID_MISMATCH"
		}
		fw := optObj(peer["framework_contract"])
		for _, doc := range []optMap{co, fw} {
			if doc == nil {
				continue
			}
			cp := wirePayload(doc)
			if cp["framework_id"] != nil {
				if fw == nil {
					return "CONTRACT_NOT_PRESENTED"
				}
				if optHash(wirePayload(fw)) != cp["framework_id"] {
					return "CONTRACT_ID_MISMATCH"
				}
			}
			if er := optWire(i, doc); er != "" {
				return er
			}
			w := optObj(cp["window"])
			now := optInt(c["now"])
			if tip < optInt(w["not_before_height"]) || w["not_after_height"] != nil && tip >= optInt(w["not_after_height"]) || w["not_after_unix"] != nil && now >= optInt(w["not_after_unix"]) {
				return "GRANT_WINDOW_CLOSED"
			}
		}
		return "UNIMPLEMENTED_CONTRACT_TERMS"
	}
	if phase == "screening" {
		bounded := true
		for _, v := range optList(p["capabilities"]) {
			cap := optObj(v)
			quota := false
			for _, q := range optList(cap["quotas"]) {
				if amount(optObj(q)["max"]).Sign() > 0 {
					quota = true
				}
			}
			if !quota {
				bounded = false
			}
		}
		if !bounded {
			return optFedDeny
		}
	} else {
		a["command"] = cmd
		a["manifests"] = peer["manifests"]
		a["owner_manifest"] = optObj(peer["manifests"])[optString(optObj(val["m"])["h"])]
		a["device_proof"] = peer["device_proof"]
		a["expected_target_executor"] = executor["name"]
		v, ok := ownerCommand(a, true)
		if !ok {
			return "UNIMPLEMENTED"
		}
		if v != "ADMIT" {
			return v
		}
	}
	if code != "" {
		return code
	}
	if !sealOK {
		return "UNIMPLEMENTED_SEAL_EVIDENCE"
	}
	if p["parent"] != nil || p["delegate"] != nil {
		return "UNIMPLEMENTED_DELEGATION"
	}
	h := optInt(optObj(optObj(c["txs"])[optString(peer["issuance_txid"])])["confirmed_height"])
	line := optObj(optObj(c["names"])[optString(issuer["name"])])
	last := int64(-1)
	for _, item := range optList(line["updates"]) {
		u := optObj(item)
		height := optInt(u["confirmed_height"])
		if height <= h && height > last {
			last = height
		}
	}
	expiry := int64(36000)
	if c["network"] == "regtest" {
		expiry = 30
	}
	if last < 0 || optInt(p["not_after_height"]) > last+expiry || rb > optInt(p["not_before_height"]) {
		return "GRANT_WINDOW_CLOSED"
	}
	for _, key := range []string{"allowed_peers", "max_screening_cap", "peer_policies", "peer_min_tier", "pii_contour"} {
		if policy[key] != nil {
			return "UNIMPLEMENTED_FEDERATION_POLICY"
		}
	}
	if phase == "pii_disclosure" {
		cp := optObj(cmd["payload"])
		for _, e := range optList(j["initial_entries"]) {
			entry := optObj(e)
			body := optObj(entry["body"])
			if entry["kind"] == "nonce" && body["nonce"] == cp["nonce"] && body["scope"] == "owner-command" {
				return "INVOKE_REPLAY"
			}
		}
		body := optMap{"scope": "owner-command", "nonce": cp["nonce"], "invocation_id": optHash(cp), "expires_at": cp["exp"]}
		if s := appendJournal(i, j, "nonce", body); s != "" {
			return s
		}
	}
	return "ADMIT"
}

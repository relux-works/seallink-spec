package main

import "strings"

const optPolicyDeny = "ARTIFACT_POLICY_DENIED"

func optSignerID(pin optMap) string {
	return optString(pin["name"]) + "/" + optOutpoint(optObj(pin["registration"]))
}
func optTicketResult(s string) string {
	switch s {
	case "ADMIT":
		return ""
	case "LOG_ENTRY_REVOKED", "CRED_REVOKED_FOR_CAUSE", "SEAL_SPENT":
		return optPolicyDeny
	case "CHAIN_FRAME_INVALID", "CRED_ANCHOR_MISSING", "LOG_CHAIN_INVALID", "CHAIN_DEPTH_INSUFFICIENT", "WIRE_SIGNATURE", "SEAL_UNAVAILABLE":
		return optBadProof
	}
	return s
}
func optArtifactCtx(e optMap, release bool) optMap {
	m := optMap{}
	for _, k := range []string{"checkpoint", "checkpoint_txid", "head_checkpoint", "head_checkpoint_txid", "batch_proof", "checkpoints_proof", "predecessor_chain", "smt_proof", "state_record", "state_inclusion"} {
		src := k
		if release {
			src = "release_" + k
		} else if k == "smt_proof" || k == "state_record" || k == "state_inclusion" {
			src = "act_" + k
		}
		if v, ok := e[src]; ok {
			dest := k
			if dest == "state_inclusion" {
				dest = "state_record_inclusion"
			}
			m[dest] = v
		}
	}
	if m["head_checkpoint"] == nil {
		m["head_checkpoint"] = m["checkpoint"]
		m["head_checkpoint_txid"] = m["checkpoint_txid"]
	}
	return m
}
func optTicket(i optMap) string {
	j := optObj(i["journal"])
	if j != nil {
		if s := continuity(j); s != "" {
			return s
		}
	}
	if s := coreObserve(i); s != "" {
		return s
	}
	t := optObj(i["ticket"])
	pol := optObj(i["policy"])
	if s := optWire(i, t); s != "" {
		return s
	}
	if !schemaValid("schemas/profile-artifact.schema.json#/$defs/GatekeeperPolicy", pol) {
		return "WIRE_MEMBER"
	}
	c := optObj(i["chain"])
	if !optNet(i, t) {
		return "CHAIN_MISMATCH"
	}
	target := optEnc(wireArtifactID(optObj(t["artifact_identity"])))
	if t["target_sha256"] != target {
		return optBadProof
	}
	if pol["bootstrap_expires_at"] != nil && optInt(c["now"]) >= optInt(pol["bootstrap_expires_at"]) {
		return optPolicyDeny
	}
	trusted := map[string]optMap{}
	byLog := map[string]optMap{}
	for _, v := range optList(pol["trusted_notaries"]) {
		n := optObj(v)
		id := optSignerID(optObj(n["notary_pin"]))
		if trusted[id] != nil {
			return optPolicyDeny
		}
		trusted[id] = n
		if s := optString(n["log_id"]); s != "" {
			byLog[s] = n
		}
	}
	release := optObj(t["release"])
	rp := optObj(release["payload"])
	idKeys := map[string]bool{"target:" + target + "|*": true}
	if release != nil {
		idKeys["rel:"+optHash(rp)+"|*"] = true
	}
	for _, v := range optList(t["notarizations"]) {
		p := optObj(optObj(optObj(v)["notary_act"])["payload"])
		if trusted[optSignerID(optObj(p["notary"]))] != nil {
			idKeys["act:"+optHash(p)+"|*"] = true
		}
	}
	for _, v := range optList(i["provisional_revocations"]) {
		env := optObj(v)
		p := optObj(env["payload"])
		pin := optObj(p["issuer"])
		k := optSignerID(pin)
		r := optString(p["role"])
		if !idKeys[optString(p["denial_key"])] || p["type"] != "seallink-log-revocation/1" || !optNet(i, p) || optWire(i, env) != "" {
			continue
		}
		tr := r == "notary" && trusted[k] != nil
		for _, v := range optList(pol["trusted_release_issuers"]) {
			if r == "release" && optSignerID(optObj(optObj(v)["issuer_pin"])) == k {
				tr = true
			}
		}
		if tr {
			a := optCopy(i)
			a["resolve_at_tip"] = true
			res, ok := coreIssuer(a, env, pin, r, uint64(optInt(c["tip_height"])))
			if ok && res == "ADMIT" {
				return optPolicyDeny
			}
			if !ok {
				return "UNIMPLEMENTED"
			}
		}
	}
	if release == nil && pol["require_release"] == true {
		return optPolicyDeny
	}
	if release != nil {
		if rp["target_sha256"] != target {
			return optBadProof
		}
		var trust optMap
		for _, v := range optList(pol["trusted_release_issuers"]) {
			el := optObj(v)
			if optSignerID(optObj(el["issuer_pin"])) == optSignerID(optObj(rp["issuer"])) {
				trust = el
				break
			}
		}
		prefixOK := false
		for _, q := range optList(trust["allowed_product_prefixes"]) {
			if strings.HasPrefix(optString(rp["product_id"]), optString(q)) {
				prefixOK = true
			}
		}
		if !prefixOK || optInt(rp["release_seq"]) < optInt(optObj(pol["release_floor"])[optString(rp["product_id"])]) {
			return optPolicyDeny
		}
		if rp["lifecycle"] == "log_tracked" && trust["log_id"] == nil || trust["log_id"] == nil && rp["lifecycle"] != "eternal" {
			return optPolicyDeny
		}
		a := optCopy(i)
		a["release"] = release
		a["anchor_txid"] = t["release_anchor_txid"]
		a["expected_log_id"] = trust["log_id"]
		a["heartbeat_max_blocks"] = trust["heartbeat_max_blocks"]
		a["allow_reinstatement"] = pol["allow_reinstatement"]
		a["log_ctx"] = optArtifactCtx(t, true)
		v, ok := logRunner("release", a)
		if !ok {
			return "UNIMPLEMENTED"
		}
		if code := optTicketResult(v); code != "" {
			return code
		}
	}
	used := map[string]bool{}
	votes := map[string]int64{}
	voters := int64(0)
	for _, v := range optList(t["notarizations"]) {
		n := optObj(v)
		act := optObj(n["notary_act"])
		p := optObj(act["payload"])
		id := optSignerID(optObj(p["notary"]))
		tr := trusted[id]
		if tr == nil {
			continue
		}
		if used[id] {
			return optBadProof
		}
		used[id] = true
		if !optNet(i, p) {
			return "CHAIN_MISMATCH"
		}
		d := optObj(p["details"])
		if p["act_kind"] != "artifact-notarization" || p["target_sha256"] != target || optEnc(wireArtifactID(optObj(d["artifact_identity"]))) != target {
			return optBadProof
		}
		if p["lifecycle"] == "log_tracked" && tr["log_id"] != p["log_id"] && len(optList(n["predecessor_chain"])) == 0 {
			return optBadProof
		}
		a := optCopy(i)
		a["notary"] = act
		a["anchor_txid"] = n["anchor_txid"]
		a["expected_log_id"] = tr["log_id"]
		a["heartbeat_max_blocks"] = tr["heartbeat_max_blocks"]
		a["allow_reinstatement"] = pol["allow_reinstatement"]
		ctx := optArtifactCtx(n, false)
		a["log_ctx"] = ctx
		res, ok := logRunner("notary_act", a)
		if !ok {
			return "UNIMPLEMENTED"
		}
		if code := optTicketResult(res); code != "" {
			return code
		}
		if p["lifecycle"] == "log_tracked" {
			if code := optTargetProof(i, pol, target, n, optObj(ctx["head_checkpoint"]), optString(ctx["head_checkpoint_txid"])); code != "" {
				return code
			}
		}
		voter := false
		counted := map[string]bool{}
		for _, v := range optList(d["claims"]) {
			cl := optObj(v)
			if cl["verdict"] == "fail" {
				return optPolicyDeny
			}
			if cl["verdict"] == "pass" && !counted[optString(cl["claim_id"])] {
				voter = true
				votes[optString(cl["claim_id"])]++
				counted[optString(cl["claim_id"])] = true
			}
		}
		if voter {
			voters++
		}
	}
	for _, v := range optList(t["absent_notary_proofs"]) {
		n := optObj(v)
		tr := byLog[optString(n["log_id"])]
		if tr == nil {
			continue
		}
		pin := optObj(tr["notary_pin"])
		id := optSignerID(pin)
		if used[id] {
			return optBadProof
		}
		used[id] = true
		cp := optObj(n["head_checkpoint"])
		p := optObj(cp["payload"])
		if p["role"] != "notary" || p["log_id"] != n["log_id"] || optSignerID(optObj(p["issuer"])) != id {
			return optBadProof
		}
		if code := logClosure(j, "log", optString(n["log_id"])); code != "" {
			return code
		}
		a := optCopy(i)
		a["checkpoint"] = cp
		a["checkpoint_txid"] = n["head_checkpoint_txid"]
		a["is_head"] = true
		a["predecessor_chain"] = n["predecessor_chain"]
		res, ok := logRunner("log_checkpoint", a)
		if !ok {
			return "UNIMPLEMENTED"
		}
		if code := optTicketResult(res); code != "" {
			return code
		}
		h := optInt(optObj(optObj(c["txs"])[optString(n["head_checkpoint_txid"])])["confirmed_height"])
		if p["terminal"] != true && tr["heartbeat_max_blocks"] != nil && optInt(c["tip_height"])-h > optInt(tr["heartbeat_max_blocks"]) {
			return optPolicyDeny
		}
		if code := optTargetProof(i, pol, target, n, cp, optString(n["head_checkpoint_txid"])); code != "" {
			return code
		}
	}
	if pol["mode"] == "hardened" {
		for id, tr := range trusted {
			if tr["log_id"] != nil && !used[id] {
				return optBadProof
			}
		}
	}
	m := optInt(pol["quorum_m"])
	if voters < m {
		return optPolicyDeny
	}
	for _, k := range optList(pol["required_claims"]) {
		if votes[optString(k)] < m {
			return optPolicyDeny
		}
	}
	return "ADMIT"
}
func optTargetProof(i, pol optMap, target string, n, head optMap, tx string) string {
	p := optObj(head["payload"])
	proof := optObj(n["target_smt_proof"])
	if proof["key_str"] != "target:"+target+"|*" || proof["root"] != p["denials_root"] || optEnc(wireSMTRoot(proof)) != proof["root"] {
		return optBadProof
	}
	if proof["state"] == "absent" {
		if n["target_state_record"] != nil {
			return optBadProof
		}
		return ""
	}
	doc := optObj(n["target_state_record"])
	r := optObj(doc["payload"])
	if r["denial_key"] != proof["key_str"] || !logSameIssuer(optObj(r["issuer"]), optObj(p["issuer"])) || r["role"] != "notary" || !optNet(i, r) || optWire(i, doc) != "" {
		return optBadProof
	}
	kind := byte(2)
	if r["type"] == "seallink-log-reinstatement/1" {
		kind = 3
	} else if r["type"] != "seallink-log-revocation/1" {
		return optBadProof
	}
	if optHash(doc) != proof["value"] {
		return optBadProof
	}
	h := optInt(optObj(optObj(optObj(i["chain"])["txs"])[tx])["confirmed_height"])
	if h < 0 {
		return optBadProof
	}
	if r["log_id"] != p["log_id"] {
		return "UNIMPLEMENTED_INHERITED_DENIAL"
	}
	if inc := optObj(n["target_state_inclusion"]); inc != nil {
		a := optCopy(i)
		a["predecessor_chain"] = n["predecessor_chain"]
		budget := coreInt(i["max_total_0x14_steps"], 16384)
		term, code := logHistory(a, head, &budget)
		if code != "" {
			return optTicketResult(code)
		}
		cp := optObj(inc["checkpoint"])
		ip := wirePayload(cp)
		if ip["log_id"] != p["log_id"] || !logSameIssuer(optObj(ip["issuer"]), optObj(p["issuer"])) || ip["role"] != "notary" {
			return optBadProof
		}
		anchor, code := logCP(a, cp, optString(inc["checkpoint_txid"]), term, false, true, &budget)
		if code != "" {
			return optTicketResult(code)
		}
		if !logAncestor(ip, p, optObj(inc["checkpoints_proof"])) || !logBatch(optObj(inc["batch_proof"]), ip, doc, kind) {
			return optBadProof
		}
		h = int64(anchor)
	}
	res, ok := coreIssuer(i, doc, optObj(r["issuer"]), "notary", uint64(h))
	if !ok {
		return "UNIMPLEMENTED"
	}
	if code := optTicketResult(res); code != "" {
		return code
	}
	if kind == 2 || pol["allow_reinstatement"] != true {
		return optPolicyDeny
	}
	return ""
}

package main

import (
	"strconv"
)

const invalidAssent = "CONTRACT_ASSENT_INVALID"

func contractRunner(runner string, in obj) (string, bool) {
	switch runner {
	case "assent":
		return coreResult(contractAssent(in))
	case "termination":
		return coreResult(contractTermination(in))
	case "contract_assents":
		parties := list(object(in["contract"])["parties"])
		assents := list(in["assents"])
		if len(assents) != len(parties) {
			return invalidAssent, true
		}
		for _, entry := range parties {
			party := object(entry)
			if oid := party["ward_origin_id"]; oid != nil {
				b := contractBundle(in, oid)
				if b == nil || coreAddr(payload(object(b["origin"]))) != oid {
					return "ORIGIN_UNVERIFIED", true
				}
			}
		}
		seen := map[string]bool{}
		for _, a := range assents {
			doc := object(a)
			id := str(payload(doc)["party_id"])
			if seen[id] {
				return invalidAssent, true
			}
			seen[id] = true
			child := shallow(in)
			child["assent"] = doc
			anchor := object(object(in["assent_anchors"])[id])
			for _, k := range []string{"assent_anchor_txid", "assent_batch_proof"} {
				if v := anchor[k]; v != nil {
					child[k] = v
				}
			}
			if code := contractAssent(child); code != "" {
				return code, true
			}
		}
		return "ADMIT", true
	}
	return "", false
}
func contractOnChain(p, c obj) bool {
	return p["network"] == c["network"] && p["genesis"] == c["genesis"]
}
func contractTx(in obj, id any) obj { return object(object(object(in["chain"])["txs"])[str(id)]) }
func contractOutput(in, ref obj) obj {
	return object(object(contractTx(in, ref["txid"])["outputs"])[strconv.FormatInt(coreInt(ref["vout"], -1), 10)])
}
func contractSpends(tx, ref obj) bool {
	for _, e := range list(tx["inputs"]) {
		p := object(e)
		if p["prev_txid"] == ref["txid"] && coreInt(p["prev_vout"], -1) == coreInt(ref["vout"], -2) {
			return true
		}
	}
	return false
}
func contractFrame(tx obj, action string, commit string) bool {
	if tx == nil {
		return false
	}
	f, code := coreTxFrame(tx, nil)
	return code == "" && f["action"] == action && f["commitment"] == commit
}
func contractBundle(in obj, id any) obj {
	if b := object(object(in["origin_bundles_by_oid"])[str(id)]); b != nil {
		return b
	}
	return object(in["origin_bundle"])
}
func contractVerifyAssentAnchor(in, doc, contract obj, h uint64) bool {
	aid := in["assent_anchor_txid"]
	if aid != nil {
		tx := contractTx(in, aid)
		at := coreInt(tx["confirmed_height"], -1)
		if at >= 0 && uint64(at) <= h {
			f, e := coreTxFrame(tx, nil)
			if e == "" {
				if f["action"] == "0x01" && f["commitment"] == coreAddr(doc) {
					return true
				}
				proof := object(in["assent_batch_proof"])
				if f["action"] == "0x02" && proof["leaf_digest"] == coreAddr(doc) && ledgerBatchProof(proof, ledgerBytes(f["commitment"])) {
					return true
				}
			}
		}
	}
	ref := object(contract["assent_output"])
	pol := object(ref["script_policy"])
	n := len(list(pol["pks"]))
	if ref == nil || pol["kind"] != "multisig" || n != len(list(contract["parties"])) || coreInt(pol["m"], -1) != int64(n) {
		return false
	}
	tx := contractTx(in, in["contract_anchor_txid"])
	if coreInt(tx["confirmed_height"], -1) != int64(h) || !contractFrame(tx, "0x07", coreAddr(contract)) {
		return false
	}
	spk, wit, code := ledgerCompile(pol)
	if code != "" || contractOutput(in, ref)["script_pubkey_hex"] != ledgerHex(spk) {
		return false
	}
	for _, item := range list(tx["inputs"]) {
		p := object(item)
		if p["prev_txid"] != ref["txid"] || !coreEqual(p["prev_vout"], ref["vout"]) {
			continue
		}
		w := list(p["witness"])
		if len(w) != n+2 || w[0] != "" || w[len(w)-1] != ledgerHex(wit) {
			return false
		}
		for _, sig := range w[1 : n+1] {
			if !coreDER(sig) {
				return false
			}
		}
		return true
	}
	return false
}
func contractAssent(in obj) string {
	c := object(in["chain"])
	contract := object(in["contract"])
	doc := object(in["assent"])
	p := payload(doc)
	if p["target_type"] == "seallink-migration/1" && !enabled(in)["service-migration"] {
		return "ACTION_UNSUPPORTED"
	}
	if !contractOnChain(p, c) || !contractOnChain(contract, c) {
		return "CHAIN_MISMATCH"
	}
	if p["target_type"] != contract["type"] || p["target_id"] != coreAddr(contract) {
		return invalidAssent
	}
	time := coreInt(in["anchor_time"], coreInt(c["now"], -1))
	iat := coreInt(p["issued_at"], -1)
	exp := coreInt(p["expires_at"], -1)
	if in["anchor_height"] != nil && in["anchor_time"] == nil {
		return ledgerBadFrame
	}
	if iat < 0 || iat > time || time >= exp || exp-iat > 259200 || time-iat > 259200 {
		return invalidAssent
	}
	var party obj
	for _, v := range list(contract["parties"]) {
		m := object(v)
		if m["party_id"] == p["party_id"] {
			if party != nil {
				return invalidAssent
			}
			party = m
		}
	}
	if party == nil || p["party_role"] != party["role"] {
		return invalidAssent
	}
	eval := coreInt(in["anchor_height"], coreInt(c["tip_height"], 0))
	pin := object(party["name_pin"])
	name := str(pin["name"])
	if p["party_name"] != nil && p["party_name"] != name {
		if oid := party["ward_origin_id"]; oid != nil {
			b := contractBundle(in, oid)
			if binding := object(b["name_binding"]); binding != nil && binding["name"] != name {
				return "ORIGIN_BINDING_INVALID"
			}
		}
		return invalidAssent
	}
	if party["ward_origin_id"] != nil {
		code := contractWard(in, party, doc, eval)
		if code != "" && code != "UNIMPLEMENTED_ORIGIN_STATE" {
			return code
		}
		if in["anchor_height"] != nil && !contractVerifyAssentAnchor(in, doc, contract, uint64(eval)) {
			return invalidAssent
		}
		return code
	}
	policy := object(party["signing_policy"])
	if policy == nil {
		return invalidAssent
	}
	if pin != nil {
		ni := corePinInputs(in, pin)
		ni["at_height"] = in["anchor_height"]
		val, e := coreName(ni)
		if e != "" {
			return e
		}
		outcome, complete := coreOriginGate(ni, val, true)
		if complete && outcome != "ADMIT" {
			return outcome
		}
		ni["check_role"] = "grant"
		ni["presented_role_policy"] = policy
		if _, e := coreName(ni); e != "" {
			return invalidAssent
		}
		if code := coreBreak(in, pin, policy, "grant", uint64(eval)); code != "" {
			return code
		}
		if !complete {
			return "UNIMPLEMENTED_ORIGIN"
		}
	}
	if !coreEqual(object(doc["signatures"])["policy"], policy) {
		return "WIRE_SIGNATURE"
	}
	return wireCheck(doc, in, "seallink-assent/1")
}
func contractTermination(in obj) string {
	c := object(in["chain"])
	contract := object(in["contract"])
	doc := object(in["termination"])
	p := payload(doc)
	if !contractOnChain(p, c) || !contractOnChain(contract, c) {
		return "CHAIN_MISMATCH"
	}
	if p["contract_id"] != coreAddr(contract) {
		return "CONTRACT_ID_MISMATCH"
	}
	ref := object(contract["seal"])
	policy := object(ref["script_policy"])
	branch := "issuer_only"
	if policy["kind"] == "branch" {
		branch = map[string]string{"either_of_2": "either_party", "both_of_2": "both_together", "arbiter_or_both": "arbiter"}[str(policy["template"])]
	}
	sig := object(object(doc["signatures"])["policy"])
	ctx := object(p["guardian_context"])
	if ctx != nil {
		if p["termination_branch"] == "arbiter" {
			return "WIRE_SIGNATURE"
		}
		var party obj
		for _, v := range list(contract["parties"]) {
			m := object(v)
			if m["ward_origin_id"] == ctx["origin_id"] {
				party = m
				break
			}
		}
		if party == nil {
			return "WIRE_SIGNATURE"
		}
		if e := contractWard(in, party, doc, coreInt(c["tip_height"], -1)); e != "" {
			return e
		}
	} else {
		ok := false
		if p["termination_branch"] == "arbiter" {
			mod := object(contract["moderation"])
			ok = sig != nil && (coreEqual(contract["arbiter_signing_policy"], sig) || (mod["moderator_key"] != nil && coreEqual(corePolicy1(mod["moderator_key"]), sig)))
		} else {
			for _, v := range list(contract["parties"]) {
				m := object(v)
				if sig != nil && coreEqual(m["signing_policy"], sig) {
					ok = true
				}
			}
		}
		if !ok {
			return "WIRE_SIGNATURE"
		}
		if e := wireCheck(doc, in, "seallink-termination/1"); e != "" {
			return e
		}
	}
	if p["termination_branch"] != branch {
		return "CONTRACT_TERMS_MISMATCH"
	}
	if id := in["spend_txid"]; id != nil {
		tx := contractTx(in, id)
		if !contractFrame(tx, "0x08", ledgerHex(coreTag(p))) || (!contractSpends(tx, ref) && contractOutput(in, ref)["spent_by_txid"] != id) {
			return ledgerBadFrame
		}
	}
	return ""
}

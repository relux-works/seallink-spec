package main

import (
	"encoding/hex"
	"fmt"
	"slices"
)

// The transaction index in a ChainView is untrusted until its block hash has
// been cross-checked against the observed active chain (SPEC-02 §1.2).
func logAnchor(in, doc obj, txid, action string) (obj, uint64, string) {
	c := object(in["chain"])
	tx := object(object(c["txs"])[txid])
	h, ok := uintVal(tx["confirmed_height"])
	if tx == nil || !ok || h > num(c["tip_height"]) {
		return nil, 0, "CRED_ANCHOR_MISSING"
	}
	frame, code := coreTxFrame(tx, &h)
	if code != "" {
		return nil, 0, code
	}
	if frame["action"] != action || frame["commitment"] != coreAddr(doc) {
		return nil, 0, "CRED_ANCHOR_MISSING"
	}
	return tx, h, logConfirm(in, tx)
}
func logConfirm(in, tx obj) string {
	c := object(in["chain"])
	height, ok := uintVal(tx["confirmed_height"])
	if !ok {
		return "CRED_ANCHOR_MISSING"
	}
	hash, ok := tx["block_hash"].(string)
	if !ok || !coreHex(hash, 32) {
		return "CHAIN_UNHEALTHY"
	}
	active, ok := uintVal(object(c["blocks"])[hash])
	if !ok {
		return "CHAIN_UNHEALTHY"
	}
	if active != height || height > num(c["tip_height"]) {
		return "CRED_ANCHOR_MISSING"
	}
	if num(c["tip_height"])-height+1 < max(uint64(1), num(in["operator_min_depth"]), num(in["required_depth"])) {
		return "CHAIN_DEPTH_INSUFFICIENT"
	}
	return ""
}
func logChain(in, p obj) string {
	c := object(in["chain"])
	if p["network"] != c["network"] || p["genesis"] != c["genesis"] {
		return "CHAIN_MISMATCH"
	}
	return coreObserve(in)
}
func logSubject(in, p obj, h uint64) (string, bool) {
	s := object(p["subject"])
	switch s["mode"] {
	case "key":
		return "ADMIT", true
	case "name":
		a := corePinInputs(in, object(s["name_pin"]))
		if p["lifecycle"] != "revocable" {
			a["at_height"] = jNumber(h)
		}
		v, code := coreName(a)
		if code != "" {
			return code, true
		}
		return coreOriginGate(a, v, false)
	case "origin":
		b := object(in["origin_bundle"])
		if b == nil || coreAddr(payload(object(b["origin"]))) != s["origin_id"] {
			return "ORIGIN_UNVERIFIED", true
		}
		a := shallow(in)
		if p["lifecycle"] != "revocable" {
			a["at_height"] = jNumber(h)
			a["historical_existence_only"] = true
		}
		v, ok := coreOrigin(a)
		if v == "ADMIT_AUTONOMOUS" || v == "ADMIT_WARD" {
			return "ADMIT", true
		}
		return v, ok
	default:
		return "WIRE_MEMBER", true
	}
}
func logClosure(j obj, kind, id string) string {
	find := func(b obj) string {
		s := object(b["subject"])
		if s["subject_kind"] != kind {
			return ""
		}
		field := "subject_id"
		if kind == "log" {
			field = "log_id"
		}
		if s[field] == id {
			return str(b["cause"])
		}
		return ""
	}
	for _, v := range object(j["closures"]) {
		if code := find(object(v)); code != "" {
			return code
		}
	}
	for _, field := range []string{"initial_entries", "entries"} {
		for _, v := range list(j[field]) {
			e := object(v)
			if e["kind"] == "closure" {
				if code := find(object(e["body"])); code != "" {
					return code
				}
			}
		}
	}
	return ""
}
func logItem(in obj, kind string) (string, bool) {
	name, role, action := "credential", "cred", "0x09"
	switch kind {
	case "notary_act":
		name, role, action = "notary", "notary", "0x04"
	case "release":
		name, role = "release", "release"
	}
	doc := object(in[name])
	if doc == nil && kind == "notary_act" {
		doc = object(in["notary_act"])
	}
	if code := wireCheck(doc, in, "seallink-"+name+"/1"); code != "" {
		return code, true
	}
	p := payload(doc)
	c := object(in["chain"])
	if kind == "credential" && in["supported_kinds"] != nil && !slices.Contains(stringList(in["supported_kinds"]), str(p["credential_kind"])) {
		return "WIRE_TYPE", true
	}
	if code := logChain(in, p); code != "" {
		return code, true
	}
	if kind == "release" || p["act_kind"] == "artifact-notarization" {
		a := object(p["artifact_identity"])
		if kind == "notary_act" {
			a = object(object(p["details"])["artifact_identity"])
		}
		if p["target_sha256"] != hex.EncodeToString(wireArtifactID(a)) {
			return "WIRE_MEMBER", true
		}
	}
	var h uint64
	if p["lifecycle"] == "log_tracked" {
		if code := logClosure(object(in["journal"]), "log", str(p["log_id"])); code != "" {
			return code, true
		}
		ctx := object(in["log_ctx"])
		if ctx == nil {
			return "CHAIN_FRAME_INVALID", true
		}
		height, code := logTracked(in, doc, ctx, role)
		if code != "" {
			return code, true
		}
		h = height
	} else {
		_, height, code := logAnchor(in, doc, str(in["anchor_txid"]), action)
		if code != "" {
			return code, true
		}
		h = height
	}
	if kind == "credential" {
		if v, ok := logSubject(in, p, h); !ok || v != "ADMIT" {
			return v, ok
		}
	}
	pin := object(p["issuer"])
	if kind == "notary_act" {
		pin = object(p["notary"])
	}
	a := shallow(in)
	a["resolve_at_tip"] = p["lifecycle"] == "revocable"
	if kind == "credential" {
		a["origin_bundle"] = in["issuer_origin_bundle"]
	}
	if v, ok := coreIssuer(a, doc, pin, role, h); !ok || v != "ADMIT" {
		return v, ok
	}
	if kind == "credential" {
		tip := num(c["tip_height"])
		end, hasEnd := uintVal(p["not_after_height"])
		until, hasUntil := uintVal(p["not_after_unix"])
		if tip < num(p["not_before_height"]) || (hasEnd && tip >= end) || (hasUntil && num(c["now"]) >= until) {
			return "CRED_WINDOW_CLOSED", true
		}
	}
	if j := object(in["journal"]); j != nil {
		if code := continuity(j); code != "" {
			return code, true
		}
		if code := logClosure(j, "credential", coreAddr(p)); code != "" {
			return code, true
		}
	}
	if p["lifecycle"] == "revocable" {
		a := shallow(in)
		seal := object(p["revocation_seal"])
		withdrawAction := "0x0a"
		if kind == "notary_act" {
			seal = object(p["notary_seal"])
			withdrawAction = "0x05"
		}
		a["seal"] = seal
		status, ok := coreSeal(a, false)
		if !ok {
			return status, ok
		}
		if status == "SEAL_SPENT" {
			txs := object(c["txs"])
			funding := object(txs[str(seal["txid"])])
			out := object(object(funding["outputs"])[fmt.Sprint(seal["vout"])])
			spender := object(txs[str(out["spent_by_txid"])])
			frame, code := coreTxFrame(spender, nil)
			if code != "" {
				return code, true
			}
			if frame["action"] == withdrawAction {
				if wd := object(in["withdrawal_doc"]); wd != nil {
					if code := wireCheck(wd, in, "seallink-credential-withdrawal/1"); code != "" {
						return code, true
					}
					if wd["credential_id"] != coreAddr(p) || frame["commitment"] != hex.EncodeToString(coreTag(wd)) {
						return "CHAIN_FRAME_INVALID", true
					}
				}
				if j := object(in["journal"]); j != nil {
					if code := logConfirm(in, spender); code != "" {
						return "SEAL_SPENT", true
					}
					body := obj{"subject": obj{"subject_kind": "credential", "subject_id": coreAddr(p)}, "cause": "CRED_REVOKED_FOR_CAUSE", "observed_at": c["now"], "observed_height": spender["confirmed_height"]}
					if code := appendJournal(in, j, "closure", body); code != "" {
						return code, true
					}
				}
				return "CRED_REVOKED_FOR_CAUSE", true
			}
		}
		if status != "ADMIT" {
			return status, true
		}
	}
	if kind == "notary_act" {
		details := object(p["details"])
		if expected := in["expected_notary_name"]; expected != nil && pin["name"] != expected {
			return "NOTARY_REQUIRED", true
		}
		if allowed := list(in["allowed_notaries"]); allowed != nil {
			found := false
			for _, v := range allowed {
				np := object(v)
				if pin["name"] == np["name"] && coreEqual(pin["registration"], np["registration"]) && coreEqual(pin["owner_policy"], np["owner_policy"]) {
					found = true
					break
				}
			}
			if !found {
				return "NOTARY_REQUIRED", true
			}
		}
		if target := object(in["expected_child_binding"]); target != nil {
			if p["act_kind"] != "child-within-parent" {
				return "NOTARY_REQUIRED", true
			}
			for _, k := range []string{"child_grant_id", "parent_grant_id", "ordinal"} {
				if !coreEqual(target[k], details[k]) {
					return "NOTARY_REQUIRED", true
				}
			}
		}
		if co := object(in["contract_obj"]); co != nil && p["act_kind"] == "contract-ruling" {
			if code := wireCheck(co, in, "seallink-contract/1"); code != "" {
				return code, true
			}
			contract := payload(co)
			if coreAddr(contract) != details["contract_id"] {
				return "CONTRACT_ID_MISMATCH", true
			}
			for _, idx := range list(details["disclosed_clause_indices"]) {
				if num(idx) >= uint64(len(list(contract["clause_commitments"]))) {
					return "CONTRACT_TERMS_MISMATCH", true
				}
			}
		}
	}
	return "ADMIT", true
}

// Materialize the runner's initial {kind,body} records as ordinary entries
// before evaluating the case, retaining only complete wire-valid progress.
func logPrepareJournal(in, j obj) string {
	initial := list(j["initial_entries"])
	if len(initial) == 0 {
		return ""
	}
	if num(j["pos"]) != 0 || len(list(j["entries"])) > 0 {
		return "UNIMPLEMENTED_COMBINED_JOURNAL_SEEDS"
	}
	scratch := shallow(j)
	delete(scratch, "initial_entries")
	opts := shallow(in)
	delete(opts, "external_witness")
	for _, v := range initial {
		e := object(v)
		if code := appendJournal(opts, scratch, str(e["kind"]), object(e["body"])); code != "" {
			return code
		}
	}
	delete(j, "initial_entries")
	for k, v := range scratch {
		j[k] = v
	}
	return ""
}
func logRunner(r string, in obj) (string, bool) {
	switch r {
	case "credential", "release", "notary_act", "log_checkpoint", "log_fraud":
		if code := logPrepareJournal(in, object(in["journal"])); code != "" {
			return code, true
		}
	default:
		return "", false
	}
	switch r {
	case "credential", "release", "notary_act":
		return logItem(in, r)
	case "log_checkpoint":
		return logStandalone(in), true
	case "log_fraud":
		return logFraud(in), true
	}
	return "", false
}

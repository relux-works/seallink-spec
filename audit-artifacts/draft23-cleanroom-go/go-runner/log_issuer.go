package seallink

import (
	"encoding/hex"
	"maps"
)

// VerifyHistoricalIssuer authenticates a role signature against the requested
// registration, then scans confirmed owner-authored breaks through the tip.
func VerifyHistoricalIssuer(in M, modules []string, root string, j *FencedJournal) Result {
	return verifyHistoricalIssuer(in, modules, root, j, false)
}

func verifyHistoricalIssuer(in M, modules []string, root string, j *FencedJournal, deferLiveRole bool) Result {
	ch, env, pin := Obj(in["chain"]), Obj(in["envelope"]), Obj(in["issuer_pin"])
	opts := maps.Clone(in)
	if opts == nil {
		opts = M{}
	}
	opts["name"] = pin["name"]
	opts["expected_owner_policy"] = pin["owner_policy"]
	opts["expected_registration"] = pin["registration"]
	if !deferLiveRole {
		opts["check_role"] = in["role"]
		opts["presented_role_policy"] = pin["role_policy"]
	}
	h := lNum(in["anchor_height"])
	if h < 0 || h > lNum(ch["tip_height"]) {
		return refused("NAME_HISTORY_UNAVAILABLE")
	}
	if in["resolve_at_tip"] != true {
		opts["at_height"] = h
	}
	if c := resolveNameCode(opts, modules, root, j); c != "" {
		return refused(c)
	}
	if Obj(pin["role_policy"]) == nil {
		return refused("WIRE_SIGNATURE")
	}
	if code := CryptoEnvelope(env, CryptoOptions{ExpectedPolicy: Obj(pin["role_policy"])}); code != "" {
		return refused(code)
	}
	name := Str(pin["name"])
	lineage := Obj(Obj(ch["names"])[name])
	if !samePoint(Obj(pin["registration"]), Obj(lineage["registration"])) {
		lineage = nil
		for _, v := range Arr(Obj(ch["name_registrations"])[name]) {
			m := Obj(v)
			if samePoint(Obj(pin["registration"]), Obj(m["registration"])) {
				lineage = m
				break
			}
		}
	}
	if lineage == nil || lineage["history_truncated"] == true || lineage["first_error_height"] != nil {
		return refused("NAME_HISTORY_UNAVAILABLE")
	}
	scope := ChainScope{Str(ch["network"]), Str(ch["genesis"])}
	spine := Obj(env["payload"])["type"] == "seallink-log-checkpoint/1"
	policy := Obj(pin["role_policy"])
	pkID, _ := logJCSHash(policy)
	sub := M{"subject_kind": "role", "name": name, "registration": pin["registration"], "role": in["role"], "policy_sha256": pkID}
	if j != nil {
		if code := j.Check(scope); code != "" {
			return refused(code)
		}
		if old := j.Closure("CRED_ISSUER_CLOSED", sub); !spine && old != nil && h >= Int(Obj(old["subject"])["cutoff_height"]) {
			return refused("CRED_ISSUER_CLOSED")
		}
	}
	var prior *historyEntry
	updates := Arr(lineage["updates"])
	if len(updates) == 0 || len(updates) > 16384 {
		return refused("NAME_HISTORY_UNAVAILABLE")
	}
	first := lNum(Obj(updates[0])["confirmed_height"])
	oid := ""
	target := defaultNum(opts, "at_height", Int(ch["tip_height"]))
	cutoff := int64(-1)
	closureScope := ""
	segmentFloor, closureFloor := int64(-1), int64(-1)
	rootTx := Obj(Obj(ch["txs"])[Str(Obj(Obj(env["payload"])["genesis_seal_outpoint"])["txid"])])
	rootHeight := lNum(rootTx["confirmed_height"])
	knownIDs := map[string]bool{}
	if spine {
		for id := range logKnownIDs(in, Obj(env["payload"])) {
			knownIDs[id] = true
		}
		if j != nil {
			for id := range knownIDs {
				subject := M{"subject_kind": "log_seal", "name": name, "registration": pin["registration"]}
				if id != "" {
					subject["log_id"] = id
				}
				old := j.Closure("CRED_ISSUER_CLOSED", subject)
				if old != nil {
					subject := Obj(old["subject"])
					if subject["min_log_root_height"] != nil {
						if !activeRecord(ch, rootTx) {
							return refused(logBadFrame)
						}
						if rootHeight < Int(subject["min_log_root_height"]) {
							continue
						}
					}
					c := Int(subject["cutoff_height"])
					if cutoff < 0 || c < cutoff {
						cutoff = c
						closureScope = id
						closureFloor = lNum(subject["min_log_root_height"])
					}
				}
			}
		}
	}
	for _, row := range updates {
		u := Obj(row)
		if !activeRecord(ch, u) || prior != nil && lNum(u["confirmed_height"]) < prior.height {
			return refused("NAME_HISTORY_UNAVAILABLE")
		}
		entry, code := readHistoryEntry(name, u, prior, false, root)
		if code != "" {
			return refused(code)
		}
		if prior != nil && custodyBroken(u, prior.update) {
			segmentFloor = entry.height
			if in["require_custody_chain"] == true {
				return refused("NAME_WRITER_UNVERIFIED")
			}
		}
		prior = &entry
		if !entry.writer {
			continue
		}
		if origin := Str(Obj(entry.value["link"])["origin"]); entry.height <= target && origin != "" {
			if oid != "" && origin != oid {
				return refused("ORIGIN_UNVERIFIED")
			}
			oid = origin
		}
		// Only 0x0b carries retroactive semantics. A later forward-only
		// frame cannot change the validity of a previously anchored item.
		if entry.height > target && !logMayBreak(u) && !logMayBreak(Obj(Obj(ch["txs"])[Str(u["txid"])])) {
			continue
		}
		f, c := nameFrame(ch, u)
		if c != "" {
			return refused(c)
		}
		if upper, ok := in["__role_break_confirmed_through"].(int64); ok && entry.height > upper && !spine {
			continue
		}
		if f["action"] != "0x0b" {
			continue
		}
		hc := Int(f["h_c"])
		if segmentFloor >= 0 && hc < segmentFloor {
			continue
		}
		if hc < first || hc > entry.height {
			return refused(logBadFrame)
		}
		spent := Obj(u["prev_input"])
		doc := M{"type": "seallink-credential-break/1", "genesis": ch["genesis"], "issuer": M{"name": name, "registration": pin["registration"]},
			"role": in["role"], "compromised_policy": policy, "name_input": M{"txid": spent["txid"], "vout": spent["vout"]}, "h_c": hc}
		matches := func() bool {
			b, err := Canonical(doc)
			return err == nil && f["commitment"] == hex.EncodeToString(taggedBytes("seallink-credential-break/1", b))
		}
		if spine {
			delete(doc, "compromised_policy")
			doc["role"] = "log_seal"
			for id := range knownIDs {
				delete(doc, "log_id")
				if id != "" {
					doc["log_id"] = id
				}
				if matches() && (cutoff < 0 || hc < cutoff) {
					if segmentFloor >= 0 {
						if !activeRecord(ch, rootTx) {
							return refused(logBadFrame)
						}
						if rootHeight < segmentFloor {
							continue
						}
					}
					cutoff, closureFloor = hc, segmentFloor
					closureScope = id
				}
			}
		} else if matches() && (cutoff < 0 || hc < cutoff) {
			cutoff = hc
		}

	}
	if ptr, ok := in["__freeze_cutoff"].(*int64); spine && ok {
		*ptr = cutoff
	}

	if cutoff >= 0 && h >= cutoff {
		if j != nil {
			if spine {
				sub = M{"subject_kind": "log_seal", "name": name, "registration": pin["registration"]}
				if closureFloor >= 0 {
					sub["min_log_root_height"] = closureFloor
				}
				if closureScope != "" {
					sub["log_id"] = closureScope
				}
			}
			body := M{"cause": "CRED_ISSUER_CLOSED", "observed_at": ch["now"], "subject": maps.Clone(sub)}
			Obj(body["subject"])["cutoff_height"] = cutoff
			if code := j.RecordClosure(scope, body, root); code != "" {
				return refused(code)
			}
		}
		return refused("CRED_ISSUER_CLOSED")
	}
	return logIssuerOrigin(in, pin, oid, h, modules, root, j)
}

func logIssuerOrigin(in, pin M, oid string, h int64, modules []string, root string, j *FencedJournal) Result {
	if oid != "" {
		bundle := Obj(in["origin_bundle"])
		if byID := Obj(Obj(in["origin_bundles_by_oid"])[oid]); byID != nil {
			bundle = byID
		}
		o := Obj(bundle["origin"])
		id, err := logJCSHash(Obj(o["payload"]))
		if len(o) == 0 || err != nil || id != oid || logWire(o, "seallink-origin/1", modules, root) != "" {
			return refused("ORIGIN_UNVERIFIED")
		}
		gate := maps.Clone(in)
		gate["origin_bundle"] = bundle
		delete(gate, "historical_existence_only")
		if in["resolve_at_tip"] != true {
			gate["at_height"] = h
		} else {
			delete(gate, "at_height")
		}
		result, active := VerifyOriginJournal(gate, modules, root, j)
		if result.Verdict == "ADMIT_WARD" {
			return refused("WARD_AUTONOMOUS_FORBIDDEN")
		}
		if result.Verdict != "ADMIT_AUTONOMOUS" {
			return result
		}
		if !sameNamePolicy(pin, active) {
			return refused("ORIGIN_BINDING_INVALID")
		}

	}
	return Result{Verdict: "ADMIT"}
}

func logMayBreak(tx M) bool {
	check := func(v any) bool {
		raw, ok := lBytes(v)
		return ok && len(raw) >= 7 && string(raw[:7]) == "\x6a\x05SLNK\x0b"
	}
	if check(tx["opreturn_hex"]) {
		return true
	}
	for _, raw := range Arr(tx["opreturns"]) {
		if check(Obj(raw)["script_pubkey_hex"]) {
			return true
		}
	}
	for _, raw := range Obj(tx["outputs"]) {
		if check(Obj(raw)["script_pubkey_hex"]) {
			return true
		}
	}
	return false
}

// Includes the unscoped issuer freeze in addition to every authenticated lineage ID.
func logKnownIDs(in, p M) map[string]bool {
	ids := map[string]bool{"": true, Str(p["log_id"]): true}
	if lineage, ok := in["__seal_lineage"].(map[string]bool); ok {
		for id := range lineage {
			ids[id] = true
		}
		return ids
	}
	if a := Obj(in["trusted_epoch_anchor"]); a != nil {
		for _, k := range []string{"log_id", "root_log_id", "predecessor_log_id"} {
			ids[Str(a[k])] = true
		}
		for _, ancestor := range Arr(a["ancestor_log_ids"]) {
			ids[Str(ancestor)] = true
		}
	}
	return ids
}

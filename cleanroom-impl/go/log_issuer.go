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
	for _, row := range updates {
		u := Obj(row)
		if !activeRecord(ch, u) || prior != nil && lNum(u["confirmed_height"]) < prior.height {
			return refused("NAME_HISTORY_UNAVAILABLE")
		}
		entry, code := readHistoryEntry(name, u, prior, false, root)
		if code != "" {
			return refused(code)
		}
		prior = &entry
		if !entry.writer {
			if in["require_custody_chain"] == true {
				return refused("NAME_WRITER_UNVERIFIED")
			}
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
		if f["action"] != "0x0b" {
			continue
		}
		hc := Int(f["h_c"])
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
			if !matches() {
				doc["log_id"] = Obj(env["payload"])["log_id"]
			}
		}
		if matches() && (cutoff < 0 || hc < cutoff) {
			cutoff = hc
		}
	}
	if ptr, ok := in["__freeze_cutoff"].(*int64); spine && ok {
		*ptr = cutoff
	}

	if cutoff >= 0 && h >= cutoff {
		if j != nil && !spine {
			body := M{"cause": "CRED_ISSUER_CLOSED", "observed_at": ch["now"], "subject": maps.Clone(sub)}
			Obj(body["subject"])["cutoff_height"] = cutoff
			if code := j.RecordClosure(scope, body, root); code != "" {
				return refused(code)
			}
		}
		return refused("CRED_ISSUER_CLOSED")
	}
	if oid != "" {
		bundle := Obj(in["origin_bundle"])
		o := Obj(bundle["origin"])
		id, err := logJCSHash(Obj(o["payload"]))
		if len(o) == 0 || err != nil || id != oid {
			return refused("ORIGIN_UNVERIFIED")
		}
		gate := maps.Clone(in)
		gate["historical_existence_only"] = in["resolve_at_tip"] != true
		if gate["historical_existence_only"] == true {
			gate["at_height"] = h
		} else {
			delete(gate, "at_height")
		}
		result, active := VerifyOriginJournal(gate, modules, root, j)
		if result.Verdict != "ADMIT_AUTONOMOUS" && result.Verdict != "ADMIT_WARD" {
			return result
		}
		if gate["historical_existence_only"] != true && !sameNamePolicy(pin, active) {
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

// Raw genesis evidence has no parseable checkpoint to identify the author.
// Bind the log ID to a locally observed registration before scanning its
// writer-verified history for either scope of owner freeze.
func logRawSealCutoff(ch M, line originLine, p M, root string) (int64, string) {
	if !line.complete(Int(ch["tip_height"])) || len(line.updates()) == 0 || len(line.updates()) > 16384 {
		return 0, "NAME_HISTORY_UNAVAILABLE"
	}
	first := Int(line.first()["confirmed_height"])
	cutoff := int64(-1)
	var prior *historyEntry
	for _, row := range line.updates() {
		u := Obj(row)
		if !activeRecord(ch, u) || prior != nil && lNum(u["confirmed_height"]) < prior.height {
			return 0, "NAME_HISTORY_UNAVAILABLE"
		}
		entry, code := readHistoryEntry(line.name, u, prior, false, root)
		if code != "" {
			return 0, code
		}
		prior = &entry
		if !entry.writer {
			continue
		}
		f, code := nameFrame(ch, u)
		if code != "" {
			return 0, code
		}
		if f["action"] != "0x0b" {
			continue
		}
		hc := Int(f["h_c"])
		if hc < first || hc > entry.height {
			return 0, logBadFrame
		}
		prev := Obj(u["prev_input"])
		doc := M{"type": "seallink-credential-break/1", "genesis": ch["genesis"], "issuer": p["issuer"], "name_input": M{"txid": prev["txid"], "vout": prev["vout"]}, "h_c": hc, "role": "log_seal"}
		for _, scope := range []string{"", Str(p["log_id"])} {
			if scope != "" {
				doc["log_id"] = scope
			}
			data, e := Canonical(doc)
			if e != nil {
				return 0, logBadFrame
			}
			if f["commitment"] == hex.EncodeToString(taggedBytes("seallink-credential-break/1", data)) && (cutoff < 0 || hc < cutoff) {
				cutoff = hc
			}
		}
	}
	return cutoff, ""
}

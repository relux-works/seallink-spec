package main

import (
	"fmt"
)

const inactiveGuardian = "GUARDIAN_INACTIVE"

func contractPoint(txid any, vout any) obj { return obj{"txid": txid, "vout": vout} }
func contractSlot(roster obj, slot any) obj {
	for _, v := range list(roster["slots"]) {
		m := object(v)
		if coreEqual(slot, m["slot"]) {
			return m
		}
	}
	return nil
}
func contractMatchesScript(out, policy obj) bool {
	spk, _, code := ledgerCompile(policy)
	return code == "" && out["script_pubkey_hex"] == ledgerHex(spk)
}
func contractGuardianRecord(b obj, ref obj, commit any) obj {
	for _, v := range list(b["guardian_records"]) {
		doc := object(v)
		if coreAddr(doc) == commit && coreSamePoint(ref, object(payload(doc)["prev_outpoint"])) {
			return doc
		}
	}
	return nil
}
func contractAnchorDepth(in, tx obj, h int64) bool {
	at := coreInt(tx["confirmed_height"], -1)
	dep := coreInt(in["operator_min_depth"], 1)
	return at >= 0 && at <= h && h-at+1 >= dep
}
func contractRoster(in, b, origin obj, h int64) (obj, any, int64, string) {
	active := object(origin["guardian_policy"])
	point := object(active["roster_seal"])
	var tid any
	var effective int64
	for steps := 0; steps < 256; steps++ {
		out := contractOutput(in, point)
		next := out["spent_by_txid"]
		if next == nil {
			return active, tid, effective, ""
		}
		tx := contractTx(in, next)
		at := coreInt(tx["confirmed_height"], -1)
		if at < 0 || at > h {
			return active, tid, effective, ""
		}
		f, code := coreTxFrame(tx, nil)
		if code != "" || f["action"] != "0x0f" {
			return nil, nil, 0, "ORIGIN_STATUS_INCOMPLETE"
		}
		var rec obj
		for _, v := range list(b["roster_records"]) {
			if coreAddr(v) == f["commitment"] {
				rec = object(v)
				break
			}
		}
		if rec == nil {
			return nil, nil, 0, "ORIGIN_STATUS_INCOMPLETE"
		}
		r := payload(rec)
		if r["origin_id"] != coreAddr(origin) || !coreSamePoint(object(r["prev_roster_outpoint"]), point) || coreInt(r["revision"], -1) != coreInt(active["revision"], -1)+1 || !coreEqual(r["prev_revision"], active["revision"]) {
			return nil, nil, 0, "ORIGIN_STATUS_INCOMPLETE"
		}
		delay := coreInt(r["effective_delay_blocks"], -1)
		if delay < coreInt(object(origin["guardian_policy"])["appointment_delay_blocks"], 0) {
			return nil, nil, 0, inactiveGuardian
		}
		if at+delay > h {
			return active, tid, effective, ""
		}
		if wireCheck(rec, in, "seallink-guardian-roster/1") != "" || !coreEqual(r["issuer"], origin["issuer"]) || !coreEqual(object(rec["signatures"])["policy"], object(origin["issuer"])["role_policy"]) {
			return nil, nil, 0, inactiveGuardian
		}
		point = contractPoint(next, r["next_roster_vout"])
		if !contractMatchesScript(contractOutput(in, point), object(r["next_roster_policy"])) {
			return nil, nil, 0, inactiveGuardian
		}
		active = r
		tid = next
		effective = at + delay
	}
	return nil, nil, 0, "ORIGIN_STATUS_INCOMPLETE"
}

type contractGuardian struct {
	pin, policy obj
	record      obj
	nameValue   obj
}

func contractGuardianState(in, b, origin, roster, slot, entry obj, rosterTx any, effective, h int64) (contractGuardian, string) {
	invalid := contractGuardian{}
	ref := object(slot["vacant_utxo"])
	if slot["action"] == "new_vacant" {
		ref = contractPoint(rosterTx, slot["new_vacant_vout"])
	}
	if slot["action"] == "retain_active" || slot["action"] == "retain_vacant" {
		return invalid, "UNIMPLEMENTED_GUARDIAN_CARRY"
	}
	old := contractOutput(in, ref)
	txid := old["spent_by_txid"]
	tx := contractTx(in, txid)
	if !contractAnchorDepth(in, tx, h) || coreInt(tx["confirmed_height"], -1) < effective {
		return invalid, inactiveGuardian
	}
	f, e := coreTxFrame(tx, nil)
	if e != "" {
		return invalid, inactiveGuardian
	}
	rec := contractGuardianRecord(b, ref, f["commitment"])
	if rec == nil {
		return invalid, inactiveGuardian
	}
	g := payload(rec)
	pin := object(g["guardian"])
	subject := coreAddr(origin)
	if g["origin_id"] != subject || !coreEqual(g["revision"], roster["revision"]) || !coreEqual(g["slot"], entry["slot"]) || pin["name"] != entry["guardian_name"] || !coreEqual(g["issuer"], origin["issuer"]) || !coreEqual(object(rec["signatures"])["policy"], object(origin["issuer"])["role_policy"]) || wireCheck(rec, in, "seallink-guardian/1") != "" {
		return invalid, inactiveGuardian
	}
	t := object(g["term"])
	now := coreInt(in["anchor_time"], coreInt(object(in["chain"])["now"], -1))
	if t["mode"] == "calendar" {
		end := coreInt(t["not_after_unix"], -1)
		if h >= coreInt(t["ceiling_height"], -1) || now >= end || end > coreInt(b["opened_majority_unix"], 1<<53) {
			return invalid, inactiveGuardian
		}
	}
	active := contractPoint(txid, g["active_vout"])
	switch g["activation_mode"] {
	case "initial":
		if f["action"] != "0x12" || coreInt(roster["revision"], -1) != 1 {
			return invalid, inactiveGuardian
		}
		d := object(object(b["initial_guardian_disclosures"])[fmt.Sprint(slot["slot"])])
		if !coreEqual(d["name_pin"], pin) || ledgerHex(wireTag("seallink-clause/1", ledgerBytes(d["salt_hex"]), wireJCS(pin))) != slot["initial_guardian_commitment"] {
			return invalid, inactiveGuardian
		}
	case "appointed":
		if f["action"] != "0x0d" {
			return invalid, inactiveGuardian
		}
		pending := contractPoint(txid, g["pending_vout"])
		out := contractOutput(in, pending)
		next := out["spent_by_txid"]
		act := contractTx(in, next)
		delay := coreInt(g["effective_delay_blocks"], -1)
		policy := object(g["pending_policy"])
		spk, wit, code := ledgerCompile(policy)
		if code != "" || out["script_pubkey_hex"] != ledgerHex(spk) || !contractFrame(act, "0x0e", coreAddr(g)) || !contractAnchorDepth(in, act, h) || coreInt(act["confirmed_height"], -1) < coreInt(tx["confirmed_height"], 0)+delay {
			return invalid, inactiveGuardian
		}
		csv := false
		for _, item := range list(act["inputs"]) {
			ip := object(item)
			if ip["prev_txid"] != txid || !coreEqual(ip["prev_vout"], pending["vout"]) {
				continue
			}
			w := list(ip["witness"])
			seq := coreInt(ip["sequence"], -1)
			if len(w) == 4 && !contractCastBool(ledgerBytes(w[1])) && !contractCastBool(ledgerBytes(w[2])) && w[3] == ledgerHex(wit) && coreDER(w[0]) && seq >= 0 && seq&0x80400000 == 0 && (seq&65535) >= delay {
				csv = true
			}
		}
		if !csv {
			return invalid, inactiveGuardian
		}
		active = contractPoint(next, ledgerNumber(0))
	default:
		return invalid, inactiveGuardian
	}
	out := contractOutput(in, active)
	if !contractMatchesScript(out, object(g["active_policy"])) {
		return invalid, inactiveGuardian
	}
	if spent := out["spent_by_txid"]; spent != nil {
		sp := contractTx(in, spent)
		height := coreInt(sp["confirmed_height"], -1)
		if height >= 0 && height <= h || in["anchor_height"] == nil && height < 0 {
			return invalid, inactiveGuardian
		}
	}
	if in["anchor_height"] == nil && out["mempool_spender_txid"] != nil {
		return invalid, inactiveGuardian
	}
	for _, v := range object(object(in["journal"])["closures"]) {
		r := object(v)
		s := object(r["subject"])
		if s["subject_kind"] == "guardian_slot" && s["origin_id"] == subject && coreEqual(s["slot"], slot["slot"]) && coreSamePoint(object(s["outpoint"]), active) && coreInt(r["observed_height"], 0) <= h {
			return invalid, inactiveGuardian
		}
	}
	ni := corePinInputs(in, pin)
	ni["at_height"] = in["anchor_height"]
	val, code := coreName(ni)
	if code != "" || object(val["link"])["grant"] == nil {
		return invalid, inactiveGuardian
	}
	// Incoming guardian must have actually assented to this appointment.
	accepted := false
	for _, a := range list(b["guardian_assents"]) {
		env := object(a)
		p := payload(env)
		if p["target_type"] != "seallink-guardian/1" || p["target_id"] != coreAddr(g) || p["party_name"] != pin["name"] {
			continue
		}
		issued := coreInt(p["issued_at"], -1)
		expiry := coreInt(p["expires_at"], -1)
		if issued < 0 || expiry <= issued || expiry-issued > 259200 || wireCheck(env, in, "seallink-assent/1") != "" {
			continue
		}
		// Incoming signer policy is bound at appointment height.
		at := corePinInputs(in, pin)
		at["at_height"] = tx["confirmed_height"]
		at["check_role"] = "grant"
		at["presented_role_policy"] = object(env["signatures"])["policy"]
		if _, e := coreName(at); e == "" {
			accepted = true
			break
		}
	}
	if !accepted {
		return invalid, inactiveGuardian
	}
	return contractGuardian{pin: pin, policy: object(object(entry["signatures"])["policy"]), record: g, nameValue: val}, ""
}
func contractCastBool(v []byte) bool {
	for i, b := range v {
		if b != 0 {
			return i != len(v)-1 || b != 0x80
		}
	}
	return false
}
func contractWard(in, party, doc obj, h int64) string {
	oid := party["ward_origin_id"]
	b := contractBundle(in, oid)
	origin := payload(object(b["origin"]))
	if b == nil || coreAddr(origin) != oid {
		return "ORIGIN_UNVERIFIED"
	}
	p := payload(doc)
	ctx := object(p["guardian_context"])
	g := list(doc["guardian_approvals"])
	pin := object(party["name_pin"])
	binding := object(b["name_binding"])
	if ctx == nil || g == nil {
		return "WARD_AUTONOMOUS_FORBIDDEN"
	}
	if ctx["origin_id"] != oid || ctx["ward_name"] != binding["name"] {
		return "ORIGIN_UNVERIFIED"
	}
	for _, k := range []string{"name", "registration", "owner_policy"} {
		if !coreEqual(pin[k], binding[k]) {
			return "ORIGIN_BINDING_INVALID"
		}
	}
	if object(origin["guardian_policy"]) == nil {
		return "GUARDIAN_QUORUM_UNMET"
	}
	ar := shallow(in)
	ar["origin_bundle"] = b
	ar["at_height"] = in["anchor_height"]
	originCode, complete := coreOrigin(ar)
	if complete && originCode != "ADMIT_WARD" {
		if originCode == "ADMIT_AUTONOMOUS" {
			return "GUARDIAN_QUORUM_UNMET"
		}
		return originCode
	}
	roster, txid, effective, code := contractRoster(in, b, origin, h)
	if code != "" {
		return code
	}
	if !coreEqual(ctx["revision"], roster["revision"]) {
		return "GUARDIAN_QUORUM_UNMET"
	}
	var previous int64
	seen := map[string]bool{}
	var guardians []contractGuardian
	for _, v := range g {
		e := object(v)
		n := coreInt(e["slot"], -1)
		if n <= previous {
			return "WIRE_SIGNATURE"
		}
		previous = n
		if !coreEqual(e["revision"], ctx["revision"]) {
			return "GUARDIAN_QUORUM_UNMET"
		}
	}
	for _, v := range g {
		e := object(v)
		slot := contractSlot(roster, e["slot"])
		if slot == nil {
			return inactiveGuardian
		}
		state, code := contractGuardianState(in, b, origin, roster, slot, e, txid, effective, h)
		if code != "" {
			return code
		}
		reg := "pin:" + str(state.pin["name"]) + ":" + coreRegKey(object(state.pin["registration"]))
		if seen[reg] {
			return inactiveGuardian
		}
		seen[reg] = true
		for _, s := range list(object(e["signatures"])["sigs"]) {
			pk := "key:" + str(object(s)["pk"])
			if seen[pk] {
				return inactiveGuardian
			}
			seen[pk] = true
		}
		guardians = append(guardians, state)
	}
	for _, s := range guardians {
		if coreRoleHash(object(s.nameValue["link"])["grant"]) != coreAddr(s.policy) {
			return "WIRE_SIGNATURE"
		}
		if e := coreBreak(in, s.pin, s.policy, "grant", uint64(h)); e != "" {
			return e
		}
	}
	if code := wireCheck(doc, in, str(p["type"])); code != "" {
		return code
	}
	q := object(object(roster["quorums"])["contract_assent"])
	den := coreInt(q["den"], 0)
	num := coreInt(q["num"], 0)
	size := coreInt(roster["revision_size"], 0)
	if den == 0 || num == 0 || ctx["event_class"] != "contract_assent" || int64(len(g)) < max(coreInt(q["min"], 0), (size*num+den-1)/max(int64(1), den)) {
		return "GUARDIAN_QUORUM_UNMET"
	}
	if !complete {
		return "UNIMPLEMENTED_ORIGIN_STATE"
	}
	return ""
}

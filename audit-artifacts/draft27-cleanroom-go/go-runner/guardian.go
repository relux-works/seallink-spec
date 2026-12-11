package seallink

import (
	"encoding/hex"
	"maps"
	"strconv"
)

type wardSlot struct {
	state         string
	point         bindingPoint
	height        int64
	record        M
	opening       any
	zeroAuthority bool
}

type wardRoster struct {
	*contractCheck
	bundle, origin, policy M
	id                     string
	floor                  int64
	slots                  map[int64]wardSlot
	guardianPins           []M
}

func branchPair(policy M, template string, a, b any) bool {
	k := Obj(policy["keys"])
	return policy["template"] == template && (sameDoc(k["a"], a) && sameDoc(k["b"], b) || sameDoc(k["a"], b) && sameDoc(k["b"], a))
}

func (g *wardRoster) record(kind, digest string) M {
	for _, v := range Arr(g.bundle[kind]) {
		if objectSHA(v) == digest {
			return Obj(v)
		}
	}
	return nil
}

func (g *wardRoster) authorityRecord(env M, typ string, height int64) string {
	if env == nil {
		return originIncomplete
	}
	if c := g.wire(env, typ); c != "" {
		return c
	}
	p := docPayload(env)
	issuer := Obj(p["issuer"])
	matches := func(pin M) bool {
		return pin != nil && issuer["name"] == pin["name"] && samePoint(Obj(issuer["registration"]), Obj(pin["registration"]))
	}
	if !scoped(p, g.scope) || p["origin_id"] != g.id || !matches(Obj(g.origin["issuer"])) && !matches(Obj(g.origin["capacity_authority"])) {
		return originIncomplete
	}
	if !sameDoc(Obj(env["signatures"])["policy"], issuer["role_policy"]) {
		return "WIRE_SIGNATURE"
	}
	oid, c := authorityHistoryAtSpentSeal(g.chain, g.in, issuer, Obj(issuer["role_policy"]), "cred", height, g.journal, g.modules, g.root)
	if c != "" {
		return c
	}
	return g.actor(oid, issuer, height)
}

func (g *wardRoster) actor(oid string, pin M, height int64) string {
	if oid == "" {
		return ""
	}
	in := maps.Clone(g.in)
	stripOriginAssertions(in)
	in["origin_bundle"] = Obj(g.in["origin_bundles_by_oid"])[oid]
	in["at_height"] = height
	if height != g.height {
		delete(in, "at_time")
	}
	if contentID(docPayload(Obj(Obj(in["origin_bundle"])["origin"]))) != oid {
		return "GUARDIAN_INACTIVE"
	}
	r, active := VerifyOriginJournal(in, g.modules, g.root, g.journal)
	if r.Verdict != "ADMIT_AUTONOMOUS" || !sameNamePolicy(active, pin) {
		return "GUARDIAN_INACTIVE"
	}
	return ""
}

// The incoming assent and the guardian transition each prove their own MTP.
func (g *wardRoster) assentAnchor(assent M, recordID string, height int64) M {
	digest := objectSHA(assent)
	anchors := Obj(g.bundle["guardian_assent_anchors"])
	raw := anchors[recordID]
	if raw == nil {
		raw = anchors[digest]
	}
	txid := Str(raw)
	var proof M
	if desc := Obj(raw); desc != nil {
		txid = Str(desc["txid"])
		proof = Obj(desc["batch_proof"])
	}
	tx := Obj(Obj(g.chain["txs"])[txid])
	h := lNum(tx["confirmed_height"])
	if !activeRecord(g.chain, tx) || h > height || g.in["at_height"] == nil && Int(g.chain["tip_height"])-h+1 < max(int64(1), Int(g.in["operator_min_depth"])) || CheckWitness(g.chain, tx) != "" {
		return nil
	}
	frame, c := txFrame(tx)
	if c != "" {
		return nil
	}
	switch frame["action"] {
	case "0x01":
		if proof == nil && frame["commitment"] == digest {
			return tx
		}
	case "0x02":
		if proof["leaf_digest"] == digest && validBatchProof(proof, Str(frame["commitment"])) {
			return tx
		}
	}
	return nil
}

func (g *wardRoster) cert(s wardSlot, number int64, frame M, tx M, id string) (wardSlot, string) {
	env := g.record("guardian_records", Str(frame["commitment"]))
	h := Int(tx["confirmed_height"])
	if c := g.authorityRecord(env, "seallink-guardian/1", h); c != "" {
		return s, c
	}
	p := docPayload(env)
	initial := frame["action"] == "0x12"
	if p["revision"] != g.policy["revision"] || Int(p["slot"]) != number || originPoint(p["prev_outpoint"]) != s.point {
		return s, originIncomplete
	}
	pin := Obj(p["guardian"])
	active := Obj(p["active_policy"])
	k := Obj(active["keys"])
	disposer := g.policy["disposer_pk"]
	guardian := k["a"]
	if sameDoc(guardian, disposer) {
		guardian = k["b"]
	}
	if !branchPair(active, "either_of_2", disposer, guardian) || !disjointKeys(disposer, guardian) {
		return s, "CHAIN_SCRIPT_UNSUPPORTED"
	}
	policy, index := active, Int(p["active_vout"])
	s.state = "active"
	if initial {
		if g.policy["revision"] == nil || Int(g.policy["revision"]) != 1 || p["activation_mode"] != "initial" || s.opening == nil {
			return s, originIncomplete
		}
		dis := Obj(Obj(g.bundle["initial_guardian_disclosures"])[strconv.FormatInt(number, 10)])
		if dis == nil {
			return s, originIncomplete
		}
		open := maps.Clone(dis)
		open["commitment_hex"] = s.opening
		if open["name_pin"] == nil {
			open["name_pin"] = pin
		}
		if _, ok := traceCommitment(open, "name_pin"); !ok || !sameDoc(pin, open["name_pin"]) {
			return s, "ORIGIN_UNVERIFIED"
		}
	} else {
		if p["activation_mode"] != "appointed" || h < s.height || Int(p["effective_delay_blocks"]) < g.floor {
			return s, "GUARDIAN_INACTIVE"
		}
		policy, index = Obj(p["pending_policy"]), Int(p["pending_vout"])
		keys := Obj(policy["keys"])
		if policy["template"] != "guardian_slot_pending" || !sameDoc(keys["guardian"], guardian) || !sameDoc(keys["disposer"], disposer) || !sameDoc(keys["challenger"], g.policy["challenger_pk"]) || p["effective_delay_blocks"] != policy["delay_blocks"] {
			return s, "CHAIN_SCRIPT_UNSUPPORTED"
		}
		s.state = "pending_delay"
	}
	point := bindingPoint{id, index}
	if spk := originScriptHex(policy); spk == "" || originOutput(g.chain, point)["script_pubkey_hex"] != spk {
		return s, "CHAIN_SCRIPT_UNSUPPORTED"
	}
	if g.bundle["opened_majority_unix"] != nil && Int(Obj(p["term"])["not_after_unix"]) > Int(g.bundle["opened_majority_unix"]) {
		return s, "GUARDIAN_INACTIVE"
	}
	target := contentID(p)
	found := false
	for _, a := range Arr(g.bundle["guardian_assents"]) {
		w := Obj(a)
		ap := docPayload(w)
		if ap["target_id"] != target || ap["target_type"] != "seallink-guardian/1" || ap["party_name"] != pin["name"] || ap["party_role"] != "guardian" {
			continue
		}
		if c := g.wire(w, "seallink-assent/1"); c != "" {
			continue
		}
		issued, expires, anchorTime := lNum(ap["issued_at"]), lNum(ap["expires_at"]), lNum(tx["block_time"])
		if anchorTime < 0 {
			anchorTime = lNum(Obj(g.chain["block_times"])[strconv.FormatInt(h, 10)])
		}
		slack := defaultNum(Obj(g.in["binding_profile"]), "block_time_lag_slack_seconds", 7200)
		assentTime := lNum(g.assentAnchor(w, target, h)["block_time"])
		if assentTime < 0 || issued > assentTime+slack || expires <= assentTime || issued < 0 || anchorTime < 0 || slack < 0 || issued > anchorTime+slack || expires <= anchorTime || expires <= issued || expires-issued > 259200 {
			continue
		}
		oid, c := authorityHistory(g.chain, g.in, pin, Obj(Obj(w["signatures"])["policy"]), "grant", h, g.journal, g.modules, g.root)
		if c != "" {
			continue
		}
		if c = g.actor(oid, pin, h); c != "" {
			continue
		}
		found = true
		break
	}
	g.guardianPins = append(g.guardianPins, pin)
	s.zeroAuthority = !found
	if !found && initial {
		s.state = "zero_authority"
	}
	s.point = point
	s.height = h
	s.record = env
	s.opening = nil
	return s, ""
}

func pointObject(p bindingPoint) M { return M{"txid": p.Tx, "vout": p.N} }

type slotHorizon uint8

const (
	liveSlot slotHorizon = iota
	historicalSlot
	rosterSnapshot
)

func (g *wardRoster) walkSlot(s wardSlot, number, until int64, horizon slotHorizon) (wardSlot, string) {
	journal := g.journal
	if g.in["at_height"] != nil {
		journal = nil
	}
	if s.state == "contested_burned" {
		return s, ""
	}
	for n := 0; ; n++ {
		out := originOutput(g.chain, s.point)
		if out == nil {
			return s, originIncomplete
		}
		id := observedSpender(g.chain, s.point.Tx, s.point.N)
		sub := M{"subject_kind": "guardian_slot", "origin_id": g.id, "slot": number, "outpoint": pointObject(s.point)}
		activeTenure := s.state == "active" || s.state == "zero_authority" || s.state == "halted"
		tx := Obj(Obj(g.chain["txs"])[id])
		if id != "" && tx == nil {
			return s, originIncomplete
		}
		confirmed := tx["confirmed_height"] != nil
		h := Int(tx["confirmed_height"])
		// A later confirmed spend or a present-day mempool spend does not
		// supersede the journal evidence at a historical cutoff.
		if id == "" || confirmed && h > until || !confirmed && horizon != liveSlot {
			if g.journal != nil {
				closure := g.journal.Closure("SEAL_SPENT", sub)
				// At roster carry-over, later confirmation of the same halt
				// supersedes its earlier mempool observation (SPEC-04 §3.5).
				if horizon == rosterSnapshot && confirmed && h > until && closure["spend_txid"] == id {
					return s, ""
				}
				if closure != nil && (horizon == liveSlot || Int(closure["observed_height"]) <= until) {
					if activeTenure {
						s.state = "halted"
					} else {
						s.state = "contested_burned"
					}
					return s, ""
				}
			}
			if id == "" && out["absent_from_utxo"] == true {
				if !activeTenure {
					return s, originIncomplete
				}
				if horizon == liveSlot {
					if journal != nil {
						if c := journal.RecordClosure(g.scope, M{"subject": sub, "cause": "SEAL_SPENT", "observed_at": g.chain["now"], "observed_height": g.chain["tip_height"]}, g.root); c != "" {
							return s, c
						}
					}
					s.state = "halted"
				}
			}
			return s, ""
		}
		if confirmed && h < lNum(Obj(Obj(g.chain["txs"])[Str(g.bundle["origin_anchor_txid"])])["confirmed_height"]) {
			s.state = "contested_burned"
			return s, ""
		}
		if n >= 256 || !originSpends(tx, s.point) ||
			confirmed && !activeRecord(g.chain, tx) ||
			!confirmed && tx["in_mempool"] != true && tx["mempool"] != true {
			return s, originIncomplete
		}
		pol := Obj(g.policy["next_roster_policy"])
		if v := Obj(g.policy["roster_seal"]); v != nil {
			pol = Obj(v["script_policy"])
		}
		next := bindingPoint{id, 0}
		spk := originScriptHex(pol)
		vacantOut := spk != "" && originOutput(g.chain, next)["script_pubkey_hex"] == spk
		if !confirmed || Int(g.chain["tip_height"])-h+1 < max(int64(1), Int(g.in["operator_min_depth"])) {
			if activeTenure {
				s.state = "halted"
				if journal != nil && vacantOut && CheckWitness(g.chain, tx) == "" {
					if c := journal.RecordClosure(g.scope, M{"subject": sub, "cause": "SEAL_SPENT", "observed_at": g.chain["now"], "observed_height": g.chain["tip_height"], "spend_txid": id}, g.root); c != "" {
						return s, c
					}
				}
			}
			return s, ""
		}
		frame, c := txFrame(tx)
		if c != "" {
			return s, c
		}
		if c = CheckWitness(g.chain, tx); c != "" {
			s.state = "contested_burned"
			return s, ""
		}
		switch s.state {
		case "initial_vacant", "vacant":
			if frame["action"] == "0x0d" || frame["action"] == "0x12" && s.state == "initial_vacant" {
				s, c = g.cert(s, number, frame, tx, id)
				if c != "" {
					s.state = "contested_burned"
					return s, ""
				}
				continue
			}
		case "pending_delay":
			p := docPayload(s.record)
			if frame["action"] == "0x0e" && frame["commitment"] == contentID(p) && h-s.height >= Int(p["effective_delay_blocks"]) && originOutput(g.chain, next)["script_pubkey_hex"] == originScriptHex(p["active_policy"]) {
				for _, v := range Arr(tx["inputs"]) {
					i := Obj(v)
					w := Arr(i["witness"])
					seq := lNum(i["sequence"])
					if i["prev_txid"] == s.point.Tx && lNum(i["prev_vout"]) == s.point.N &&
						len(w) == 4 && strictSigBytes(w[0]) && selectorIs(w[1], false) && selectorIs(w[2], false) &&
						seq >= 0 && seq <= 0xffffffff && seq&(1<<31|1<<22) == 0 && seq&65535 >= Int(p["effective_delay_blocks"]) {
						s.point = next
						s.state = "active"
						s.height = h
						break
					}
				}
				if s.state == "active" {
					if s.zeroAuthority {
						s.state = "zero_authority"
					}
					continue
				}
			}
			veto := false
			for _, v := range Arr(tx["inputs"]) {
				input := Obj(v)
				if input["prev_txid"] != s.point.Tx || lNum(input["prev_vout"]) != s.point.N {
					continue
				}
				witness := Arr(input["witness"])
				if len(witness) >= 3 {
					args := witness[:len(witness)-1]
					keys := Obj(Obj(p["pending_policy"])["keys"])
					veto = selectorIs(args[len(args)-1], true) && signatureClause(args[:len(args)-1], keys["disposer"]) ||
						len(args) >= 3 && selectorIs(args[len(args)-1], false) && selectorIs(args[len(args)-2], true) && signatureClause(args[:len(args)-2], keys["challenger"])
				}
			}
			if vacantOut && veto {
				s = wardSlot{state: "vacant", point: next, height: h}
				continue
			}
		case "active", "zero_authority", "halted":
			if vacantOut {
				if journal != nil {
					if e := journal.RecordClosure(g.scope, M{"subject": sub, "cause": "SEAL_SPENT", "observed_at": g.chain["now"], "observed_height": h, "spend_txid": id}, g.root); e != "" {
						return s, e
					}
				}
				s = wardSlot{state: "vacant", point: next, height: h}
				continue
			}
		}
		s.state = "contested_burned"
		if journal != nil {
			if c = journal.RecordClosure(g.scope, M{"subject": sub, "cause": "SEAL_SPENT", "observed_at": g.chain["now"], "observed_height": h, "spend_txid": id}, g.root); c != "" {
				return s, c
			}
		}
		return s, ""
	}
}
func (g *wardRoster) advance(until int64, horizon slotHorizon) string {
	for n := int64(1); n <= Int(g.policy["revision_size"]); n++ {
		s, c := g.walkSlot(g.slots[n], n, until, horizon)
		if c != "" {
			return c
		}
		g.slots[n] = s
	}
	return ""
}

func loadRoster(c *contractCheck, bundle M) (*wardRoster, string) {
	p := docPayload(Obj(bundle["origin"]))
	policy := Obj(p["guardian_policy"])
	g := &wardRoster{contractCheck: c, bundle: bundle, origin: p, id: contentID(p), policy: policy, floor: Int(policy["appointment_delay_blocks"]), slots: map[int64]wardSlot{}}
	if policy == nil {
		return nil, "WARD_AUTONOMOUS_FORBIDDEN"
	}
	if !branchPair(Obj(Obj(policy["roster_seal"])["script_policy"]), "both_of_2", policy["disposer_pk"], policy["arbiter_pk"]) {
		return nil, badScript
	}
	for _, v := range Arr(policy["slots"]) {
		s := Obj(v)
		g.slots[Int(s["slot"])] = wardSlot{state: "initial_vacant", point: originPoint(s["vacant_utxo"]), opening: s["initial_guardian_commitment"]}
	}
	effectiveHeight := lNum(Obj(Obj(c.chain["txs"])[Str(bundle["origin_anchor_txid"])])["confirmed_height"])
	roster := originPoint(policy["roster_seal"])
	for n := 0; ; n++ {
		out := originOutput(c.chain, roster)
		id := Str(out["spent_by_txid"])
		if out == nil || id == "" && out["absent_from_utxo"] == true {
			return nil, originIncomplete
		}
		if id == "" {
			break
		}
		tx := Obj(Obj(c.chain["txs"])[id])
		if tx == nil {
			return nil, originIncomplete
		}
		h := Int(tx["confirmed_height"])
		if tx["confirmed_height"] == nil || h > c.height {
			break
		}
		if n >= 256 || h < lNum(Obj(Obj(c.chain["txs"])[Str(bundle["origin_anchor_txid"])])["confirmed_height"]) || !activeRecord(c.chain, tx) || !originSpends(tx, roster) {
			return nil, originIncomplete
		}
		f, code := txFrame(tx)
		if code != "" || f["action"] != "0x0f" {
			return nil, originIncomplete
		}
		if code = CheckWitness(c.chain, tx); code != "" {
			return nil, code
		}
		env := g.record("roster_records", Str(f["commitment"]))
		if code = g.authorityRecord(env, "seallink-guardian-roster/1", h); code != "" {
			if code == "WIRE_SIGNATURE" {
				return nil, code
			}
			return nil, originIncomplete
		}
		r := docPayload(env)
		eff := max(effectiveHeight, h+Int(r["effective_delay_blocks"]))
		if originPoint(r["prev_roster_outpoint"]) != roster || Int(r["prev_revision"]) != Int(g.policy["revision"]) || Int(r["revision"]) != Int(g.policy["revision"])+1 || Int(r["effective_delay_blocks"]) < g.floor {
			return nil, originIncomplete
		}
		if code = guardianPolicyRule(r, g.policy); code != "" {
			return nil, code
		}
		pol := Obj(r["next_roster_policy"])
		roster = bindingPoint{id, Int(r["next_roster_vout"])}
		if !branchPair(pol, "both_of_2", r["disposer_pk"], r["arbiter_pk"]) {
			return nil, badScript
		}
		if originOutput(c.chain, roster)["script_pubkey_hex"] != originScriptHex(pol) {
			return nil, originIncomplete
		}
		if Int(c.chain["tip_height"])-h+1 < max(int64(1), Int(c.in["operator_min_depth"])) {
			return nil, "CHAIN_DEPTH_INSUFFICIENT"
		}
		if eff > c.height {
			break
		}
		if code = g.advance(eff, rosterSnapshot); code != "" {
			return nil, code
		}
		next := map[int64]wardSlot{}
		used := map[bindingPoint]bool{roster: true}
		for _, v := range Arr(r["slots"]) {
			s := Obj(v)
			num := Int(s["slot"])
			var carry wardSlot
			switch s["action"] {
			case "new_vacant":
				pt := bindingPoint{id, Int(s["new_vacant_vout"])}
				if !sameDoc(s["new_vacant_policy"], pol) || originOutput(c.chain, pt)["script_pubkey_hex"] != originScriptHex(pol) {
					return nil, badScript
				}
				carry = wardSlot{state: "vacant", point: pt, height: eff}
			case "retain_active", "retain_vacant":
				for _, old := range g.slots {
					if s["action"] == "retain_active" && (old.state == "active" || old.state == "zero_authority") && old.point == originPoint(s["active_outpoint"]) && contentID(docPayload(old.record)) == s["guardian_id"] {
						carry = old
						break
					}
					if s["action"] == "retain_vacant" && (old.state == "vacant" || old.state == "initial_vacant") && old.point == originPoint(s["vacant_outpoint"]) {
						carry = old
						carry.state = "vacant"
						carry.opening = nil
						break
					}
				}
			}
			if carry.point.Tx == "" || used[carry.point] {
				next[num] = wardSlot{state: "contested_burned"}
				continue
			}
			used[carry.point] = true
			next[num] = carry
		}
		effectiveHeight = eff
		g.policy = r
		g.slots = next
	}
	horizon := liveSlot
	if c.anchored || c.in["at_height"] != nil {
		horizon = historicalSlot
	}
	if code := g.advance(c.height, horizon); code != "" {
		return nil, code
	}
	return g, ""
}

func wardEvent(p M, root string) string {
	if p["type"] != "seallink-grant/1" {
		if p["target_type"] == "seallink-migration/1" {
			return "custody_change"
		}
		return "contract_assent"
	}
	if p["delegate"] != nil {
		return "custody_change"
	}
	classes := []string{"routine_read", "effect_grant", "contract_assent", "custody_change"}
	level := 0
	if Obj(p["revocation"])["kind"] == "single_use" {
		level = 1
	}
	if p["contract_id"] != nil {
		level = 2
	}
	for _, v := range Arr(p["capabilities"]) {
		cap := Obj(v)
		if len(Arr(cap["quotas"])) > 0 {
			level = max(level, 1)
		}
		profile, _ := actionProfile(root, Str(cap["action"]))
		rank := 2
		for i, k := range classes {
			if profile["guardian_event_class"] == k {
				rank = i
				break
			}
		}
		level = max(level, rank)
	}
	return classes[level]
}

func (g *wardRoster) approvals(env M, ward string) Result {
	p := docPayload(env)
	ctx := Obj(p["guardian_context"])
	approvals := Arr(env["guardian_approvals"])
	if ctx == nil || approvals == nil {
		return refused("WARD_AUTONOMOUS_FORBIDDEN")
	}
	if ctx["origin_id"] != g.id || ctx["ward_name"] != ward {
		return refused("ORIGIN_UNVERIFIED")
	}
	if Int(ctx["revision"]) != Int(g.policy["revision"]) {
		return refused("GUARDIAN_QUORUM_UNMET")
	}
	seenName := map[string]bool{}
	seenReg := map[bindingPoint]bool{}
	seenKey := map[string]bool{}
	seenPolicyKey := map[string]bool{}
	for _, v := range approvals {
		if Int(Obj(v)["revision"]) != Int(ctx["revision"]) {
			return refused("GUARDIAN_QUORUM_UNMET")
		}
	}
	for _, v := range approvals {
		a := Obj(v)
		slot := g.slots[Int(a["slot"])]
		s := docPayload(slot.record)
		pin := Obj(s["guardian"])
		name := Str(pin["name"])
		reg := originPoint(pin["registration"])
		t := Obj(s["term"])
		if slot.state != "active" || a["guardian_name"] != name || seenName[name] || seenReg[reg] {
			return refused("GUARDIAN_INACTIVE")
		}
		if t["mode"] == "calendar" {
			end := Int(t["not_after_unix"])
			if g.height >= Int(t["ceiling_height"]) {
				return refused("GUARDIAN_INACTIVE")
			}
			if g.anchored || g.in["at_height"] != nil {
				if g.clock >= end {
					return refused("GUARDIAN_INACTIVE")
				}
			} else {
				interval := Arr(g.chain["credible_utc_interval"])
				mtp := lNum(g.chain["tip_median_time_past"])
				if len(interval) != 2 || lNum(interval[0]) < 0 || lNum(interval[1]) < lNum(interval[0]) || mtp < 0 {
					return refused("GUARDIAN_TIME_BOUNDARY")
				}
				if Int(interval[0]) >= end {
					return refused("GUARDIAN_INACTIVE")
				}
				if Int(interval[1]) >= end || mtp >= end {
					return refused("GUARDIAN_TIME_BOUNDARY")
				}
			}
		}
		if g.journal != nil && !g.anchored && g.in["at_height"] == nil {
			sub := M{"subject_kind": "role", "name": name, "registration": pin["registration"], "role": "grant", "policy_sha256": objectSHA(Obj(a["signatures"])["policy"])}
			if closure := g.journal.Closure("NAME_ROLE_CHANGED", sub); closure != nil && Obj(closure["subject"])["retired_before_height"] == nil {
				return refused("GUARDIAN_INACTIVE")
			}
		}
		seenName[name], seenReg[reg] = true, true
		for _, sig := range Arr(Obj(a["signatures"])["sigs"]) {
			key := Str(Obj(sig)["pk"])
			if seenKey[key] {
				return refused("GUARDIAN_INACTIVE")
			}
			seenKey[key] = true
		}
		in := maps.Clone(g.in)
		in["name"] = name
		in["expected_registration"] = pin["registration"]
		in["expected_owner_policy"] = pin["owner_policy"]
		in["at_height"] = g.height
		in["check_role"] = "grant"
		in["presented_role_policy"] = Obj(a["signatures"])["policy"]
		if c := resolveNameCode(in, g.modules, g.root, g.journal); c != "" && c != "WIRE_SIGNATURE" {
			return refused("GUARDIAN_INACTIVE")
		}
		resolved := pinnedRolePolicy(g.chain, pin, "grant", g.height, Obj(in["presented_role_policy"]))
		for _, raw := range Arr(resolved["pks"]) {
			key := Str(raw)
			if seenPolicyKey[key] {
				return refused("GUARDIAN_INACTIVE")
			}
			seenPolicyKey[key] = true
		}
		line := originLines(g.chain)[reg]
		var prev M
		for _, v := range line.updates() {
			u := Obj(v)
			if Int(u["confirmed_height"]) > g.height {
				break
			}
			if originAuthor(u, prev) {
				link, _ := originLink(u)
				if c := g.actor(Str(link["origin"]), pin, g.height); c != "" {
					return refused("GUARDIAN_INACTIVE")
				}
			}
			prev = u
		}
	}
	for _, v := range approvals {
		a := Obj(v)
		pin := Obj(docPayload(g.slots[Int(a["slot"])].record)["guardian"])
		in := maps.Clone(g.in)
		if p["recent_block"] != nil {
			h, ok := Obj(g.chain["blocks"])[Str(p["recent_block"])]
			if !ok {
				return refused("CHAIN_RECENCY_INVALID")
			}
			in["recent_block_height"] = h
		}
		_, c := authorityHistory(g.chain, in, pin, Obj(Obj(a["signatures"])["policy"]), "grant", g.height, g.journal, g.modules, g.root)
		if c != "" {
			return refused(c)
		}
	}
	class := wardEvent(p, g.root)
	q := Obj(Obj(g.policy["quorums"])[class])
	if Int(q["den"]) < 1 {
		return refused("GUARDIAN_QUORUM_UNMET")
	}
	need := max(Int(q["min"]), (Int(q["num"])*Int(g.policy["revision_size"])+Int(q["den"])-1)/Int(q["den"]))
	if ctx["event_class"] != class || int64(len(approvals)) < need {
		return refused("GUARDIAN_QUORUM_UNMET")
	}
	return admitted()
}

func wardMessage(in, grant, cfg, p M) Result {
	pin := Str(cfg["pinned_ward_origin_id"])
	if pin == "" {
		return refused("ORIGIN_UNVERIFIED")
	}
	if p["target"] != "ward:"+pin {
		return refused("GRANT_TARGET_UNAUTHORIZED")
	}
	ctx := Obj(grant["guardian_context"])
	if ctx == nil {
		return refused("WARD_AUTONOMOUS_FORBIDDEN")
	}
	if ctx["origin_id"] != pin {
		return refused("GRANT_TARGET_UNAUTHORIZED")
	}
	args := Obj(p["arguments"])
	if Int(args["revision"]) != Int(ctx["revision"]) {
		return refused("GUARDIAN_QUORUM_UNMET")
	}
	s, present := in["raw_message_hex"].(string)
	raw, e := hex.DecodeString(s)
	if !present || e != nil || args["origin_id"] != pin || args["subject_ward_name"] != ctx["ward_name"] || args["message_sha256"] != hex.EncodeToString(compactHash(raw)) {
		return refused("INVOKE_CONSTRAINT_FAILED")
	}
	return admitted()
}

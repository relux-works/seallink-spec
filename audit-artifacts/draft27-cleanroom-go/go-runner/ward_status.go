package seallink

import (
	"bytes"
	"maps"
	"strconv"
)

type wardStatus struct {
	origin, bundle, chain M
	capacity              M
	capHeight             int64
	majority              int64
	firstMajorityHeight   *int64
	autonomous            bool
	emancipatedAt         int64
	emancipatedUpdate     bindingPoint
	unopenedMajority      bool
	emancipatedByMajority bool
}

func statusSpine(c *contractCheck, bundle M, eval int64) (*wardStatus, string) {
	p := docPayload(Obj(bundle["origin"]))
	s := &wardStatus{origin: p, bundle: bundle, chain: c.chain, capHeight: -1, majority: -1}
	status := originPoint(p["status_seal"])
	for hop := 0; ; hop++ {
		out := originOutput(c.chain, status)
		if out == nil {
			return nil, originIncomplete
		}
		id := Str(out["spent_by_txid"])
		if id == "" {
			if out["absent_from_utxo"] == true {
				return nil, originIncomplete
			}
			break
		}
		tx := Obj(Obj(c.chain["txs"])[id])
		if tx == nil {
			return nil, originIncomplete
		}
		if tx["confirmed_height"] == nil {
			if eval < Int(c.chain["tip_height"]) && (tx["in_mempool"] == true || tx["mempool"] == true) {
				break
			}
			return nil, originIncomplete
		}
		h := Int(tx["confirmed_height"])
		if h > eval {
			break
		}
		if Int(c.chain["tip_height"])-h+1 < max(int64(1), Int(c.in["operator_min_depth"])) {
			return nil, "CHAIN_DEPTH_INSUFFICIENT"
		}
		if h < lNum(Obj(Obj(c.chain["txs"])[Str(bundle["origin_anchor_txid"])])["confirmed_height"]) || hop >= 256 || !originSpends(tx, status) || !activeRecord(c.chain, tx) {
			return nil, originIncomplete
		}
		if code := CheckWitness(c.chain, tx); code != "" {
			return nil, originIncomplete
		}
		frame, code := txFrame(tx)
		if code != "" || frame["action"] != "0x09" {
			return nil, originIncomplete
		}
		env := Obj(bundle["end_record"])
		isEnd := env != nil && contentID(env) == frame["commitment"]
		typ := "seallink-end/1"
		authority := Obj(p["end_authority"])
		if !isEnd {
			env = Obj(bundle["capacity_record"])
			typ = "seallink-capacity/1"
			authority = nil
			if p["guardian_policy"] == nil || s.capacity != nil || env == nil || contentID(env) != frame["commitment"] {
				return nil, originIncomplete
			}
		}
		if authority == nil {
			authority = Obj(p["capacity_authority"])
		}
		if authority == nil {
			authority = Obj(p["issuer"])
		}
		rec := docPayload(env)
		signer := Obj(rec["issuer"])
		if reason := c.wire(env, typ); reason != "" {
			if reason == "CHAIN_MISMATCH" {
				return nil, reason
			}
			return nil, originIncomplete
		}
		if rec["origin_id"] != contentID(p) || originPoint(rec["status_prev_outpoint"]) != status || signer["name"] != authority["name"] || !samePoint(Obj(signer["registration"]), Obj(authority["registration"])) || !sameDoc(Obj(env["signatures"])["policy"], signer["role_policy"]) {
			return nil, originIncomplete
		}
		oid, code := authorityHistoryAtSpentSeal(c.chain, c.in, signer, Obj(signer["role_policy"]), "cred", h, c.journal, c.modules, c.root)
		if code != "" || (&wardRoster{contractCheck: c}).actor(oid, signer, h) != "" {
			return nil, originIncomplete
		}
		if isEnd {
			if c.journal != nil {
				sub := M{"subject_kind": "origin", "subject_id": contentID(p)}
				if code = c.journal.RecordClosure(c.scope, M{"subject": sub, "cause": "SUBJECT_ENDED", "observed_at": c.chain["now"], "observed_height": h, "spend_txid": id}, c.root); code != "" {
					return nil, code
				}
			}
			return nil, "SUBJECT_ENDED"
		}
		s.capacity, s.capHeight = rec, h
		status = bindingPoint{id, Int(rec["next_status_vout"])}
		if spk := originScriptHex(rec["next_status_policy"]); spk == "" || originOutput(c.chain, status)["script_pubkey_hex"] != spk {
			return nil, originIncomplete
		}
	}
	if want := Obj(p["claims"])["majority_commitment"]; want != nil {
		if bundle["opened_majority_unix"] == nil || bundle["majority_salt_hex"] == nil {
			s.unopenedMajority = true
			return s, ""
		}
		s.majority = lNum(bundle["opened_majority_unix"])
		if s.majority < 0 {
			return nil, "ORIGIN_UNVERIFIED"
		}
		if _, ok := traceCommitment(M{"majority": M{"majority_unix": bundle["opened_majority_unix"]}, "salt_hex": bundle["majority_salt_hex"], "commitment_hex": want}, "majority"); !ok {
			return nil, "ORIGIN_UNVERIFIED"
		}
		s.findFirstMajorityHeight()
	}
	return s, ""
}

// BIP-113 MTP is nondecreasing. A confirmed observation at an earlier
// height carries majority forward even if a later block's MTP is unavailable.
func (s *wardStatus) findFirstMajorityHeight() {
	record := func(h int64, timestamp any) {
		if h >= 0 && lNum(timestamp) >= s.majority && (s.firstMajorityHeight == nil || h < *s.firstMajorityHeight) {
			s.firstMajorityHeight = &h
		}
	}
	for key, timestamp := range Obj(s.chain["block_times"]) {
		if h, err := strconv.ParseInt(key, 10, 64); err == nil && h <= Int(s.chain["tip_height"]) {
			record(h, timestamp)
		}
	}
	for _, item := range Obj(s.chain["txs"]) {
		tx := Obj(item)
		if activeRecord(s.chain, tx) {
			record(Int(tx["confirmed_height"]), tx["block_time"])
		}
	}
	for _, l := range originLines(s.chain) {
		for _, item := range l.updates() {
			u := Obj(item)
			if activeRecord(s.chain, u) {
				record(Int(u["confirmed_height"]), u["block_time"])
			}
		}
	}
}

func (s *wardStatus) majorityReached(h int64) bool {
	return s.firstMajorityHeight != nil && h >= *s.firstMajorityHeight
}

// phase evaluates authority at the event height. A successful handover is
// sticky across later name bindings. A missing historical clock never enables a veto.
func (s *wardStatus) phase(w *originWalk, h int64, live bool, clock any) string {
	if s.autonomous || s.origin["guardian_policy"] == nil {
		return "autonomous"
	}
	triggered := s.capHeight >= 0 && h >= s.capHeight
	if s.unopenedMajority && !triggered {
		return originIncomplete
	}
	// A completed governed recovery locks in calendar-majority evidence at
	// promotion. Its successor may demonstrate the clean self-update later.
	promotionTime := Obj(s.chain["block_times"])
	if w != nil && w.recoveryPromotion > 0 && s.majority >= 0 {
		t := promotionTime[strconv.FormatInt(w.recoveryPromotion, 10)]
		if s.majorityReached(w.recoveryPromotion) || t != nil && Int(t) >= s.majority {
			triggered = true
		}
	}
	if s.majority >= 0 && !triggered {
		var low, high, mtp int64
		if live {
			t := Arr(s.chain["credible_utc_interval"])
			if len(t) != 2 {
				return "GUARDIAN_TIME_BOUNDARY"
			}
			low, high = lNum(t[0]), lNum(t[1])
			mtp = lNum(s.chain["tip_median_time_past"])
			if low < 0 || high < low {
				return "GUARDIAN_TIME_BOUNDARY"
			}
			if low < s.majority && (high >= s.majority || mtp < 0 || mtp >= s.majority) {
				return "GUARDIAN_TIME_BOUNDARY"
			}
		} else if s.majorityReached(h) {
			low = s.majority
		} else {
			if clock == nil {
				clock = Obj(s.chain["block_times"])[strconv.FormatInt(h, 10)]
				// ChainViewTx and ChainViewNameUpdate times are the same
				// BIP-113 MTP as block_times[h] (SPEC-02 §2.2).
				if clock == nil {
					for _, v := range Obj(s.chain["txs"]) {
						tx := Obj(v)
						if tx["confirmed_height"] == nil || Int(tx["confirmed_height"]) != h || tx["block_time"] == nil {
							continue
						}
						if clock != nil && Int(clock) != Int(tx["block_time"]) {
							return "GUARDIAN_TIME_BOUNDARY"
						}
						clock = tx["block_time"]
					}
				}
			}
			low = lNum(clock)
			if low < 0 {
				interval := Arr(s.chain["credible_utc_interval"])
				if len(interval) == 2 && lNum(interval[1]) >= s.majority || lNum(s.chain["tip_median_time_past"]) >= s.majority {
					return originIncomplete
				}
				return "ward"
			}
		}
		triggered = low >= s.majority
	}
	if !triggered {
		return "ward"
	}
	line := w.lines[w.active.reg]
	recovered := false
	if w.recoveryPromotion > 0 {
		when := Obj(s.chain["block_times"])[strconv.FormatInt(w.recoveryPromotion, 10)]
		recovered = s.capHeight >= 0 && w.recoveryPromotion >= s.capHeight || s.majority >= 0 && (s.majorityReached(w.recoveryPromotion) || when != nil && Int(when) >= s.majority)
	}
	owner := s.capacity["subject_new_owner_policy"]
	if recovered {
		owner = w.recoveryPolicies[w.active.reg]
		if owner == nil {
			owner = line.first()["owner_policy"]
		}
	}
	forbidden := map[string]bool{}
	add := func(v any) {
		var keys []string
		ownerKeys(v, &keys)
		for _, k := range keys {
			forbidden[k] = true
		}
	}
	add(Obj(s.origin["claims"])["intended_owner_policy"])
	var keys []string
	ownerKeys(owner, &keys)
	for reg := range w.seen {
		if recovered && reg == w.active.reg {
			continue
		}
		old := w.lines[reg]
		if old.first() == nil || old.obj["history_truncated"] == true || !old.complete(h) && (!recovered || reg == w.active.reg) {
			return originIncomplete
		}
		for _, v := range old.updates() {
			u := Obj(v)
			ht := Int(u["confirmed_height"])
			if ht > h {
				break
			}
			if !activeRecord(s.chain, u) {
				return originIncomplete
			}
			if s.capHeight >= 0 && ht >= s.capHeight || s.majority >= 0 && u["block_time"] != nil && Int(u["block_time"]) >= s.majority {
				continue
			}
			pol := Obj(u["owner_policy"])
			if pol["kind"] == "unknown_unspent_spk" || pol["kind"] == "unsupported_script" {
				if disclosed := w.recoveryPolicies[reg]; disclosed != nil && originScriptHex(disclosed) == pol["spk_hex"] {
					add(disclosed)
					continue
				}
				raw, _ := lBytes(u["output_script_hex"])
				parsed, _ := parseConsensusName(raw)
				spk, _ := lBytes(parsed["trailing_script_pubkey"])
				if exp := pol["spk_hex"]; exp != nil && exp != parsed["trailing_script_pubkey"] {
					return originIncomplete
				}
				var digest []byte
				switch {
				case len(spk) == 22 && bytes.HasPrefix(spk, []byte{0, 20}):
					digest = spk[2:]
				case len(spk) == 25 && bytes.HasPrefix(spk, []byte{0x76, 0xa9, 20}) && bytes.Equal(spk[23:], []byte{0x88, 0xac}):
					digest = spk[3:23]
				case len(spk) == 34 && bytes.HasPrefix(spk, []byte{0, 32}):
					if originScriptHex(owner) == pol["spk_hex"] {
						return "GUARDIAN_TRANSFER_PENDING"
					}
					if !recovered || reg == w.active.reg {
						return originIncomplete
					}
				default:
					if !recovered || reg == w.active.reg {
						return originIncomplete
					}
				}
				for _, x := range keys {
					k, _ := lBytes(x)
					for _, prefix := range []byte{2, 3} {
						if bytes.Equal(digest, lHash160(append([]byte{prefix}, k...))) {
							return "GUARDIAN_TRANSFER_PENDING"
						}
					}
				}
				continue
			}
			add(u["owner_policy"])
		}
	}
	if len(keys) == 0 {
		return "GUARDIAN_TRANSFER_PENDING"
	}
	for _, k := range keys {
		if forbidden[k] {
			return "GUARDIAN_TRANSFER_PENDING"
		}
	}
	var prev M
	xfer := recovered
	for index, v := range line.updates() {
		u := Obj(v)
		ht := Int(u["confirmed_height"])
		if ht > h {
			break
		}
		if !activeRecord(s.chain, u) {
			return originIncomplete
		}
		if custodyBroken(u, prev) {
			// Losing authenticated custody before the trigger invalidates this binding.
			if Obj(prev["owner_policy"])["kind"] == "unsupported_script" {
				return bindingInvalid
			}
			return "GUARDIAN_TRANSFER_PENDING"
		}
		if prev != nil && sameDoc(u["owner_policy"], owner) {
			if xfer && originAuthor(u, prev) {
				// All operations through the establishment block must preserve custody.
				// In particular a same-block broken suffix cannot establish State 4.
				tail := u
				establishment := max(ht, w.recoveryPromotion)
				for _, v := range line.updates()[index+1:] {
					row := Obj(v)
					if Int(row["confirmed_height"]) > establishment {
						break
					}
					if !activeRecord(s.chain, row) {
						return originIncomplete
					}
					if custodyBroken(row, tail) {
						return "GUARDIAN_TRANSFER_PENDING"
					}
					var tailKeys []string
					ownerKeys(row["owner_policy"], &tailKeys)
					for _, key := range tailKeys {
						if forbidden[key] {
							return "GUARDIAN_TRANSFER_PENDING"
						}
					}
					tail = row
				}
				if w.shallow(establishment) {
					return "CHAIN_DEPTH_INSUFFICIENT"
				}
				s.autonomous = true
				s.emancipatedAt = max(ht, w.recoveryPromotion)
				if s.emancipatedAt == ht {
					s.emancipatedUpdate = originPoint(u)
				}
				s.emancipatedByMajority = s.capHeight < 0 || s.emancipatedAt < s.capHeight
				return "autonomous"
			}
			if !sameDoc(prev["owner_policy"], owner) && s.capHeight >= 0 && ht >= s.capHeight && originSignedSpend(u, prev) {
				xfer = true
			}
		}
		prev = u
	}
	if s.unopenedMajority {
		return originIncomplete
	}
	return "GUARDIAN_TRANSFER_PENDING"
}

func wardGrantAuthority(in, env, issuer M, mods []string, root string, j *FencedJournal) Result {
	ctx := Obj(docPayload(env)["guardian_context"])
	name := Str(issuer["name"])
	bundle := Obj(in["origin_bundle"])
	if bundle == nil {
		bundle = Obj(Obj(in["origin_bundles_by_oid"])[Str(ctx["origin_id"])])
	}
	if bundle == nil {
		return refused("ORIGIN_UNVERIFIED")
	}
	// Slot approvals bind the ward identified by their signed context. They
	// cannot authenticate an unrelated autonomous issuer. A current or
	// candidate registration of the presented origin must still run the gate.
	if ctx["ward_name"] != name && !bundleReferences(Obj(in["chain"]), bundle, originPoint(issuer["registration"]), Int(Obj(in["chain"])["tip_height"])) {
		if r := originGate(actorOriginOptions(in), name, false, mods, root, j); r.Verdict == "ADMIT" {
			return refused("WIRE_SIGNATURE")
		} else {
			return r
		}
	}
	opts := maps.Clone(in)
	opts["origin_bundle"] = bundle
	r, active := VerifyOriginJournal(opts, mods, root, j)
	if r.Verdict != "ADMIT_WARD" {
		if r.Verdict == "ADMIT_AUTONOMOUS" {
			return refused("GUARDIAN_QUORUM_UNMET")
		}
		return r
	}
	if !sameNamePolicy(active, issuer) {
		return refused(bindingInvalid)
	}
	chain := Obj(in["chain"])
	c := contractCheck{in: opts, root: root, modules: mods, chain: chain, journal: j, scope: journalRunnerScope(in), height: Int(chain["tip_height"]), clock: Int(chain["now"])}
	g, code := loadRoster(&c, bundle)
	if code != "" {
		return refused(code)
	}
	return g.approvals(env, name)
}

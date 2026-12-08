package seallink

import (
	"encoding/hex"
	"maps"
	"slices"
	"strings"
)

const invalidAssent = "CONTRACT_ASSENT_INVALID"

func admitted() Result { return Result{Verdict: "ADMIT"} }

type contractCheck struct {
	in, chain, contract      M
	modules                  []string
	root                     string
	scope                    ChainScope
	journal                  *FencedJournal
	height, clock            int64
	anchored                 bool
	callerProvidesConclusion bool
}

func (c *contractCheck) wire(env M, typ string) string {
	if _, code := checkedDoc(c.root, env, typ, c.modules, c.in); code != "" {
		return code
	}
	if !scoped(docPayload(env), c.scope) {
		return "CHAIN_MISMATCH"
	}
	return ""
}
func (c *contractCheck) anchor(txid, action, digest string) (M, string) {
	tx := Obj(Obj(c.chain["txs"])[txid])
	if !activeRecord(c.chain, tx) || Int(c.chain["tip_height"])-Int(tx["confirmed_height"])+1 < max(int64(1), Int(c.in["operator_min_depth"])) {
		return nil, "CHAIN_FRAME_INVALID"
	}
	f, code := txFrame(tx)
	if code != "" {
		return nil, code
	}
	if f["action"] != action || f["commitment"] != digest {
		return nil, "CHAIN_FRAME_INVALID"
	}
	return tx, CheckWitness(c.chain, tx)
}

// authorityHistory verifies the role at evaluation and retroactive compromise
// breaks through the current tip of the exact registration.
func authorityHistory(chain, in, pin, policy M, role string, height int64, j *FencedJournal, modules []string, root string) (string, string) {
	return authorityHistoryEvidence(chain, in, pin, policy, role, height, j, modules, root, false)
}
func authorityHistoryAtSpentSeal(chain, in, pin, policy M, role string, height int64, j *FencedJournal, modules []string, root string) (string, string) {
	return authorityHistoryEvidence(chain, in, pin, policy, role, height, j, modules, root, true)
}
func authorityHistoryEvidence(chain, in, pin, policy M, role string, height int64, j *FencedJournal, modules []string, root string, finalized bool) (string, string) {
	ch := maps.Clone(in)
	ch["name"] = pin["name"]
	ch["expected_registration"] = pin["registration"]
	ch["expected_owner_policy"] = pin["owner_policy"]
	ch["check_role"] = role
	ch["presented_role_policy"] = policy
	ch["at_height"] = height
	if in["_live_authority"] == true && height == Int(chain["tip_height"]) {
		delete(ch, "at_height")
	}
	delete(ch, "check_manifest")
	if view := resolvePresentedBinding(ch, pin, Obj(in["origin_bundle"]), modules, root, j); view.Verdict != "ADMIT" {
		return "", view.Refusal
	}
	l := originLines(chain)[originPoint(pin["registration"])]
	end := Int(chain["tip_height"])
	if finalized {
		end = height
	}
	updates := l.updates()
	stoppedAt := int64(-1)
	if ch["at_height"] != nil && !finalized {
		updates, stoppedAt = historicalPrefix(chain, l.obj, l.name, height, defaultNum(in, "max_history_steps", 16384), root)
	}
	if stoppedAt < 0 && !l.complete(end) {
		return "", "NAME_HISTORY_UNAVAILABLE"
	}
	prev := M(nil)
	segmentStart := int64(-1)
	oid := ""
	for index, v := range updates {
		u := Obj(v)
		if finalized && Int(u["confirmed_height"]) > height {
			break
		}
		if Int(u["confirmed_height"]) <= height && int64(index) >= defaultNum(in, "max_history_steps", 16384) {
			return "", "NAME_HISTORY_UNAVAILABLE"
		}
		if !activeRecord(chain, u) {
			return "", "CHAIN_OBSERVATION_VOID"
		}
		if custodyBroken(u, prev) {
			segmentStart = Int(u["confirmed_height"])
		}
		if originAuthor(u, prev) {
			if Int(u["confirmed_height"]) <= height {
				link, rc := originLink(u)
				if rc != "" {
					return "", "NAME_VALUE_INVALID"
				}
				if id := Str(link["origin"]); id != "" {
					if oid != "" && oid != id {
						return "", "ORIGIN_UNVERIFIED"
					}
					oid = id
				}
			}
			f, code := nameFrame(chain, u)
			if code != "" {
				if ch["at_height"] != nil && Int(u["confirmed_height"]) > height {
					prev = u
					continue
				}
				return "", code
			}
			if f["action"] == "0x0b" {
				hc := Int(f["h_c"])
				if hc < 0 || hc > Int(u["confirmed_height"]) {
					return "", "CHAIN_FRAME_INVALID"
				}
				if segmentStart >= 0 && hc < segmentStart {
					prev = u
					continue
				}
				if prev == nil || hc < Int(l.first()["confirmed_height"]) {
					return "", "CHAIN_FRAME_INVALID"
				}
				br := M{"type": "seallink-credential-break/1", "issuer": M{"name": pin["name"], "registration": pin["registration"]}, "genesis": chain["genesis"], "h_c": hc, "compromised_policy": policy, "role": role, "name_input": M{"txid": prev["txid"], "vout": prev["vout"]}}
				raw, err := Canonical(br)
				if err != nil {
					return "", "WIRE_MEMBER"
				}
				if hc <= height && f["commitment"] == hex.EncodeToString(taggedBytes(Str(br["type"]), raw)) {
					// A name-bound 0x0b follows SPEC-02 §3.3; it is not one
					// of the separate Profile W anchor actions (§5.1).
					if j != nil && !finalized {
						subject := M{"subject_kind": "role", "name": pin["name"], "registration": pin["registration"], "role": role, "policy_sha256": objectSHA(policy), "cutoff_height": hc}
						body := M{"cause": "CRED_ISSUER_CLOSED", "subject": subject, "observed_at": chain["now"]}
						if code := j.RecordClosure(ChainScope{Str(chain["network"]), Str(chain["genesis"])}, body, root); code != "" {
							return "", code
						}
					}
					return "", "CRED_ISSUER_CLOSED"
				}
			}
		}
		prev = u
	}
	if j != nil && !finalized {
		subj := M{"subject_kind": "role", "name": pin["name"], "registration": pin["registration"], "role": role, "policy_sha256": objectSHA(policy)}
		if prior := j.Closure("CRED_ISSUER_CLOSED", subj); len(prior) > 0 && Int(Obj(prior["subject"])["cutoff_height"]) <= height {
			return "", "CRED_ISSUER_CLOSED"
		}
	}
	return oid, ""
}
func (c *contractCheck) verifyParty(env, party M, ward bool) Result {
	// Wire validation has checked the mathematical signatures. Bind the
	// signers to the selected party (and, for wards, its current roster)
	// before an origin or guardian observation can update the real witness.
	typ := docPayload(env)["type"]
	if c.journal != nil && (typ == "seallink-assent/1" || typ == "seallink-termination/1") {
		check := *c
		preview, code := c.journal.commandPreview(c.scope)
		if code != "" {
			return refused(code)
		}
		check.journal = preview
		if r := check.verifyPartyBinding(env, party, ward); r.Verdict != "ADMIT" {
			return r
		}
	}
	return c.verifyPartyBinding(env, party, ward)
}

func (c *contractCheck) verifyPartyBinding(env, party M, ward bool) Result {
	p := Obj(env["payload"])
	pin := Obj(party["name_pin"])
	governance := Obj(p["guardian_context"])
	if n, ok := p["party_name"]; ok && n != pin["name"] && !(ward && governance["ward_name"] == n) {
		return refused(invalidAssent)
	}
	oid := Str(party["ward_origin_id"])
	if ward {
		if governance != nil && governance["origin_id"] != oid {
			return refused("ORIGIN_UNVERIFIED")
		}
	} else {
		if governance != nil || !sameDoc(Obj(env["signatures"])["policy"], party["signing_policy"]) {
			return refused("WIRE_SIGNATURE")
		}
		if pin == nil {
			return admitted()
		}
		var code string
		opts := maps.Clone(c.in)
		if !c.anchored {
			opts["_live_authority"] = true
		}
		oid, code = authorityHistory(c.chain, opts, pin, Obj(party["signing_policy"]), "grant", c.height, c.journal, c.modules, c.root)
		if code == "WIRE_SIGNATURE" || code == "NAME_ROLE_CHANGED" {
			if p["type"] == "seallink-termination/1" {
				return refused(code)
			}
			hist := maps.Clone(c.in)
			hist["at_height"] = c.height
			if c.anchored {
				hist["at_time"] = c.clock
			}
			if z := originGate(hist, Str(pin["name"]), false, c.modules, c.root, c.journal); z.Verdict != "ADMIT" {
				return z
			}
			return refused(invalidAssent)
		}
		if code != "" {
			return refused(code)
		}
	}
	bundle := Obj(Obj(c.in["origin_bundles_by_oid"])[oid])
	if bundle == nil {
		bundle = Obj(c.in["origin_bundle"])
	}
	if oid == "" && bundle == nil {
		return admitted()
	}
	if bundle == nil || oid != "" && objectSHA(Obj(bundle["origin"])["payload"]) != oid {
		return refused("ORIGIN_UNVERIFIED")
	}
	opts := maps.Clone(c.in)
	opts["origin_bundle"] = bundle
	opts["at_height"] = c.height
	if c.anchored {
		opts["at_time"] = c.clock
	}
	result, active := VerifyOriginJournal(opts, c.modules, c.root, c.journal)
	if result.Verdict != "ADMIT_WARD" && result.Verdict != "ADMIT_AUTONOMOUS" {
		return result
	}
	if ward && result.Verdict == "ADMIT_AUTONOMOUS" && (p["type"] == "seallink-termination/1" || p["type"] == "seallink-grant/1") {
		return refused("GUARDIAN_QUORUM_UNMET")
	}
	if !sameDoc(pin, active) {
		return refused(bindingInvalid)
	}
	if ward {
		if governance == nil {
			if result.Verdict == "ADMIT_WARD" {
				return refused("WARD_AUTONOMOUS_FORBIDDEN")
			}
			return refused(invalidAssent)
		}
		if governance["ward_name"] != active["name"] {
			return refused("ORIGIN_UNVERIFIED")
		}
		if result.Verdict != "ADMIT_WARD" {
			return refused(invalidAssent)
		}
		roster, code := loadRoster(c, bundle)
		if code != "" {
			return refused(code)
		}
		return roster.approvals(env, Str(pin["name"]))
	}
	if result.Verdict == "ADMIT_WARD" {
		return refused("WARD_AUTONOMOUS_FORBIDDEN")
	}
	return admitted()
}
func (c *contractCheck) prepareTime() string {
	c.height = Int(c.chain["tip_height"])
	c.clock = Int(c.chain["now"])
	h, t := c.in["anchor_height"], c.in["anchor_time"]
	if (h == nil) != (t == nil) {
		return badFrame
	}
	txid := Str(c.in["contract_anchor_txid"])
	if txid != "" {
		tx, code := c.anchor(txid, "0x07", objectSHA(c.contract))
		if code != "" {
			return code
		}
		if tx["block_time"] == nil {
			return "CHAIN_FRAME_INVALID"
		}
		c.height = Int(tx["confirmed_height"])
		c.clock = Int(tx["block_time"])
		c.anchored = true
		if h := c.in["anchor_height"]; h != nil && Int(h) != c.height {
			return "CHAIN_FRAME_INVALID"
		}
		if t := c.in["anchor_time"]; t != nil && Int(t) != c.clock {
			return "CHAIN_FRAME_INVALID"
		}
	} else if h != nil {
		// Standalone verify_assent receives the conclusion context from its caller.
		// Grant verification instead supplies its independently verified anchor tx.
		if !c.callerProvidesConclusion || lNum(h) < 0 || lNum(t) < 0 || lNum(h) > c.height {
			return badFrame
		}
		c.height, c.clock, c.anchored = lNum(h), lNum(t), true
	}
	return ""
}

// Freshness uses the anchor transaction's BIP-113 median time for an
// anchored contract. Both built-in Namecoin profiles allow a two-hour lag.
func (c *contractCheck) freshAssent(issued, expires int64) bool {
	var slack int64
	if c.anchored {
		slack = 7200
		if profile := Obj(c.in["binding_profile"]); profile != nil {
			slack = lNum(profile["block_time_lag_slack_seconds"])
			if slack < 0 {
				return false
			}
		}
	}
	return issued < expires && issued <= c.clock+slack && c.clock < expires && expires-issued <= 259200 && c.clock-issued <= 259200
}

func (c *contractCheck) assent(env M) Result {
	p := Obj(env["payload"])
	if p["target_type"] != "seallink-contract/1" || p["target_id"] != objectSHA(c.contract) {
		return refused(invalidAssent)
	}
	t1, t2 := Int(p["issued_at"]), Int(p["expires_at"])
	if !c.freshAssent(t1, t2) {
		return refused(invalidAssent)
	}
	var party M
	for _, arg := range Arr(c.contract["parties"]) {
		v := Obj(arg)
		if p["party_id"] == v["party_id"] {
			party = v
			break
		}
	}
	if party == nil || p["party_role"] != party["role"] {
		return refused(invalidAssent)
	}
	ward := party["ward_origin_id"] != nil
	// Autonomous role and compromise status precede the anchor. Ward
	// approval signatures are checked only after authenticating the anchor.
	if !ward {
		if r := c.verifyParty(env, party, false); r.Verdict != "ADMIT" {
			return r
		}
	}
	if c.anchored {
		id := Str(c.in["assent_anchor_txid"])
		proof := Obj(c.in["assent_batch_proof"])
		if id == "" {
			context := Obj(Obj(c.in["assent_anchors"])[Str(party["party_id"])])
			id = Str(context["txid"])
			proof = Obj(context["batch_proof"])
		}
		addr := objectSHA(env)
		act := "0x01"
		commit := addr
		if proof != nil {
			act = "0x02"
			commit = Str(proof["root"])
			if proof["leaf_digest"] != addr || !validBatchProof(proof, commit) {
				return refused(invalidAssent)
			}
		}
		if id == "" {
			return refused(invalidAssent)
		}
		tx, code := c.anchor(id, act, commit)
		if code != "" {
			return refused(code)
		}
		if Int(tx["confirmed_height"]) > c.height {
			return refused(invalidAssent)
		}
	}
	if ward {
		return c.verifyParty(env, party, true)
	}
	return admitted()
}

// Bind a ward party by immutable origin ID; its current NamePin may have
// changed through a verified handover since the contract was concluded.
func (c *contractCheck) liveWardParty(party M) (M, M, Result) {
	oid := Str(party["ward_origin_id"])
	bundle := Obj(Obj(c.in["origin_bundles_by_oid"])[oid])
	if bundle == nil {
		bundle = Obj(c.in["origin_bundle"])
	}
	if oid == "" || bundle == nil || objectSHA(docPayload(Obj(bundle["origin"]))) != oid {
		return nil, nil, refused("ORIGIN_UNVERIFIED")
	}
	opts := maps.Clone(c.in)
	opts["origin_bundle"] = bundle
	delete(opts, "at_height")
	delete(opts, "at_time")
	stripOriginAssertions(opts)
	r, pin := VerifyOriginJournal(opts, c.modules, c.root, c.journal)
	return bundle, pin, r
}

func (c *contractCheck) wardArbiterDisjoint(party, policy M) string {
	bundle, active, r := c.liveWardParty(party)
	if r.Verdict != "ADMIT_AUTONOMOUS" && r.Verdict != "ADMIT_WARD" {
		return r.Refusal
	}
	pins := []M{}
	if r.Verdict == "ADMIT_AUTONOMOUS" {
		pins = append(pins, active)
	}
	if docPayload(Obj(bundle["origin"]))["guardian_policy"] != nil {
		roster, code := loadRoster(c, bundle)
		if code != "" {
			return code
		}
		pins = append(pins, roster.guardianPins...)
	}
	for _, pin := range pins {
		if code := c.neutralPin(pin, policy, true); code != "" {
			return code
		}
	}
	return ""
}

func partyKeysOverlap(parties []any) bool {
	seen := map[string]bool{}
	for _, v := range parties {
		for _, k := range stringsIn(Obj(Obj(v)["signing_policy"])["pks"]) {
			if seen[k] {
				return true
			}
			seen[k] = true
		}
	}
	return false
}

func overlapsNeutral(owner, policy M) bool {
	var keys []string
	ownerKeys(owner, &keys)
	for _, k := range keys {
		if slices.Contains(Arr(policy["pks"]), any(k)) {
			return true
		}
	}
	return false
}

func (c *contractCheck) neutralPin(pin, policy M, historical bool) string {
	if overlapsNeutral(Obj(pin["owner_policy"]), policy) {
		return "WIRE_SIGNATURE"
	}
	// The current registration alone can publish a live grant role. An
	// absent name has no live key, while a marked truncation is an error.
	if !historical {
		live := Obj(Obj(c.chain["names"])[Str(pin["name"])])
		if live == nil || !samePoint(Obj(live["registration"]), Obj(pin["registration"])) {
			return ""
		}
	}
	line := originLines(c.chain)[originPoint(pin["registration"])]
	if line.name != pin["name"] || line.first() == nil || !line.complete(c.height) {
		return "NAME_HISTORY_UNAVAILABLE"
	}
	var prev M
	var latest M
	for _, item := range line.updates() {
		u := Obj(item)
		if Int(u["confirmed_height"]) > c.height {
			break
		}
		if !activeRecord(c.chain, u) {
			return "NAME_HISTORY_UNAVAILABLE"
		}
		latest = nil
		if historical && overlapsNeutral(Obj(u["owner_policy"]), policy) {
			return "WIRE_SIGNATURE"
		}
		if originAuthor(u, prev) {
			latest = u
			if historical {
				if code := c.neutralGrant(u, policy); code != "" {
					return code
				}
			}
		}
		prev = u
	}
	if !historical {
		if overlapsNeutral(Obj(prev["owner_policy"]), policy) {
			return "WIRE_SIGNATURE"
		}
		if latest != nil {
			return c.neutralGrant(latest, policy)
		}
	}
	return ""
}

func (c *contractCheck) neutralGrant(update, policy M) string {
	link, code := originLink(update)
	if code != "" {
		return code
	}
	keys := Arr(policy["pks"])
	if pk := Str(link["grant"]); pk != "" && slices.Contains(keys, any(pk)) {
		return "WIRE_SIGNATURE"
	}
	digest := Str(Obj(link["grant"])["p"])
	if digest == "" {
		return ""
	}
	for _, k := range keys {
		if objectSHA(M{"m": 1, "pks": []any{k}}) == digest {
			return "WIRE_SIGNATURE"
		}
	}
	for m := 1; m <= len(keys); m++ {
		if objectSHA(M{"m": m, "pks": keys}) == digest {
			return "WIRE_SIGNATURE"
		}
	}
	script, code := originHistoryScript(update)
	if code != "" {
		return code
	}
	value, code := ParseJCS([]byte(Str(script["value"])))
	if code != "" {
		return "NAME_VALUE_INVALID"
	}
	manifestID := Str(Obj(value["m"])["h"])
	name := Str(script["name"])
	var manifest M
	for _, store := range []M{Obj(c.in["manifests"]), Obj(Obj(c.in["bundle"])["manifests"]), Obj(c.chain["manifests"])} {
		manifest = Obj(store[manifestID])
		if manifest == nil {
			manifest = Obj(store[name])
		}
		if manifest != nil {
			break
		}
	}
	clear := Obj(Obj(manifest["role_policies"])["grant"])
	if clear == nil || manifest["owner"] != name || manifest["network"] != c.scope.Network ||
		Int(manifest["seq"]) != Int(Obj(value["m"])["s"]) || objectSHA(manifest) != manifestID || objectSHA(clear) != digest {
		return "WIRE_SIGNATURE"
	}
	for _, k := range Arr(clear["pks"]) {
		if slices.Contains(keys, k) {
			return "WIRE_SIGNATURE"
		}
	}
	return ""
}

func (c *contractCheck) neutralSigner(policy M) string {
	for _, v := range Arr(c.contract["parties"]) {
		party := Obj(v)
		for _, k := range Arr(Obj(party["signing_policy"])["pks"]) {
			if slices.Contains(Arr(policy["pks"]), k) {
				return "WIRE_SIGNATURE"
			}
		}
		if party["ward_origin_id"] != nil {
			if code := c.wardArbiterDisjoint(party, policy); code != "" {
				return code
			}
		} else if pin := Obj(party["name_pin"]); pin != nil {
			if code := c.neutralPin(pin, policy, false); code != "" {
				return code
			}
		}
	}
	return ""
}

func (c *contractCheck) termination(env M) Result {
	p := Obj(env["payload"])
	seal := Obj(c.contract["seal"])
	sp := Obj(seal["script_policy"])
	branch := Str(p["termination_branch"])
	if p["contract_id"] != objectSHA(c.contract) {
		return refused("CONTRACT_ID_MISMATCH")
	}
	allowed := false
	switch sp["kind"] {
	case "key", "multisig":
		allowed = branch == "issuer_only"
	case "branch":
		switch sp["template"] {
		case "either_of_2":
			allowed = branch == "either_party"
		case "both_of_2":
			allowed = branch == "both_together"
		case "arbiter_or_both":
			allowed = branch == "arbiter" || branch == "both_together"
		}
	}
	if seal == nil && c.in["spend_txid"] != nil {
		return refused("CHAIN_FRAME_INVALID")
	}
	if !allowed && seal != nil {
		return refused("CONTRACT_TERMS_MISMATCH")
	}
	policy := Obj(Obj(env["signatures"])["policy"])
	parties := Arr(c.contract["parties"])
	if partyKeysOverlap(parties) {
		return refused("CONTRACT_TERMS_MISMATCH")
	}
	if branch == "arbiter" {
		if policy == nil || env["guardian_approvals"] != nil {
			return refused("WIRE_SIGNATURE")
		}
		if code := c.neutralSigner(policy); code != "" {
			return refused(code)
		}
		mp := M{"m": 1, "pks": []any{Obj(c.contract["moderation"])["moderator_key"]}}
		if !sameDoc(policy, c.contract["arbiter_signing_policy"]) && !sameDoc(policy, mp) {
			return refused("WIRE_SIGNATURE")
		}
	} else {
		var party M
		gc := Obj(p["guardian_context"])
		for _, v := range parties {
			a := Obj(v)
			if gc != nil && gc["origin_id"] == a["ward_origin_id"] || gc == nil && policy != nil && sameDoc(policy, a["signing_policy"]) {
				party = a
				break
			}
		}
		if party == nil && gc == nil && policy != nil {
			for _, item := range parties {
				candidate := Obj(item)
				pin := Obj(candidate["name_pin"])
				if candidate["ward_origin_id"] != nil {
					_, current, r := c.liveWardParty(candidate)
					if r.Verdict == "ADMIT_WARD" {
						continue
					}
					if r.Verdict != "ADMIT_AUTONOMOUS" {
						return r
					}
					pin = current
				}
				if pin != nil && sameDoc(pinnedRolePolicy(c.chain, pin, "grant", c.height, policy), policy) {
					party = maps.Clone(candidate)
					party["name_pin"] = pin
					party["signing_policy"] = policy
					break
				}
			}
		}
		if party == nil {
			return refused("WIRE_SIGNATURE")
		}
		if r := c.verifyParty(env, party, gc != nil); r.Verdict != "ADMIT" {
			return r
		}
	}
	if !allowed {
		return refused("CONTRACT_TERMS_MISMATCH")
	}
	if id := Str(c.in["spend_txid"]); id != "" {
		point := originPoint(seal)
		funding := Obj(Obj(c.chain["txs"])[point.Tx])
		if !activeRecord(c.chain, funding) {
			return refused("CONTRACT_SEAL_MISSING")
		}
		bytes, _ := Canonical(p)
		tx, code := c.anchor(id, "0x08", hex.EncodeToString(taggedBytes(Str(p["type"]), bytes)))
		if code != "" {
			return refused(code)
		}
		output := originOutput(c.chain, point)
		if !activeRecord(c.chain, funding) || output == nil || output["spent_by_txid"] != id ||
			output["script_pubkey_hex"] != originScriptHex(sp) {
			return refused("CHAIN_FRAME_INVALID")
		}
		if code := CheckWitness(c.chain, funding); code != "" {
			return refused(code)
		}
		matched := false
		for _, raw := range Arr(tx["inputs"]) {
			input := Obj(raw)
			if input["prev_txid"] == point.Tx && lNum(input["prev_vout"]) == point.N {
				matched = terminationWitness(sp, branch, Arr(input["witness"]))
				break
			}
		}
		if !matched {
			return refused("CHAIN_FRAME_INVALID")
		}
	}
	return admitted()
}

// signatureClause matches the stack segment for a single compressed key
// or its CHECKMULTISIG alternative. The latter consumes a leading NULLDUMMY.
func signatureClause(items []any, key any) bool {
	if _, single := key.(string); single {
		return len(items) == 1 && strictSigBytes(items[0])
	}
	threshold := lNum(Obj(key)["m"])
	if threshold < 1 || int64(len(items)) != threshold+1 || items[0] != "" {
		return false
	}
	for _, v := range items[1:] {
		if !strictSigBytes(v) {
			return false
		}
	}
	return true
}

func terminationWitness(policy M, branch string, witness []any) bool {
	if len(witness) < 2 {
		return false
	}
	_, script, code := CompilePolicy(policy)
	if code != "" {
		return false
	}
	items := witness[:len(witness)-1]
	if policy["kind"] == "key" {
		return branch == "issuer_only" && witness[len(items)] == policy["pk"] && signatureClause(items, policy["pk"])
	}
	if witness[len(items)] != hex.EncodeToString(script) {
		return false
	}
	if policy["kind"] == "multisig" {
		return branch == "issuer_only" && signatureClause(items, policy)
	}
	keys := Obj(policy["keys"])
	a, b := keys["a"], keys["b"]
	_, singleA := a.(string)
	_, singleB := b.(string)
	selector := items[len(items)-1]
	switch policy["template"] {
	case "arbiter_or_both":
		args := items[:len(items)-1]
		if branch == "arbiter" {
			return selectorIs(selector, false) && signatureClause(args, keys["arbiter"])
		}
		return branch == "both_together" && selectorIs(selector, true) && signatureClause(args, M{"m": 2})
	case "either_of_2":
		if branch != "either_party" {
			return false
		}
		if singleA && singleB {
			return signatureClause(items, M{"m": 1})
		}
		args := items[:len(items)-1]
		return selectorIs(selector, true) && signatureClause(args, a) || selectorIs(selector, false) && signatureClause(args, b)
	case "both_of_2":
		if branch != "both_together" {
			return false
		}
		if singleA && singleB {
			return signatureClause(items, M{"m": 2})
		}
		n := 1
		if !singleB {
			n = 1 + int(lNum(Obj(b)["m"]))
		}
		return n > 0 && n < len(items) && signatureClause(items[:n], b) && signatureClause(items[n:], a)
	default:
		return false
	}
}

func contractRun(runner string, in M, modules []string, root string) (Result, bool) {
	if runner != "assent" && runner != "contract_assents" && runner != "termination" {
		return Result{}, false
	}
	return contractWithAnchor(runner, in, modules, root, nil, nil, true)
}

// verifyGrantAssents is called after its caller has authenticated that the
// grant commits this contract and that its anchor commits that exact grant.
func verifyGrantAssents(in, contract M, assents []any, grantAnchor M, modules []string, root string, j *FencedJournal) Result {
	if !activeRecord(Obj(in["chain"]), grantAnchor) || grantAnchor["block_time"] == nil {
		return refused("CHAIN_FRAME_INVALID")
	}
	if code := CheckWitness(Obj(in["chain"]), grantAnchor); code != "" {
		return refused(code)
	}
	opt := maps.Clone(in)
	opt["contract"] = contract
	opt["assents"] = assents
	r, _ := contractWithAnchor("contract_assents", opt, modules, root, grantAnchor, j)
	return r
}

func contractWithAnchor(runner string, in M, modules []string, root string, grantAnchor M, journal *FencedJournal, subroutine ...bool) (result Result, handled bool) {
	ch := Obj(in["chain"])
	c := contractCheck{in: in, chain: ch, contract: Obj(in["contract"]), modules: modules, root: root, scope: ChainScope{Network: Str(ch["network"]), Genesis: Str(ch["genesis"])}}
	c.callerProvidesConclusion = len(subroutine) == 1 && subroutine[0]
	if code := ObserveChain(ch, in); code != "" {
		return refused(code), true
	}
	c.journal = journal
	if j := Obj(in["journal"]); j != nil && journal == nil {
		var code string
		c.journal, code = JournalFromSeed(j, c.scope, root)
		if code != "" {
			return refused(code), true
		}
		if code = c.journal.Check(c.scope); code != "" {
			return refused(code), true
		}
	}
	after := observeJournal(c.journal, in)
	defer func() { result = after(result) }()
	if code := c.wire(c.contract, "seallink-contract/1"); code != "" {
		return refused(code), true
	}
	if runner == "termination" {
		env := Obj(in["termination"])
		if code := c.wire(env, "seallink-termination/1"); code != "" {
			return refused(code), true
		}
		c.height = Int(ch["tip_height"])
		c.clock = Int(ch["now"])
		if c.journal != nil {
			preview, code := c.journal.commandPreview(c.scope)
			if code != "" {
				return refused(code), true
			}
			trial := c
			trial.journal = preview
			if r := trial.termination(env); r.Verdict != "ADMIT" {
				return r, true
			}
		}
		return c.termination(env), true
	}
	list := Arr(in["assents"])
	if runner == "assent" {
		list = []any{in["assent"]}
	}
	for _, v := range list {
		if code := c.wire(Obj(v), "seallink-assent/1"); code != "" {
			if runner == "contract_assents" && !isPropagatedAssentCode(code) {
				return refused(invalidAssent), true
			}
			return refused(code), true
		}
	}
	if grantAnchor != nil {
		c.height = Int(grantAnchor["confirmed_height"])
		c.clock = Int(grantAnchor["block_time"])
		c.anchored = true
	} else if code := c.prepareTime(); code != "" {
		return refused(code), true
	}
	covered := map[string]bool{}
	if runner == "contract_assents" {
		signingKeys := map[string]bool{}
		names, wards, policies := map[bindingPoint]map[string]bool{}, map[string]bool{}, map[string]bool{}
		for _, x := range Arr(c.contract["parties"]) {
			p := Obj(x)
			pin := Obj(p["name_pin"])
			for _, key := range stringsIn(Obj(p["signing_policy"])["pks"]) {
				if signingKeys[key] {
					return refused("CONTRACT_TERMS_MISMATCH"), true
				}
				signingKeys[key] = true
			}
			if pin != nil {
				k := originPoint(pin["registration"])
				n := Str(pin["name"])
				if names[k][n] {
					return refused("CONTRACT_TERMS_MISMATCH"), true
				}
				if names[k] == nil {
					names[k] = map[string]bool{}
				}
				names[k][n] = true
			}
			if w := Str(p["ward_origin_id"]); w != "" {
				if wards[w] {
					return refused("CONTRACT_TERMS_MISMATCH"), true
				}
				wards[w] = true
			}
			if pin == nil {
				key := objectSHA(p["signing_policy"])
				if policies[key] {
					return refused("CONTRACT_TERMS_MISMATCH"), true
				}
				policies[key] = true
			}
		}
	}
	for _, v := range list {
		env := Obj(v)
		id := Str(Obj(env["payload"])["party_id"])
		if covered[id] {
			return refused(invalidAssent), true
		}
		covered[id] = true
		r := c.assent(env)
		if r.Verdict != "ADMIT" {
			if runner == "contract_assents" && r.Verdict == "REFUSE" && !isPropagatedAssentCode(r.Refusal) {
				return refused(invalidAssent), true
			}
			return r, true
		}
	}
	if runner == "contract_assents" && len(covered) != len(Arr(c.contract["parties"])) {
		return refused(invalidAssent), true
	}
	// This operation verifies detached signatures and their historical anchors.
	// The bound-grant path validates the contract and framework seal creations
	// before granting authority (SPEC-05 §2.3 and SPEC-06 §4).
	return admitted(), true
}
func isPropagatedAssentCode(s string) bool {
	return strings.HasPrefix(s, "CHAIN_") || strings.HasPrefix(s, "JOURNAL_") || strings.HasPrefix(s, "ORIGIN_") || s == "SUBJECT_ENDED" || s == "CRED_ISSUER_CLOSED" || s == "WARD_AUTONOMOUS_FORBIDDEN" || s == "GUARDIAN_INACTIVE" || s == "GUARDIAN_QUORUM_UNMET"
}

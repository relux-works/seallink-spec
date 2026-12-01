package seallink

import (
	"encoding/hex"
	"maps"
	"strings"
)

const invalidAssent = "CONTRACT_ASSENT_INVALID"

func admitted() Result { return Result{Verdict: "ADMIT"} }

type contractCheck struct {
	in, chain, contract M
	modules             []string
	root                string
	scope               ChainScope
	journal             *FencedJournal
	height, clock       int64
	anchored            bool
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
	ch := maps.Clone(in)
	ch["name"] = pin["name"]
	ch["expected_registration"] = pin["registration"]
	ch["expected_owner_policy"] = pin["owner_policy"]
	ch["check_role"] = role
	ch["presented_role_policy"] = policy
	ch["at_height"] = height
	delete(ch, "check_manifest")
	if code := resolveNameCode(ch, modules, root, j); code != "" {
		return "", code
	}
	l := originLines(chain)[originPoint(pin["registration"])]
	if !l.complete(Int(chain["tip_height"])) {
		return "", "NAME_HISTORY_UNAVAILABLE"
	}
	prev := M(nil)
	oid := ""
	for index, v := range l.updates() {
		u := Obj(v)
		if int64(index) >= defaultNum(in, "max_history_steps", 4096) {
			return "", "NAME_HISTORY_UNAVAILABLE"
		}
		if !activeRecord(chain, u) {
			return "", "CHAIN_OBSERVATION_VOID"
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
			f, code := txFrame(u)
			if code != "" {
				return "", code
			}
			if f["action"] == "0x0b" {
				hc := Int(f["h_c"])
				if prev == nil || hc < Int(l.first()["confirmed_height"]) || hc > Int(u["confirmed_height"]) {
					return "", "CHAIN_FRAME_INVALID"
				}
				br := M{"type": "seallink-credential-break/1", "issuer": M{"name": pin["name"], "registration": pin["registration"]}, "genesis": chain["genesis"], "h_c": hc, "compromised_policy": policy, "role": role, "name_input": M{"txid": prev["txid"], "vout": prev["vout"]}}
				raw, err := Canonical(br)
				if err != nil {
					return "", "WIRE_MEMBER"
				}
				if hc <= height && f["commitment"] == hex.EncodeToString(taggedBytes(Str(br["type"]), raw)) {
					tx := Obj(Obj(chain["txs"])[Str(u["txid"])])
					if code := CheckWitness(chain, tx); code != "" {
						return "", code
					}
					return "", "CRED_ISSUER_CLOSED"
				}
			}
		}
		prev = u
	}
	if j != nil {
		subj := M{"subject_kind": "role", "name": pin["name"], "registration": pin["registration"], "role": role, "policy_sha256": objectSHA(policy)}
		if prior := j.Closure("CRED_ISSUER_CLOSED", subj); len(prior) > 0 && Int(Obj(prior["subject"])["cutoff_height"]) <= height {
			return "", "CRED_ISSUER_CLOSED"
		}
	}
	return oid, ""
}
func (c *contractCheck) verifyParty(env, party M, ward bool) Result {
	p := Obj(env["payload"])
	pin := Obj(party["name_pin"])
	governance := Obj(p["guardian_context"])
	if n, ok := p["party_name"]; ok && n != pin["name"] {
		return refused(invalidAssent)
	}
	oid := Str(party["ward_origin_id"])
	if ward {
		if governance == nil {
			return refused("WARD_AUTONOMOUS_FORBIDDEN")
		}
		if governance["ward_name"] != pin["name"] || governance["origin_id"] != oid {
			return refused("ORIGIN_UNVERIFIED")
		}
		if governance["event_class"] != "contract_assent" {
			return refused("GUARDIAN_QUORUM_UNMET")
		}
	} else {
		if governance != nil || !sameDoc(Obj(env["signatures"])["policy"], party["signing_policy"]) {
			return refused("WIRE_SIGNATURE")
		}
		if pin == nil {
			return admitted()
		}
		var code string
		oid, code = authorityHistory(c.chain, c.in, pin, Obj(party["signing_policy"]), "grant", c.height, c.journal, c.modules, c.root)
		if code == "WIRE_SIGNATURE" || code == "NAME_ROLE_CHANGED" {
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
	result, active := VerifyOriginJournal(opts, c.modules, c.root, c.journal)
	if result.Verdict != "ADMIT_WARD" && result.Verdict != "ADMIT_AUTONOMOUS" {
		return result
	}
	if !sameDoc(pin, active) {
		return refused(bindingInvalid)
	}
	if ward {
		return incomplete("guardian roster and authenticated per-slot quorum")
	}
	if result.Verdict == "ADMIT_WARD" {
		return refused("WARD_AUTONOMOUS_FORBIDDEN")
	}
	return admitted()
}
func (c *contractCheck) prepareTime() string {
	c.height = Int(c.chain["tip_height"])
	c.clock = Int(c.chain["now"])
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
		if h, ok := c.in["anchor_height"]; ok && Int(h) != c.height {
			return "CHAIN_FRAME_INVALID"
		}
	} else if h, ok := c.in["anchor_height"]; ok && h != nil {
		// A caller can pass a verified grant anchor height/time; these inputs
		// must be bound to a chain observation (a detached height is not proof).
		c.height = Int(h)
		c.anchored = true
		t, ok := c.in["anchor_time"]
		if !ok || c.height > Int(c.chain["tip_height"]) {
			return "CHAIN_FRAME_INVALID"
		}
		c.clock = Int(t)
		return "CHAIN_FRAME_INVALID"
	}
	return ""
}
func (c *contractCheck) assent(env M) Result {
	p := Obj(env["payload"])
	if p["target_type"] != "seallink-contract/1" || p["target_id"] != objectSHA(c.contract) {
		return refused(invalidAssent)
	}
	t1, t2 := Int(p["issued_at"]), Int(p["expires_at"])
	if t1 > c.clock || c.clock >= t2 || t2-t1 > 259200 || c.clock-t1 > 259200 {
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
	if ward && c.anchored {
		id := Str(c.in["assent_anchor_txid"])
		proof := Obj(c.in["assent_batch_proof"])
		if id == "" {
			context := Obj(Obj(c.in["assent_anchors"])[Str(party["party_id"])])
			id = Str(context["assent_anchor_txid"])
			proof = Obj(context["assent_batch_proof"])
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
	return c.verifyParty(env, party, ward)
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
	if !allowed {
		return refused("CONTRACT_TERMS_MISMATCH")
	}
	policy := Obj(Obj(env["signatures"])["policy"])
	parties := Arr(c.contract["parties"])
	if branch == "arbiter" {
		if policy == nil || env["guardian_approvals"] != nil {
			return refused("WIRE_SIGNATURE")
		}
		mp := M{"m": 1, "pks": []any{Obj(c.contract["moderation"])["moderator_key"]}}
		if !sameDoc(policy, c.contract["arbiter_signing_policy"]) && !sameDoc(policy, mp) {
			return refused("WIRE_SIGNATURE")
		}
		for _, v := range parties {
			for _, a := range Arr(Obj(Obj(v)["signing_policy"])["pks"]) {
				for _, b := range Arr(policy["pks"]) {
					if a == b {
						return refused("WIRE_SIGNATURE")
					}
				}
			}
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
		if party == nil {
			return refused("WIRE_SIGNATURE")
		}
		if r := c.verifyParty(env, party, gc != nil); r.Verdict != "ADMIT" {
			return r
		}
	}
	if id := Str(c.in["spend_txid"]); id != "" {
		bytes, _ := Canonical(p)
		tx, code := c.anchor(id, "0x08", hex.EncodeToString(taggedBytes(Str(p["type"]), bytes)))
		if code != "" {
			return refused(code)
		}
		if !originSpends(tx, originPoint(seal)) {
			return refused("CHAIN_FRAME_INVALID")
		}
	}
	return admitted()
}
func contractRun(runner string, in M, modules []string, root string) (Result, bool) {
	if runner != "assent" && runner != "contract_assents" && runner != "termination" {
		return Result{}, false
	}
	return contractWithAnchor(runner, in, modules, root, nil, nil)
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

func contractWithAnchor(runner string, in M, modules []string, root string, grantAnchor M, journal *FencedJournal) (Result, bool) {
	ch := Obj(in["chain"])
	c := contractCheck{in: in, chain: ch, contract: Obj(in["contract"]), modules: modules, root: root, scope: ChainScope{Network: Str(ch["network"]), Genesis: Str(ch["genesis"])}}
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
	// A supplied contract seal is a real confirmed output. Requiring W
	// here prevents an assent from authenticating an unusable custody script.
	if seal := Obj(c.contract["seal"]); seal != nil {
		fund := Obj(Obj(ch["txs"])[Str(seal["txid"])])
		output := originOutput(ch, originPoint(seal))
		if !activeRecord(ch, fund) || output == nil {
			return refused("CONTRACT_SEAL_MISSING"), true
		}
		if expect := originScriptHex(seal["script_policy"]); expect == "" || Str(output["script_pubkey_hex"]) != expect {
			return refused("CONTRACT_SEAL_MISSING"), true
		}
		if code := CheckWitness(ch, fund); code != "" {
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
		names, wards, policies := map[bindingPoint]map[string]bool{}, map[string]bool{}, map[string]bool{}
		for _, x := range Arr(c.contract["parties"]) {
			p := Obj(x)
			pin := Obj(p["name_pin"])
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
	return admitted(), true
}
func isPropagatedAssentCode(s string) bool {
	return strings.HasPrefix(s, "CHAIN_") || strings.HasPrefix(s, "JOURNAL_") || strings.HasPrefix(s, "ORIGIN_") || s == "SUBJECT_ENDED" || s == "CRED_ISSUER_CLOSED"
}

package seallink

import (
	"encoding/hex"
	"maps"
	"slices"
	"strings"
)

func logArtifactID(identity M) string {
	b, e := Canonical(M{"digest": identity["digest"], "scheme": identity["scheme"]})
	if e != nil {
		return ""
	}
	return hex.EncodeToString(taggedBytes("seallink-artifact-id/1", b))
}
func logActorKey(pin M) string {
	id, _ := logJCSHash(M{"name": pin["name"], "registration": pin["registration"]})
	return id
}
func logTicketMap(r Result) Result {
	if r.Verdict != "REFUSE" {
		return r
	}
	switch r.Refusal {
	case "LOG_COMPROMISED", "CRED_ISSUER_CLOSED", "JOURNAL_LOST", "JOURNAL_FENCED", "CHAIN_MISMATCH", "CHAIN_OBSERVATION_VOID", "CHAIN_UNHEALTHY", "CHAIN_NODE_DISAGREEMENT", "CHAIN_CLOCK_ERROR", "CHAIN_TIP_STALE":
		return r
	case "LOG_ENTRY_REVOKED", "CRED_REVOKED_FOR_CAUSE", "SEAL_SPENT", "CRED_WINDOW_CLOSED":
		return refused("ARTIFACT_POLICY_DENIED")
	default:
		return refused("TICKET_PROOF_INVALID")
	}
}

func logTicket(in M, mods []string, root string, j *FencedJournal) (result Result) {
	in = logWithBudget(in)
	ch, policy, t := Obj(in["chain"]), Obj(in["policy"]), Obj(in["ticket"])
	if j != nil {
		if c := j.Check(journalRunnerScope(in)); c != "" {
			return refused(c)
		}
	}
	if c := ObserveChain(ch, in); c != "" {
		return refused(c)
	}
	if !slices.Contains(mods, "artifact-notarization") {
		return refused("ACTION_UNSUPPORTED")
	}
	if c := logWire(t, "seallink-ticket/1", mods, root); c != "" {
		return refused(c)
	}
	if code := ValidateSchema(root, "schemas/profile-artifact.schema.json#/$defs/GatekeeperPolicy", policy); code != "" {
		return refused("WIRE_MEMBER")
	}
	if t["network"] != ch["network"] || t["genesis"] != ch["genesis"] {
		return refused("CHAIN_MISMATCH")
	}
	target := logArtifactID(Obj(t["artifact_identity"]))
	if target != Str(t["target_sha256"]) {
		return refused("TICKET_PROOF_INVALID")
	}
	if x, ok := policy["bootstrap_expires_at"]; ok && Int(ch["now"]) >= Int(x) {
		return refused("ARTIFACT_POLICY_DENIED")
	}
	notaries := map[string]M{}
	for _, v := range Arr(policy["trusted_notaries"]) {
		m := Obj(v)
		k := logActorKey(Obj(m["notary_pin"]))
		if notaries[k] != nil {
			return refused("ARTIFACT_POLICY_DENIED")
		}
		notaries[k] = m
	}
	releases := map[string]M{}
	for _, v := range Arr(policy["trusted_release_issuers"]) {
		m := Obj(v)
		k := logActorKey(Obj(m["issuer_pin"]))
		if releases[k] != nil {
			return refused("ARTIFACT_POLICY_DENIED")
		}
		releases[k] = m
	}
	// Gossip references only locally trusted identities and ticket objects.
	targets := map[string]bool{"target:" + target + "|*": true}
	for _, v := range Arr(t["notarizations"]) {
		p := Obj(Obj(Obj(v)["notary_act"])["payload"])
		if notaries[logActorKey(Obj(p["notary"]))] != nil {
			id, _ := logJCSHash(p)
			targets["act:"+id+"|*"] = true
		}
	}
	release := Obj(t["release"])
	rp := Obj(release["payload"])
	rid, _ := logJCSHash(rp)
	if release != nil {
		targets["rel:"+rid+"|*"] = true
	}
	type gossipKey struct{ actor, role, denial, logID string }
	pending := map[gossipKey]int64{}
	for _, v := range Arr(in["provisional_revocations"]) {
		env := Obj(v)
		p := Obj(env["payload"])
		role := Str(p["role"])
		pin := Obj(p["issuer"])
		key := logActorKey(pin)
		var trust M
		if role == "notary" {
			trust = notaries[key]
		} else if role == "release" {
			trust = releases[key]
		}
		if trust == nil || !targets[Str(p["denial_key"])] || p["network"] != ch["network"] || p["genesis"] != ch["genesis"] {
			continue
		}
		if c := logWire(env, "seallink-log-revocation/1", mods, root); c != "" {
			continue
		}
		res := logDocumentIssuer(in, env, pin, role, Int(ch["tip_height"]), true, mods, root, nil)
		if res.Verdict == "ADMIT" {
			gk := gossipKey{key, role, Str(p["denial_key"]), Str(p["log_id"])}
			pending[gk] = max(pending[gk], Int(p["state_seq"]))
		}
		if res.Verdict == "UNIMPLEMENTED" {
			return res
		}
	}
	if len(pending) != 0 {
		defer func() {
			if len(pending) != 0 {
				result = refused("ARTIFACT_POLICY_DENIED")
			}
		}()
	}
	// A ticket with outstanding signed gossip first verifies on an isolated
	// journal view. Only a completely superseded set may reach durable state.
	durable := j
	if len(pending) > 0 && j != nil {
		var code string
		j, code = logReadOnlyFork(j)
		if code != "" {
			return refused(code)
		}
	}
	supersede := func(actor, role string, record, proof M, ids map[string]bool) {
		if !logGossipRecordBound(proof, record) {
			return
		}

		p := Obj(record["payload"])
		for key, seq := range pending {
			if key.actor == actor && key.role == role && key.denial == Str(p["denial_key"]) && ids[key.logID] && Int(p["state_seq"]) > seq {
				delete(pending, key)
			}
		}
	}
	args := maps.Clone(in)
	args["require_custody_chain"] = true
	args["allow_reinstatement"] = policy["allow_reinstatement"]
	if release == nil && policy["require_release"] == true {
		return refused("ARTIFACT_POLICY_DENIED")
	}
	if release != nil {
		if rp["target_sha256"] != target {
			return refused("TICKET_PROOF_INVALID")
		}
		trust := releases[logActorKey(Obj(rp["issuer"]))]
		if trust == nil {
			return refused("ARTIFACT_POLICY_DENIED")
		}
		product := Str(rp["product_id"])
		// Product prefixes end at a slash; a more specific matching scope
		// displaces a broader issuer's authority.
		score := func(policy M) int {
			val, present := policy["allowed_product_prefixes"]
			if !present {
				return 0
			}
			n := -1
			for _, p := range Arr(val) {
				x := Str(p)
				if strings.HasPrefix(product, x) && len(x) > n {
					n = len(x)
				}
			}
			return n
		}
		ours := score(trust)
		if ours < 0 {
			return refused("ARTIFACT_POLICY_DENIED")
		}
		for _, other := range releases {
			if score(other) > ours {
				return refused("ARTIFACT_POLICY_DENIED")
			}
		}
		if Int(rp["release_seq"]) < Int(Obj(policy["release_floor"])[product]) {
			return refused("ARTIFACT_POLICY_DENIED")
		}
		if (rp["lifecycle"] == "log_tracked") != (trust["log_id"] != nil) {
			return refused("ARTIFACT_POLICY_DENIED")
		}
		options := maps.Clone(args)
		var ids map[string]bool
		options["__head_lineage"] = &ids
		options["release"] = release
		options["anchor_txid"] = t["release_anchor_txid"]
		ctx := M{}
		for k, v := range t {
			if rest, ok := strings.CutPrefix(k, "release_"); ok {
				ctx[rest] = v
			}
		}
		ctx["state_record_inclusion"] = t["release_state_inclusion"]
		options["log_ctx"] = ctx
		if a := trust["trusted_epoch_anchor"]; a != nil {
			options["trusted_epoch_anchor"] = a
		}
		if lid, ok := trust["log_id"]; ok {
			options["expected_log_id"] = lid
		}
		if hb, ok := trust["heartbeat_max_blocks"]; ok {
			options["heartbeat_max_blocks"] = hb
		}
		if r := logDocumentRun(logDocuments["release"], options, mods, root, j); r.Verdict != "ADMIT" {
			return logTicketMap(r)
		}
		if rp["lifecycle"] == "log_tracked" {
			supersede(logActorKey(Obj(rp["issuer"])), "release", Obj(ctx["state_record"]), Obj(ctx["smt_proof"]), ids)
		}
	}
	seen, discharged := map[string]bool{}, map[string]bool{}
	claims := map[string]int64{}
	var passers int64
	var first Result
	for _, v := range Arr(t["notarizations"]) {
		entry := Obj(v)
		env := Obj(entry["notary_act"])
		p := Obj(env["payload"])
		key := logActorKey(Obj(p["notary"]))
		trust := notaries[key]
		if trust == nil {
			continue
		}
		if seen[key] {
			return refused("TICKET_PROOF_INVALID")
		}
		seen[key] = true
		if trust["log_id"] != nil && p["lifecycle"] != "log_tracked" {
			return refused("ARTIFACT_POLICY_DENIED")
		}
		if p["network"] != ch["network"] || p["genesis"] != ch["genesis"] {
			return refused("CHAIN_MISMATCH")
		}
		details := Obj(p["details"])
		if p["act_kind"] != "artifact-notarization" || p["target_sha256"] != target || logArtifactID(Obj(details["artifact_identity"])) != target {
			if first.Verdict == "" {
				first = refused("TICKET_PROOF_INVALID")
			}
			continue
		}
		opts := maps.Clone(args)
		var ids map[string]bool
		opts["__head_lineage"] = &ids
		opts["notary"] = env
		opts["anchor_txid"] = entry["anchor_txid"]
		ctx := maps.Clone(entry)
		ctx["smt_proof"] = entry["act_smt_proof"]
		ctx["state_record"] = entry["act_state_record"]
		ctx["state_record_inclusion"] = entry["act_state_inclusion"]
		opts["log_ctx"] = ctx
		if a := trust["trusted_epoch_anchor"]; a != nil {
			opts["trusted_epoch_anchor"] = a
		}
		if lid, ok := trust["log_id"]; ok {
			opts["expected_log_id"] = lid
		}
		if hb, ok := trust["heartbeat_max_blocks"]; ok {
			opts["heartbeat_max_blocks"] = hb
		}
		if r := logDocumentRun(logDocuments["notary_act"], opts, mods, root, j); r.Verdict != "ADMIT" {
			if logTicketMap(r).Refusal == "ARTIFACT_POLICY_DENIED" {
				return logTicketMap(r)
			}
			if first.Verdict == "" {
				first = logTicketMap(r)
			}
			continue
		}
		if p["lifecycle"] == "log_tracked" {
			hp := Obj(Obj(entry["head_checkpoint"])["payload"])
			if hp == nil {
				hp = Obj(Obj(entry["checkpoint"])["payload"])
			}
			proof := Obj(entry["target_smt_proof"])
			if proof["key_str"] != "target:"+target+"|*" || !VerifySmtProof(proof, strictHex(Str(hp["denials_root"]), 32)) {
				if first.Verdict == "" {
					first = refused("TICKET_PROOF_INVALID")
				}
				continue
			}
			head, headID := Obj(entry["head_checkpoint"]), Str(entry["head_checkpoint_txid"])
			if head == nil {
				head, headID = Obj(entry["checkpoint"]), Str(entry["checkpoint_txid"])
			}
			opts["predecessor_chain"] = entry["predecessor_chain"]
			if r := logDenial(opts, proof, Obj(entry["target_state_record"]), Obj(entry["target_state_inclusion"]), head, headID, "target:"+target+"|*", "notary", mods, root, j); r.Verdict != "ADMIT" {
				if logTicketMap(r).Refusal == "ARTIFACT_POLICY_DENIED" {
					return logTicketMap(r)
				}
				if first.Verdict == "" {
					first = logTicketMap(r)
				}
				continue
			}
			supersede(key, "notary", Obj(entry["act_state_record"]), Obj(entry["act_smt_proof"]), ids)
			supersede(key, "notary", Obj(entry["target_state_record"]), Obj(entry["target_smt_proof"]), ids)
			discharged[key] = true
		}
		pass := map[string]bool{}
		for _, raw := range Arr(details["claims"]) {
			cl := Obj(raw)
			if cl["verdict"] == "fail" {
				return refused("ARTIFACT_POLICY_DENIED")
			}
			if cl["verdict"] == "pass" {
				pass[Str(cl["claim_id"])] = true
			}
		}
		if len(pass) > 0 {
			passers++
		}
		for k := range pass {
			claims[k]++
		}
	}
	absent := map[string]bool{}
	for _, v := range Arr(t["absent_notary_proofs"]) {
		proof := Obj(v)
		env := Obj(proof["head_checkpoint"])
		p := Obj(env["payload"])
		key := logActorKey(Obj(p["issuer"]))
		trust := notaries[key]
		if trust == nil || trust["log_id"] == nil || absent[key] || discharged[key] || p["role"] != "notary" || proof["log_id"] != trust["log_id"] && proof["log_id"] != p["log_id"] {
			return refused("TICKET_PROOF_INVALID")
		}
		absent[key] = true
		opts := maps.Clone(args)
		var ids map[string]bool
		opts["__head_lineage"] = &ids
		if a := trust["trusted_epoch_anchor"]; a != nil {
			opts["trusted_epoch_anchor"] = a
		}
		frozen := false
		opts["__head_frozen"] = &frozen
		logForwardCatchup(opts, proof)
		opts["checkpoint"] = env
		opts["checkpoint_txid"] = proof["head_checkpoint_txid"]
		opts["expected_log_id"] = trust["log_id"]
		if pred, ok := proof["predecessor_chain"]; ok {
			opts["predecessor_chain"] = pred
		}
		if r, _ := VerifyLogCheckpoint(opts, mods, root, j); r.Verdict != "ADMIT" {
			return logTicketMap(r)
		}
		headTx := Obj(Obj(ch["txs"])[Str(proof["head_checkpoint_txid"])])
		if v, ok := trust["heartbeat_max_blocks"]; ok && !frozen && (p["terminal"] != true || p["handover_next_policy"] != nil) && Int(ch["tip_height"])-Int(headTx["confirmed_height"]) > Int(v) {
			return refused("ARTIFACT_POLICY_DENIED")
		}
		smt := Obj(proof["target_smt_proof"])
		if smt["key_str"] != "target:"+target+"|*" || !VerifySmtProof(smt, strictHex(Str(p["denials_root"]), 32)) {
			return refused("TICKET_PROOF_INVALID")
		}
		if r := logDenial(opts, smt, Obj(proof["target_state_record"]), Obj(proof["target_state_inclusion"]), env, Str(proof["head_checkpoint_txid"]), "target:"+target+"|*", "notary", mods, root, j); r.Verdict != "ADMIT" {
			return logTicketMap(r)
		}
		supersede(key, "notary", Obj(proof["target_state_record"]), Obj(proof["target_smt_proof"]), ids)
		discharged[key] = true
	}
	if len(pending) > 0 {
		return refused("ARTIFACT_POLICY_DENIED")
	}
	if first.Verdict != "" {
		return first
	}
	if policy["mode"] == "hardened" {
		for key, tr := range notaries {
			if tr["log_id"] != nil && !discharged[key] {
				return refused("TICKET_PROOF_INVALID")
			}
		}
	}
	need := Int(policy["quorum_m"])
	for _, claim := range Arr(policy["required_claims"]) {
		if claims[Str(claim)] < need {
			return refused("ARTIFACT_POLICY_DENIED")
		}
	}
	if len(Arr(policy["required_claims"])) == 0 && passers < need {
		return refused("ARTIFACT_POLICY_DENIED")
	}
	if durable != j {
		recheck := maps.Clone(in)
		delete(recheck, "provisional_revocations")
		// Budget belongs to the verification attempt.
		delete(recheck, "__checkpoint_walk")
		return logTicket(recheck, mods, root, durable)
	}
	return Result{Verdict: "ADMIT"}
}

// A speculative ticket needs only the two indexes used by checkpoint and
// document verification. Give it a private CAS witness and entry stream.
func logReadOnlyFork(source *FencedJournal) (*FencedJournal, string) {
	source.mu.Lock()
	defer source.mu.Unlock()
	j, code := NewFencedJournal(source.head.JournalID, source.head.Scope)
	if code != "" {
		return nil, code
	}
	for key, v := range source.logHeads {
		j.logHeads[key] = journalClone(v)
		j.indexLogHead(key, v)
	}
	for key, v := range source.closures {
		j.closures[key] = journalClone(v)
		j.indexLogClosure(v)
	}
	return j, ""
}

// An absent leaf has no authenticated state sequence. Only a record whose
// bytes are committed by the verified included leaf may retire gossip.
func logGossipRecordBound(proof, record M) bool {
	if record == nil || proof["state"] != "included" || proof["key_str"] != Obj(record["payload"])["denial_key"] {
		return false
	}
	id, err := logJCSHash(record)
	return err == nil && proof["value"] == id
}

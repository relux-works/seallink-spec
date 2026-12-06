package seallink

import (
	"encoding/hex"
	"maps"
	"slices"
)

type signedDocument struct{ field, role, typ, action, denial string }

var logDocuments = map[string]signedDocument{
	"credential": {"credential", "cred", "seallink-credential/1", "0x09", "cred:"},
	"notary_act": {"notary", "notary", "seallink-notary/1", "0x04", "act:"},
	"release":    {"release", "release", "seallink-release/1", "0x09", "rel:"},
}

func logDirectSignedAnchor(in, env M, action string) (int64, string) {
	ch := Obj(in["chain"])
	tx := Obj(Obj(ch["txs"])[Str(in["anchor_txid"])])
	if !activeRecord(ch, tx) {
		return 0, "CRED_ANCHOR_MISSING"
	}
	digest, err := logJCSHash(env)
	if err != nil {
		return 0, "WIRE_MEMBER"
	}
	height := Int(tx["confirmed_height"])
	if Int(ch["tip_height"])-height+1 < max(int64(1), defaultNum(in, "operator_min_depth", 1), defaultNum(in, "required_depth", 1)) {
		return 0, "CHAIN_DEPTH_INSUFFICIENT"
	}
	if c := CheckWitness(ch, tx); c != "" {
		return 0, c
	}
	f, c := txFrame(tx)
	if c != "" {
		return 0, c
	}
	if f["action"] != action || f["commitment"] != digest {
		return 0, "CRED_ANCHOR_MISSING"
	}
	return height, ""
}

func logActorEqual(a, b M) bool {
	return Str(a["name"]) != "" && a["name"] == b["name"] && samePoint(Obj(a["registration"]), Obj(b["registration"]))
}

// A document's older batch checkpoint can be a leaf in the head's authenticated
// checkpoints_root. Authenticate its physical anchor and historical role here.
// The caller must verify both Merkle proofs and the head's walk to the local pin.
func logHistoricalLeaf(options, epoch, env M, txid string, modules []string, root string, j *FencedJournal) Result {
	p, chain := Obj(env["payload"]), Obj(options["chain"])
	if code := logWire(env, "seallink-log-checkpoint/1", modules, root); code != "" {
		return refused(code)
	}
	if p["network"] != chain["network"] || p["genesis"] != chain["genesis"] {
		return refused("CHAIN_MISMATCH")
	}
	depth := max(int64(1), defaultNum(options, "operator_min_depth", 1), defaultNum(options, "required_depth", 1))
	cp, code := logAnchor(chain, env, txid, depth)
	if code != "" {
		return refused(code)
	}
	anchorTx := Obj(Obj(chain["txs"])[Str(epoch["checkpoint_txid"])])
	if !activeRecord(chain, anchorTx) || cp.height > Int(anchorTx["confirmed_height"]) {
		return refused(logBadFrame)
	}
	id, err := logScopedID(p, Str(epoch["predecessor_terminal_denials_root"]))
	if err != nil || id != epoch["log_id"] || p["log_id"] != id || !logPinnedGenesis(chain, p, Obj(options["genesis_seal"])) {
		return refused(logBadFrame)
	}
	seq := Int(p["seq"])
	if seq == 1 {
		if !logGenesis(p) || p["predecessor_log_id"] != nil &&
			(p["denials_root"] != epoch["predecessor_terminal_denials_root"] || p["predecessor_terminal_denials_root"] != p["denials_root"]) {
			return refused(logBadFrame)
		}
	} else {
		// The state leaf is invariant under RBF. Independently bind the
		// presented historical txid and its height to this log's seal spine.
		steps := seq - 1
		if !logCharge(options, steps) {
			return refused(logBadFrame)
		}
		left := steps
		if code := logWalkSpine(chain, cp, Obj(p["genesis_seal_outpoint"]), &left, steps, j); code != "" {
			return refused(code)
		}
	}
	if Int(p["batch_count"]) == 0 && Str(p["batch_root"]) != lHex(taggedBytes("seallink-batch-empty/1")) {
		return refused(logBadFrame)
	}
	auth := maps.Clone(options)
	if j != nil {
		view, c := logReadOnlyFork(j)
		if c != "" {
			return refused(c)
		}
		auth["__issuer_journal"] = view
	}
	return logAuthRole(chain, cp, auth, modules, root)
}

func logTrackedItem(in, env, pin M, d signedDocument, modules []string, root string, j *FencedJournal) (int64, Result) {
	p := Obj(env["payload"])
	ch := Obj(in["chain"])
	ctx := Obj(in["log_ctx"])
	lid := Str(p["log_id"])
	if j != nil && j.Closure("LOG_COMPROMISED", M{"subject_kind": "log", "log_id": lid, "role": d.role}) != nil {
		return 0, refused("LOG_COMPROMISED")
	}
	if ctx == nil {
		return 0, refused(logBadFrame)
	}
	cp, head := Obj(ctx["checkpoint"]), Obj(ctx["head_checkpoint"])
	txid, headID := Str(ctx["checkpoint_txid"]), Str(ctx["head_checkpoint_txid"])
	if head == nil && headID == "" {
		head = cp
		headID = txid
	}
	if cp == nil || txid == "" || head == nil || headID == "" {
		return 0, refused(logBadFrame)
	}
	cpp, hp := Obj(cp["payload"]), Obj(head["payload"])
	if !logActorEqual(Obj(cpp["issuer"]), pin) || !logActorEqual(Obj(hp["issuer"]), pin) || cpp["role"] != d.role || hp["role"] != d.role || cpp["log_id"] != lid {
		return 0, refused(logBadFrame)
	}
	options := maps.Clone(in)
	if _, supplied := ctx["trusted_epoch_anchor"]; supplied {
		return 0, refused(logBadFrame)
	}
	delete(options, "journal")
	delete(options, "expected_log_id")
	options["checkpoint"] = cp
	options["checkpoint_txid"] = txid
	options["is_head"] = false
	if preds, ok := ctx["predecessor_chain"]; ok {
		options["predecessor_chain"] = preds
	}
	// Past inclusion evidence never rewinds the persisted current head.
	historyJournal := j
	if j != nil && txid != headID && Int(cpp["seq"]) < Int(j.LogHead(lid)["max_seq"]) {
		// Verify the earlier envelope as cold inclusion evidence. The current
		// head below still authenticates its RFC 9162 proof against the journal.
		historyJournal = nil
	}
	var history Result
	anchor := Obj(options["trusted_epoch_anchor"])
	if txid != headID && anchor != nil && anchor["log_id"] == lid && Int(cpp["seq"]) < Int(anchor["seq"]) {
		history = logHistoricalLeaf(options, anchor, cp, txid, modules, root, j)
	} else {
		history, _ = VerifyLogCheckpoint(logProofSuffix(options, cpp), modules, root, historyJournal)
	}
	if r := history; r.Verdict != "ADMIT" {
		if r.Refusal == "CRED_ANCHOR_MISSING" && txid != headID {
			return 0, refused(logBadFrame)
		}
		return 0, r
	}
	addr, err := logJCSHash(env)
	if err != nil {
		return 0, refused("WIRE_MEMBER")
	}
	dig := hex.EncodeToString(taggedBytes("seallink-log-entry/1", []byte{1}, strictHex(addr, 32)))
	proof := Obj(ctx["batch_proof"])
	if proof["leaf_digest"] != dig || !validBatchProof(proof, Str(cpp["batch_root"])) {
		return 0, refused(logBadFrame)
	}
	options["checkpoint"] = head
	options["checkpoint_txid"] = headID
	options["is_head"] = true
	logForwardCatchup(options, ctx)
	if v, ok := in["expected_log_id"]; ok {
		options["expected_log_id"] = v
	}
	if headID != txid {
		ancestorHead, ancestorID := hp, headID
		if hp["log_id"] != lid {
			ancestorHead, ancestorID = logTerminalEvidence(options, cp, txid, j)
			if ancestorHead == nil {
				return 0, refused(logBadFrame)
			}
		}
		if ancestorID != txid {
			state, e := CheckpointStateID(cpp)
			if e != nil || !logInclusion(hex.EncodeToString(state), Int(cpp["seq"]), Int(ancestorHead["seq"]), Obj(ctx["checkpoints_proof"]), Str(ancestorHead["checkpoints_root"])) {
				return 0, refused(logBadFrame)
			}
		}
		if hp["log_id"] == lid && Int(cpp["seq"])+1 == Int(hp["seq"]) {
			options["prev_checkpoint"], options["prev_checkpoint_txid"] = cp, txid
		}
	} else if !logEqual(cp, head) {
		return 0, refused(logBadFrame)
	}
	frozen := false
	options["__head_frozen"] = &frozen
	if r, _ := VerifyLogCheckpoint(options, modules, root, j); r.Verdict != "ADMIT" {
		return 0, r
	}
	hh := Int(Obj(Obj(ch["txs"])[headID])["confirmed_height"])
	if hb, exists := in["heartbeat_max_blocks"]; exists && !frozen && (hp["terminal"] != true || hp["handover_next_policy"] != nil) && Int(ch["tip_height"])-hh > Int(hb) {
		return 0, refused("CRED_WINDOW_CLOSED")
	}
	id, _ := logJCSHash(p)
	key := d.denial + id + "|*"
	if r := logDenial(options, Obj(ctx["smt_proof"]), Obj(ctx["state_record"]), Obj(ctx["state_record_inclusion"]), head, headID, key, d.role, modules, root, j); r.Verdict != "ADMIT" {
		return 0, r
	}
	return Int(Obj(Obj(ch["txs"])[txid])["confirmed_height"]), Result{Verdict: "ADMIT"}
}

func logDocumentIssuer(in, env, pin M, role string, h int64, live bool, mods []string, root string, j *FencedJournal) Result {
	opts := maps.Clone(in)
	opts["envelope"] = env
	opts["issuer_pin"] = pin
	opts["role"] = role
	opts["anchor_height"] = h
	opts["resolve_at_tip"] = live
	return VerifyHistoricalIssuer(opts, mods, root, j)
}
func logDocumentRevocation(in, p M, seal M, action string, j *FencedJournal, root string, mods []string) Result {
	ch := Obj(in["chain"])
	id, _ := logJCSHash(p)
	sub := M{"subject_kind": "credential", "subject_id": id}
	if j != nil && j.Closure("CRED_REVOKED_FOR_CAUSE", sub) != nil {
		return refused("CRED_REVOKED_FOR_CAUSE")
	}
	if seal == nil {
		return Result{Verdict: "ADMIT"}
	}
	opts := maps.Clone(in)
	opts["seal"] = seal
	if c := sealCode(opts, false); c != "SEAL_SPENT" {
		if c == badScript {
			return refused("SEAL_UNAVAILABLE")
		}
		return logResult(c)
	}
	tx := Obj(Obj(ch["txs"])[Str(seal["txid"])])
	out := lOut(tx, seal["vout"])
	spent := Str(out["spent_by_txid"])
	spending := Obj(Obj(ch["txs"])[spent])
	f, c := txFrame(spending)
	if c != "" {
		return refused(c)
	}
	if f["action"] != action {
		return refused("SEAL_SPENT")
	}
	if c := CheckWitness(ch, spending); c != "" {
		return refused(c)
	}
	if doc, ok := in["withdrawal_doc"]; ok {
		m := Obj(doc)
		if c := logWire(m, "seallink-credential-withdrawal/1", mods, root); c != "" {
			return refused(logBadFrame)
		}
		b, e := Canonical(m)
		if e != nil || m["credential_id"] != id || m["genesis"] != ch["genesis"] || f["commitment"] != hex.EncodeToString(taggedBytes("seallink-credential-withdrawal/1", b)) {
			return refused(logBadFrame)
		}
	}
	if j != nil {
		body := M{"subject": sub, "cause": "CRED_REVOKED_FOR_CAUSE", "spend_txid": spent, "observed_at": ch["now"]}
		if c := j.RecordClosure(journalRunnerScope(in), body, root); c != "" {
			return refused(c)
		}
	}
	return refused("CRED_REVOKED_FOR_CAUSE")
}

func logDocumentRun(d signedDocument, in M, modules []string, root string, j *FencedJournal) Result {
	in = logWithBudget(in)
	ch := Obj(in["chain"])
	env := Obj(in[d.field])
	if env == nil && d.role == "notary" {
		env = Obj(in["notary_act"])
	}
	if code := logWire(env, d.typ, modules, root); code != "" {
		return refused(code)
	}
	p := Obj(env["payload"])
	pin := Obj(p["issuer"])
	if d.role == "notary" {
		pin = Obj(p["notary"])
	}
	if valid, ok := in["supported_kinds"]; d.role == "cred" && ok && !slices.Contains(Arr(valid), p["credential_kind"]) {
		return refused("WIRE_TYPE")
	}
	if code := ObserveChain(ch, in); code != "" {
		return refused(code)
	}
	if p["network"] != ch["network"] || p["genesis"] != ch["genesis"] {
		return refused("CHAIN_MISMATCH")
	}
	if j != nil {
		if code := j.Check(journalRunnerScope(in)); code != "" {
			return refused(code)
		}
	}
	if d.role == "release" && p["target_sha256"] != logArtifactID(Obj(p["artifact_identity"])) || d.role == "notary" && p["act_kind"] == "artifact-notarization" && p["target_sha256"] != logArtifactID(Obj(Obj(p["details"])["artifact_identity"])) {
		return refused("WIRE_MEMBER")
	}
	if d.role == "notary" && p["act_kind"] == "contract-ruling" {
		details := Obj(p["details"])
		if p["target_sha256"] != details["contract_id"] {
			return refused("WIRE_MEMBER")
		}
		if contract, ok := in["contract_obj"]; ok {
			c := Obj(contract)
			if v := logWire(c, "seallink-contract/1", modules, root); v != "" {
				return refused(v)
			}
			if c["network"] != p["network"] || c["genesis"] != p["genesis"] {
				return refused("CHAIN_MISMATCH")
			}
			id, _ := logJCSHash(c)
			if details["contract_id"] != id {
				return refused("CONTRACT_ID_MISMATCH")
			}
			for _, v := range Arr(details["disclosed_clause_indices"]) {
				if Int(v) >= int64(len(Arr(c["clause_commitments"]))) {
					return refused("CONTRACT_TERMS_MISMATCH")
				}
			}
		}
	}
	var h int64
	var r Result
	if p["lifecycle"] == "log_tracked" {
		h, r = logTrackedItem(in, env, pin, d, modules, root, j)
		if r.Verdict != "ADMIT" {
			return r
		}
	} else {
		var code string
		h, code = logDirectSignedAnchor(in, env, d.action)
		if code != "" {
			return refused(code)
		}
	}
	live := p["lifecycle"] == "revocable"
	if d.role == "cred" {
		s := Obj(p["subject"])
		switch s["mode"] {
		case "name":
			opts := maps.Clone(in)
			subject := Obj(s["name_pin"])
			opts["name"] = subject["name"]
			opts["expected_registration"] = subject["registration"]
			opts["expected_owner_policy"] = subject["owner_policy"]
			if !live {
				opts["at_height"] = h
			}
			line, _, _ := liveLine(opts, Str(subject["name"]))
			bundle := Obj(opts["origin_bundle"])
			binding := Obj(bundle["name_binding"])
			bundleForSubject := samePoint(Obj(binding["registration"]), Obj(subject["registration"]))
			// A top-level bundle can instead identify the issuer. For an
			// origin-bound subject, its history also selects evidence by ID.
			if bundle != nil && !bundleForSubject {
				delete(opts, "origin_bundle")
			}
			eval := defaultNum(opts, "at_height", Int(ch["tip_height"]))
			var prior M
			for _, row := range Arr(line["updates"]) {
				u := Obj(row)
				if Int(u["confirmed_height"]) > eval {
					break
				}
				auth := originAuthor(u, prior)
				prior = u
				if !auth {
					continue
				}
				link, _ := originLink(u)
				if oid := Str(link["origin"]); oid != "" {
					if bundleForSubject && oid != objectSHA(Obj(Obj(bundle["origin"])["payload"])) {
						return refused("ORIGIN_BINDING_INVALID")
					}
					if oid == objectSHA(Obj(Obj(bundle["origin"])["payload"])) {
						opts["origin_bundle"] = bundle
					}
				}
			}
			if rr := originGate(opts, Str(subject["name"]), true, modules, root, j); rr.Verdict != "ADMIT" {
				return rr
			}
			opts["_verified_rebind"] = verifiedOriginBinding{}
			if code := resolveNameCode(opts, modules, root, j); code != "" {
				return refused(code)
			}
		case "origin":
			o := Obj(Obj(in["origin_bundle"])["origin"])
			id, _ := logJCSHash(Obj(o["payload"]))
			if o == nil || s["origin_id"] != id {
				return refused("ORIGIN_UNVERIFIED")
			}
			gate := maps.Clone(in)
			gate["historical_existence_only"] = !live
			if !live {
				gate["at_height"] = h
			} else {
				delete(gate, "at_height")
			}
			if result, _ := VerifyOriginJournal(gate, modules, root, j); result.Verdict != "ADMIT_WARD" && result.Verdict != "ADMIT_AUTONOMOUS" {
				return result
			}
		}
	}
	opts := maps.Clone(in)
	if d.role == "cred" && in["issuer_origin_bundle"] != nil {
		opts["origin_bundle"] = in["issuer_origin_bundle"]
	}
	if r = logDocumentIssuer(opts, env, pin, d.role, h, live, modules, root, j); r.Verdict != "ADMIT" {
		return r
	}
	if d.role == "cred" {
		tip, now := Int(ch["tip_height"]), Int(ch["now"])
		if tip < Int(p["not_before_height"]) || p["not_after_height"] != nil && tip >= Int(p["not_after_height"]) || p["not_after_unix"] != nil && now >= Int(p["not_after_unix"]) {
			return refused("CRED_WINDOW_CLOSED")
		}
		return logDocumentRevocation(in, p, Obj(p["revocation_seal"]), "0x0a", j, root, modules)
	}
	if d.role == "notary" {
		if r := logDocumentRevocation(in, p, Obj(p["notary_seal"]), "0x05", j, root, modules); r.Verdict != "ADMIT" {
			return r
		}
		if v, exists := in["expected_notary_name"]; exists && pin["name"] != v {
			return refused("NOTARY_REQUIRED")
		}
		if allow, exists := in["allowed_notaries"]; exists {
			trusted := slices.ContainsFunc(Arr(allow), func(v any) bool {
				q := Obj(v)
				return logActorEqual(q, pin) && logEqual(q["owner_policy"], pin["owner_policy"])
			})
			if !trusted {
				return refused("NOTARY_REQUIRED")
			}
		}
		if b := Obj(in["expected_child_binding"]); b != nil {
			dt := Obj(p["details"])
			if p["act_kind"] != "child-within-parent" || !logEqual(dt["ordinal"], b["ordinal"]) || dt["parent_grant_id"] != b["parent_grant_id"] || dt["child_grant_id"] != b["child_grant_id"] {
				return refused("NOTARY_REQUIRED")
			}
		}
	}
	return Result{Verdict: "ADMIT"}
}

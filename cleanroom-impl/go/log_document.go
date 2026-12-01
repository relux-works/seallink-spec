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
	if s, ok := tx["opreturn_hex"]; ok {
		b, _ := lBytes(s)
		f, c := DecodeFrame(b)
		if c != "" || f["action"] != action || f["commitment"] != digest {
			return 0, "CRED_ANCHOR_MISSING"
		}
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
	cpp, hp := Obj(cp["payload"]), Obj(head["payload"])
	if !logActorEqual(Obj(cpp["issuer"]), pin) || !logActorEqual(Obj(hp["issuer"]), pin) || cpp["role"] != d.role || hp["role"] != d.role || cpp["log_id"] != lid {
		return 0, refused(logBadFrame)
	}
	options := maps.Clone(in)
	delete(options, "journal")
	delete(options, "expected_log_id")
	options["checkpoint"] = cp
	options["checkpoint_txid"] = txid
	options["is_head"] = false
	if preds, ok := ctx["predecessor_chain"]; ok {
		options["predecessor_chain"] = preds
	}
	// Past inclusion evidence never rewinds the persisted current head.
	if r, _ := VerifyLogCheckpoint(options, modules, root, nil); r.Verdict != "ADMIT" {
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
	if v, ok := in["expected_log_id"]; ok {
		options["expected_log_id"] = v
	}
	if headID != txid {
		if hp["log_id"] != lid {
			return 0, incomplete("authenticated handover inclusion")
		}
		state, e := CheckpointStateID(cpp)
		if e != nil || !logInclusion(hex.EncodeToString(state), Int(cpp["seq"]), Int(hp["seq"]), Obj(ctx["checkpoints_proof"]), Str(hp["checkpoints_root"])) {
			return 0, refused(logBadFrame)
		}
		if Int(cpp["seq"])+1 == Int(hp["seq"]) {
			options["prev_checkpoint"] = cp
			options["prev_checkpoint_txid"] = txid
		}
	} else if !logEqual(cp, head) {
		return 0, refused(logBadFrame)
	}
	if r, _ := VerifyLogCheckpoint(options, modules, root, j); r.Verdict != "ADMIT" {
		return 0, r
	}
	hh := Int(Obj(Obj(ch["txs"])[headID])["confirmed_height"])
	if hb, exists := in["heartbeat_max_blocks"]; exists && (hp["terminal"] != true || hp["handover_next_policy"] != nil) && Int(ch["tip_height"])-hh > Int(hb) {
		return 0, refused("CRED_WINDOW_CLOSED")
	}
	id, _ := logJCSHash(p)
	key := d.denial + id + "|*"
	smt := Obj(ctx["smt_proof"])
	if smt["key_str"] != key || !VerifySmtProof(smt, strictHex(Str(hp["denials_root"]), 32)) {
		return 0, refused(logBadFrame)
	}
	if smt["state"] == "included" {
		record := Obj(ctx["state_record"])
		rp := Obj(record["payload"])
		rid, e := logJCSHash(record)
		if e != nil || rid != smt["value"] || rp["denial_key"] != key || rp["role"] != d.role || rp["log_id"] != lid || !logActorEqual(Obj(rp["issuer"]), pin) {
			return 0, refused(logBadFrame)
		}
		if ctx["state_record_inclusion"] != nil {
			return 0, incomplete("historical state record introduction proof")
		}
		kind := Str(rp["type"])
		if kind != "seallink-log-revocation/1" && kind != "seallink-log-reinstatement/1" {
			return 0, refused(logBadFrame)
		}
		if c := logWire(record, kind, modules, root); c != "" {
			return 0, refused(c)
		}
		r := logDocumentIssuer(in, record, Obj(rp["issuer"]), d.role, hh, false, modules, root, j)
		if r.Verdict != "ADMIT" {
			return 0, r
		}
		if kind == "seallink-log-revocation/1" || in["allow_reinstatement"] == false {
			return 0, refused("LOG_ENTRY_REVOKED")
		}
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
	if doc, ok := in["withdrawal_doc"]; ok {
		m := Obj(doc)
		if c := logWire(m, "seallink-credential-withdrawal/1", mods, root); c != "" {
			return refused(c)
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
			if code := resolveNameCode(opts, modules, root, j); code != "" {
				return refused(code)
			}
		case "origin":
			o := Obj(Obj(in["origin_bundle"])["origin"])
			id, _ := logJCSHash(Obj(o["payload"]))
			if o == nil || s["origin_id"] != id {
				return refused("ORIGIN_UNVERIFIED")
			}
			return incomplete("credential subject origin status and historical existence")
		}
	}
	opts := maps.Clone(in)
	if d.role == "cred" {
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

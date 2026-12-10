package seallink

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"

	"reflect"
	"regexp"
	"slices"
	"strconv"
	"strings"
)

func sessionNow(chain M) int64 {
	return defaultNum(Obj(chain["rebracket_tip"]), "now", Int(chain["now"]))
}
func tokenHash(token string) string {
	s := sha256.Sum256([]byte(token))
	return hex.EncodeToString(s[:])
}
func (v *moduleView) sessionTarget(p, issuer, cap M) Result {
	cfg := Obj(v.inputs["executor_cfg"])
	profile, e := actionProfile(v.root, Str(cap["action"]))
	if e != nil {
		return incomplete(e.Error())
	}
	if profile == nil {
		return refused("INVOKE_ACTION_DENIED")
	}
	target := Str(cap["target"])
	ok, e := regexp.MatchString(Str(profile["target_pattern"]), target)
	if e != nil || !ok {
		return refused("GRANT_TARGET_UNAUTHORIZED")
	}
	ex := M{"name": cfg["name"], "key": cfg["key"]}
	ref := Obj(p["executor_ref"])
	if ref != nil {
		if ref["provider_of"] != issuer["name"] {
			return refused("GRANT_TARGET_UNAUTHORIZED")
		}
		if p["delegate"] != nil || Obj(p["revocation"])["kind"] == "single_use" {
			return refused("GRANT_EXECUTOR_REF_FORBIDDEN")
		}
		for _, item := range Arr(p["capabilities"]) {
			c := Obj(item)
			a, _ := actionProfile(v.root, Str(c["action"]))
			if a["allows_executor_ref"] != true || a["external_mutation"] != false || len(Arr(c["quotas"])) > 0 {
				return refused("GRANT_EXECUTOR_REF_FORBIDDEN")
			}
		}
		if r := verifyProvider(v.inputs, issuer, ex, Str(ref["service_type"]), Str(ref["label"]), v.modules, v.root, v.journal); r.Verdict != "ADMIT" {
			return r
		}
	} else if !sameDoc(ex, p["executor"]) {
		return refused("GRANT_EXECUTOR_MISMATCH")
	}
	pin := Obj(cfg["pin"])
	if pin == nil {
		pin = Obj(cfg["executor_pin"])
	}
	parts := strings.Split(target, ":")
	switch profile["target_authority"] {
	case "station_host":
		if len(parts) != 3 || parts[1] != ex["name"] {
			return refused("GRANT_TARGET_UNAUTHORIZED")
		}
		allowed := sameNamePolicy(pin, issuer)
		for _, w := range Arr(Obj(cfg["station_slot_bindings"])[target]) {
			allowed = allowed || sameNamePolicy(Obj(w), issuer)
		}
		if !allowed {
			return refused("GRANT_TARGET_UNAUTHORIZED")
		}
	case "pinned_ward":
		return refused("SESSION_INVALID") // PROFILE-agent-v1 guardian-message disallows bearer sessions.
	case "mailbox_owner":
		if len(parts) != 3 || parts[1] != issuer["name"] {
			return refused("GRANT_TARGET_UNAUTHORIZED")
		}
		bs := Obj(cfg["mailbox_bindings"])
		if bs != nil {
			bound := Obj(bs[target])
			if oid := Str(bound["origin_id"]); oid != "" {
				ob := Obj(v.inputs["origin_bundle"])
				if ob == nil {
					ob = Obj(Obj(v.inputs["origin_bundles_by_oid"])[oid])
				}
				if ob == nil || objectSHA(Obj(ob["origin"])["payload"]) != oid {
					return refused("GRANT_TARGET_UNAUTHORIZED")
				}
				i := moduleInputs(v.inputs)
				i["origin_bundle"] = ob
				res, active := VerifyOriginJournal(i, v.modules, v.root, v.journal)
				if res.Verdict != "ADMIT_WARD" && res.Verdict != "ADMIT_AUTONOMOUS" {
					return res
				}
				if !sameNamePolicy(active, issuer) {
					return refused("GRANT_TARGET_UNAUTHORIZED")
				}
			} else if bound["name"] != issuer["name"] || !samePoint(Obj(bound["registration"]), Obj(issuer["registration"])) {
				return refused("GRANT_TARGET_UNAUTHORIZED")
			}
		} else if !sameNamePolicy(pin, issuer) {
			return refused("GRANT_TARGET_UNAUTHORIZED")
		}
		if ref != nil {
			if ref["label"] != parts[2] || ref["service_type"] != "mail" {
				return refused("SERVICE_PROVIDER_UNBOUND")
			}
		} else if r := verifyProvider(v.inputs, issuer, ex, "mail", parts[2], v.modules, v.root, v.journal, true); r.Verdict != "ADMIT" {
			return r
		}
	default:
		return refused("GRANT_TARGET_UNAUTHORIZED")
	}
	return ledgerVerdict("")
}
func (v *moduleView) sessionContract(grant, bundle M) Result {
	contract := Obj(bundle["contract"])
	if contract == nil {
		return refused("CONTRACT_NOT_PRESENTED")
	}
	if contentID(contract) != grant["contract_id"] {
		return refused("CONTRACT_ID_MISMATCH")
	}
	check := func(c M, bound bool) Result {
		if !scoped(c, v.scope) {
			return refused("SESSION_INVALID")
		}
		if v.journal.Closure("SEAL_SPENT", M{"subject_kind": "contract", "subject_id": contentID(c)}) != nil {
			return refused("SEAL_SPENT")
		}
		if c["seal"] == nil {
			return refused("CONTRACT_SEAL_MISSING")
		}
		opt := moduleInputs(v.inputs)
		opt["seal"] = c["seal"]
		if code := sealCode(opt, false); code != "" {
			return refused(code)
		}
		terms := bundle
		if !bound {
			terms = moduleInputs(bundle)
			terms["disclosed_clauses"] = bundle["framework_disclosed_clauses"]
		}
		if c["config_sha256"] != nil && (!sameDoc(Obj(v.inputs["executor_cfg"])["runtime_config_sha256"], c["config_sha256"]) || v.inputs["action"] == "agent/session" && Obj(v.inputs["arguments"])["config_sha256"] != c["config_sha256"]) {
			return refused("CONTRACT_CONFIG_MISMATCH")
		}
		if code := evaluateContractTerms(opt, terms, c, grant, v.root, bound, v.modules, v.journal); code != "" {
			return refused(code)
		}
		return ledgerVerdict("")
	}
	if id := Str(contract["framework_id"]); id != "" {
		fw := Obj(bundle["framework_contract"])
		if fw == nil {
			return refused("CONTRACT_NOT_PRESENTED")
		}
		if contentID(fw) != id {
			return refused("CONTRACT_ID_MISMATCH")
		}
		if fw["config_sha256"] != nil && fw["config_sha256"] != contract["config_sha256"] {
			return refused("CONTRACT_CONFIG_MISMATCH")
		}
		if r := check(fw, false); r.Verdict != "ADMIT" {
			return r
		}
	}
	return check(contract, true)
}
func (v *moduleView) sessionProof(leafEnv, parentEnv, bundle M, path []any, notaryFailure ...*Result) (M, Result) {
	if len(path) < 1 || len(path) > 2 {
		return nil, refused("SESSION_INVALID")
	}
	gp := Obj(leafEnv["payload"])
	rootEnv := leafEnv
	if gp["parent"] != nil {
		if parentEnv == nil || len(path) != 2 {
			return nil, refused("SESSION_INVALID")
		}
		rootEnv = parentEnv
	} else if len(path) != 1 {
		return nil, refused("SESSION_INVALID")
	}
	parent := Obj(rootEnv["payload"])
	if Obj(path[0])["grant_id"] != objectSHA(parent) || Obj(path[len(path)-1])["grant_id"] != objectSHA(gp) {
		return nil, refused("SESSION_INVALID")
	}
	for _, g := range []M{parent, gp} {
		rev := Obj(g["revocation"])
		if rev["mode"] != "seal" || rev["kind"] != "revocable" {
			return nil, refused("SESSION_INVALID")
		}
		if until := g["not_after_unix"]; until != nil && sessionNow(v.chain) >= Int(until) {
			return nil, refused("GRANT_WINDOW_CLOSED")
		}
	}
	if len(path) == 2 {
		if c := authenticateDelegate(parent, leafEnv); c != "" {
			return nil, refused(c)
		}
	}
	if parent["delegate"] != nil {
		if c := DelegationBudget(parent); c != "" {
			return nil, refused(c)
		}
	}
	ctx := moduleInputs(bundle)
	for k, x := range Obj(path[0]) {
		ctx[k] = x
	}
	if r := v.verifyLiveGrant(rootEnv, ctx); r.Verdict != "ADMIT" {
		return nil, r
	}
	if gp["parent"] == nil {
		return nil, ledgerVerdict("")
	}
	ref := Obj(gp["parent"])
	if v.journal.Closure("GRANT_ROW_STOPPED", M{"subject_kind": "row", "grant_id": ref["grant_id"], "ordinal": ref["ordinal"]}) != nil {
		return nil, refused("GRANT_ROW_STOPPED")
	}
	s := moduleInputs(v.inputs)
	s["bundle"] = bundle
	tm, r := rowGrant(s, parent, leafEnv, Obj(path[1]), v.modules, v.root, v.journal)
	if r.Verdict != "ADMIT" {
		if len(notaryFailure) > 0 && (r.Refusal == "NOTARY_REQUIRED" || r.Refusal == "CHAIN_DEPTH_INSUFFICIENT" || r.Refusal == "SEAL_SPENT" || r.Refusal == "LOG_COMPROMISED" || r.Refusal == "LOG_ENTRY_REVOKED" || r.Refusal == "CRED_REVOKED_FOR_CAUSE") {
			*notaryFailure[0] = r
		}
		return nil, r
	}
	sub := M{"subject_kind": "grant", "subject_id": objectSHA(gp)}
	for _, code := range []string{"GRANT_CLOSED", "SEAL_SPENT"} {
		if v.journal.Closure(code, sub) != nil {
			return nil, refused("GRANT_CLOSED")
		}
	}
	seal := Obj(Obj(gp["revocation"])["seal"])
	if v.journal.Closure("SEAL_SPENT", M{"subject_kind": "seal", "outpoint": M{"txid": seal["txid"], "vout": seal["vout"]}}) != nil {
		return nil, refused("SEAL_SPENT")
	}
	line := Obj(Obj(v.chain["names"])[Str(Obj(parent["issuer"])["name"])])
	if r := issuanceChecks(s, leafEnv, Obj(path[1]), line, issuancePolicy{parent: parent}); r.Verdict != "ADMIT" {
		return nil, v.durableRevocableSpend(gp, r)
	}
	if gp["contract_id"] != nil && gp["contract_id"] != parent["contract_id"] {
		return nil, refused("GRANT_CHILD_WIDER")
	}
	return tm, ledgerVerdict("")
}
func sessionAction(w *wireRegistry, cfg M, name string) M {
	if local := Obj(Obj(cfg["action_profiles"])[name]); local != nil {
		return local
	}
	return w.actions[name]
}
func sessionRowCap(tm, cap M) M {
	for _, v := range Arr(tm["capabilities"]) {
		c := Obj(v)
		if cap["action"] == c["action"] && cap["target"] == c["target"] && capNarrows(cap, c) {
			return c
		}
	}
	return nil
}
func (v *moduleView) sessionOpen(in M, forcedToken string) (Result, string) {
	in = verifierInputs(in, Obj(in["bundle"]))
	v.inputs = in
	env := Obj(in["session_open"])
	mods := v.modules
	p := Obj(env["payload"])
	ch := v.chain
	if _, s := checkedDoc(v.root, env, "seallink-session-open/1", mods, in); s != "" {
		return refused(s), ""
	}
	if p["network"] != ch["network"] || p["genesis"] != ch["genesis"] {
		return refused("CHAIN_MISMATCH"), ""
	}
	opts := moduleInputs(in)
	opts["rebracket"] = true
	opts["risk_class"] = int64(2)
	in = opts
	v.inputs = in
	if c := ObserveChain(ch, opts); c != "" {
		return refused(c), ""
	}
	if c := v.journalCheck(); c != "" {
		return refused(c), ""
	}
	// SPEC-06 §5 defers every manifest write until the token has passed
	// the global reuse check. Evaluate against a private witness so nested
	// recipient and backing-grant checks can share their pending watermarks.
	for {
		stage, code := v.journal.sessionPreview(v.scope)
		if code != "" {
			return refused(code), ""
		}
		base := stage.Coordinate()
		work := *v
		work.journal = stage
		discard := false
		result, token := work.authorizeSession(in, forcedToken, &discard)
		if discard || len(stage.entries) == 0 {
			return result, token
		}
		retry, code := v.journal.commitSessionPreview(base, stage, result, v.root)
		if code != "" {
			return refused(code), ""
		}
		if !retry {
			return result, token
		}
	}
}

func (j *FencedJournal) sessionPreview(scope ChainScope) (*FencedJournal, string) {
	j.mu.Lock()
	defer j.mu.Unlock()
	f, code := j.commandPreviewLocked(scope)
	if code != "" {
		return nil, code
	}

	for key, s := range j.sessions {
		f.sessions[key] = journalClone(s)
	}
	for key, head := range j.logHeads {
		f.logHeads[key] = journalClone(head)
		f.indexLogHead(key, head)
	}
	return f, ""
}

func (j *FencedJournal) commitSessionPreview(base JournalCoordinate, stage *FencedJournal, result Result, root string) (retry bool, code string) {
	j.mu.Lock()
	defer j.mu.Unlock()
	if code := j.checkLocked(base.Scope, nil); code != "" {
		return false, code
	}
	if base != j.head {
		return true, ""
	}
	for _, raw := range stage.entries {
		entry := journalDecode(raw)
		kind := Str(entry["kind"])
		// An authenticated refusal can still discover a durable closure
		// (e.g. the original opener's seal is now spent).
		if result.Verdict == "ADMIT" || kind == "closure" {
			if code := j.appendLocked(base.Scope, kind, Obj(entry["body"]), root); code != "" {
				return false, code
			}
		}
	}
	return false, ""
}

func (v *moduleView) authorizeSession(in M, forcedToken string, discard *bool) (Result, string) {
	env := Obj(in["session_open"])
	p := Obj(env["payload"])
	mods, ch, cfg := v.modules, v.chain, Obj(in["executor_cfg"])
	now := sessionNow(ch)
	sid := Str(p["session_id"])
	op := Str(p["op"])
	nonce := Str(p["nonce"])
	if forcedToken == "" && in["bearer_token"] != "__FROM_OPEN__" {
		forcedToken = Str(in["bearer_token"])
	}
	if op != "close" && (in["bearer_token"] != nil || forcedToken != "") && len(strictHex(forcedToken, 32)) != 32 {
		return refused("SESSION_INVALID"), ""
	}
	if v.journal.BeforeRecoveryTime(Int(p["iat"])) {
		return refused("INVOKE_REPLAY"), ""
	}
	if now < Int(p["iat"]) || Int(p["exp"]) <= now || op != "close" && Int(p["exp"])-now > 3600 {
		return refused("SESSION_INVALID"), ""
	}
	if cfg == nil || Obj(p["executor"])["name"] != cfg["name"] || Obj(p["executor"])["key"] != cfg["key"] {
		return refused("GRANT_EXECUTOR_MISMATCH"), ""
	}
	b := Obj(in["bundle"])
	index, c := grantIndex(v.root, b, mods, in)
	if c != "" {
		return refused(c), ""
	}
	path := Arr(p["proof_path"])
	if len(path) == 0 {
		return refused("SESSION_INVALID"), ""
	}
	var ge M
	for _, x := range path {
		ge = index[Str(Obj(x)["grant_id"])]
		if ge == nil {
			return refused("SESSION_INVALID"), ""
		}
	}
	signedPath := Arr(p["proof_path"])
	if len(signedPath) > 0 && v.journal.Nonce(Str(Obj(signedPath[len(signedPath)-1])["grant_id"]), nonce) != nil {
		return refused("INVOKE_REPLAY"), ""
	}
	gp := Obj(ge["payload"])
	gid := objectSHA(gp)
	rootEnv := index[Str(Obj(path[0])["grant_id"])]
	rootGrant := Obj(rootEnv["payload"])
	if rootGrant["parent"] != nil {
		return refused("GRANT_NOT_DELEGABLE"), ""
	}
	rec := recipientCheck(env, Obj(gp["recipient"]), b, in, mods, v.root, v.journal)
	if rec.Verdict != "ADMIT" {
		if op == "extend" && rec.Refusal == "SEAL_SPENT" {
			v.journal.mu.Lock()
			_, previous := v.journal.sessionEntry(sid)
			original := journalClone(Obj(previous["opener_auth_seal"]))
			v.journal.mu.Unlock()
			proved := Obj(Obj(Obj(b["recipient_auth_proof"])["entry"])["seal"])
			if original != nil && samePoint(original, proved) {
				return refused("SESSION_INVALID"), ""
			}
		}
		if op != "close" || rec.Refusal != "WIRE_SIGNATURE" || rootGrant["guardian_context"] != nil || rootEnv["guardian_approvals"] != nil {
			return rec, ""
		}
		args := moduleInputs(in)
		args["issuer_pin"] = rootGrant["issuer"]
		args["role"] = "grant"
		args["envelope"] = env
		args["anchor_height"] = ch["tip_height"]
		args["resolve_at_tip"] = true
		if r := VerifyHistoricalIssuer(args, mods, v.root, v.journal); r.Verdict != "ADMIT" {
			return r, ""
		}
	}
	var old M
	if op != "open" {
		v.journal.mu.Lock()
		for k, x := range v.journal.sessions {
			if k == sid || x["session_id"] == sid {
				old = journalClone(x)
				break
			}
		}
		v.journal.mu.Unlock()
		if old == nil || old["op"] == "close" || old["closed"] == true || old["grant_id"] != gid || old["slot_binding"] != p["slot_binding"] || op == "extend" && sessionExpiry(old) <= now {
			return refused("SESSION_INVALID"), ""
		}
		if op == "extend" {
			if r := v.checkSessionSeals(old); r.Verdict != "ADMIT" {
				return r, ""
			}
		}

	}
	if op == "close" {
		body := M{"request_id": objectSHA(p), "session_id": sid, "grant_id": gid, "slot_binding": p["slot_binding"], "op": op, "expires_at": p["exp"], "recorded_at": now, "nonce": nonce}
		return ledgerVerdict(v.journal.AppendSessionState(v.scope, body, old, v.root, Int(p["iat"]))), ""
	}
	rev := Obj(gp["revocation"])
	if rev["kind"] != "revocable" || rev["mode"] != "seal" {
		return refused("SESSION_INVALID"), ""
	}
	caps := Arr(gp["capabilities"])
	sessionQs, _ := quotaCaps(p["quotas"])
	bounds := map[QuotaKey]uint64{}
	w, e := loadWire(v.root)
	if e != nil {
		return incomplete(e.Error()), ""
	}
	for _, x := range caps {
		action := Str(Obj(x)["action"])
		profile := sessionAction(w, cfg, action)
		if action == "agent/session" && gp["contract_id"] != nil && Obj(b["contract"]) != nil && docPayload(Obj(b["contract"]))["config_sha256"] == nil {
			return refused("CONTRACT_CONFIG_MISMATCH"), ""
		}
		if profile["requires_contract"] == true && gp["contract_id"] == nil {
			return refused("GRANT_CONTRACT_REQUIRED"), ""
		}
	}

	tm, r := v.sessionProof(ge, rootEnv, b, path)
	if r.Verdict != "ADMIT" {
		return r, ""
	}
	for _, x := range caps {
		cap := Obj(x)
		action := Str(cap["action"])
		profile := sessionAction(w, cfg, action)
		if profile["allows_bearer_session"] != true {
			return refused("SESSION_INVALID"), ""
		}
		if gp["terms_text"] != nil && profile["mechanical"] == true {
			return refused("GRANT_TEXT_FORBIDDEN"), ""
		}
		if profile == nil || cfg["actions"] != nil && !containsString(Arr(cfg["actions"]), action) {
			return refused("INVOKE_ACTION_DENIED"), ""
		}
		qs, _ := quotaCaps(cap["quotas"])
		if !requiredQuotaKeys(profile["required_quotas"], qs, Str(cap["target"])) || !requiredQuotaKeys(profile["required_quotas"], sessionQs, Str(cap["target"])) {
			return refused("QUOTA_EXCEEDED"), ""
		}
		for k, n := range qs {
			if v, ok := bounds[k]; !ok || n < v {
				bounds[k] = n
			}
		}
		if r := v.sessionTarget(gp, Obj(rootGrant["issuer"]), cap); r.Verdict != "ADMIT" {
			return r, ""
		}
	}
	for k, n := range sessionQs {
		if !sessionQuotaNarrowed(k, n, bounds) {
			return refused("SESSION_INVALID"), ""
		}
	}
	if op == "extend" {
		prev, _ := quotaCaps(old["quotas"])
		for k, n := range prev {
			v, ok := sessionQs[k]
			if !ok || v > n {
				return refused("SESSION_INVALID"), ""
			}
		}
		for k := range sessionQs {
			if _, ok := prev[k]; !ok {
				return refused("SESSION_INVALID"), ""
			}
		}
	}
	if until, ok := gp["not_after_unix"]; ok {
		if now >= Int(until) {
			return refused("GRANT_WINDOW_CLOSED"), ""
		}
		if Int(p["exp"]) > Int(until) {
			return refused("SESSION_INVALID"), ""
		}
	}
	for _, k := range []string{"contract", "framework_contract"} {
		if w := Obj(Obj(b[k])["window"]); w["not_after_unix"] != nil && Int(p["exp"]) > Int(w["not_after_unix"]) {
			return refused("SESSION_INVALID"), ""
		}
	}
	if until := rootGrant["not_after_unix"]; until != nil && Int(p["exp"]) > Int(until) {
		return refused("SESSION_INVALID"), ""
	}
	if tm != nil {
		for _, x := range caps {
			cap := Obj(x)
			row := sessionRowCap(tm, cap)
			if row == nil {
				return refused("GRANT_CHILD_WIDER"), ""
			}
			q, _ := quotaCaps(row["quotas"])
			a := sessionAction(w, cfg, Str(cap["action"]))
			if !requiredQuotaKeys(a["required_quotas"], q, Str(cap["target"])) {
				return refused("QUOTA_EXCEEDED"), ""
			}
		}
	}
	token := ""
	if op == "open" {
		sid = objectSHA(p)
		token = forcedToken
		if token == "" {
			var t [32]byte
			if _, e := rand.Read(t[:]); e != nil {
				return incomplete(e.Error()), ""
			}
			token = hex.EncodeToString(t[:])
		}
	}
	body := M{"request_id": objectSHA(p), "session_id": sid, "grant_id": gid, "slot_binding": p["slot_binding"], "nonce": nonce, "op": op, "expires_at": p["exp"], "recorded_at": now, "proof_path": path, "root_recent_height": Obj(ch["blocks"])[Str(rootGrant["recent_block"])]}
	if qs, ok := p["quotas"]; ok {
		body["quotas"] = qs
	}
	if op == "extend" && forcedToken != "" {
		token = forcedToken
		body["token_sha256"] = tokenHash(token)
	}
	if op == "open" {
		body["token_sha256"] = tokenHash(token)
		if Obj(gp["recipient"])["mode"] == "name" {
			seal := Obj(Obj(Obj(b["recipient_auth_proof"])["entry"])["seal"])
			if seal == nil {
				return refused("SESSION_INVALID"), ""
			}
			body["opener_auth_seal"] = seal
		}
	} else if seal := old["opener_auth_seal"]; seal != nil {
		body["opener_auth_seal"] = seal
	}
	if op == "open" {
		if seal := tm["verified_member_entry_seal"]; seal != nil {
			body["member_entry_seal"] = seal
		}
	} else if seal := old["member_entry_seal"]; seal != nil {
		body["member_entry_seal"] = seal
	}
	if c := v.journal.AppendSessionState(v.scope, body, old, v.root, Int(p["iat"])); c != "" {
		// A rejected create/rotation may not leave even a manifest or a closure.
		*discard = c == "SESSION_INVALID"
		return refused(c), ""
	}
	return ledgerVerdict(""), token
}
func sessionExpiry(s M) int64 {
	if n, ok := s["expires_at"]; ok {
		return Int(n)
	}
	return Int(s["exp"])
}
func sessionMap(r Result) Result {
	if r.Verdict != "REFUSE" {
		return r
	}
	switch r.Refusal {
	case "CHAIN_TIP_STALE", "CHAIN_OBSERVATION_VOID", "CHAIN_UNHEALTHY", "CHAIN_NODE_DISAGREEMENT", "CHAIN_CLOCK_ERROR", "CHAIN_MISMATCH", "GRANT_EXECUTOR_MISMATCH", "SERVICE_PROVIDER_UNBOUND", "GRANT_TARGET_UNAUTHORIZED", "CONTRACT_CONFIG_MISMATCH", "WIRE_MEMBER", "INVOKE_CONSTRAINT_FAILED", "QUOTA_CLOCK_REGRESSION", "QUOTA_EXCEEDED", "GRANT_TEXT_FORBIDDEN":
		return r
	}
	if strings.HasPrefix(r.Refusal, "JOURNAL_") {
		return r
	}
	return refused("SESSION_INVALID")
}
func (v *moduleView) checkSessionSeals(session M) Result {
	in := v.inputs
	for _, field := range []string{"opener_auth_seal", "member_entry_seal"} {
		seal := Obj(session[field])
		if seal == nil {
			continue
		}
		subject := M{"subject_kind": "seal", "outpoint": M{"txid": seal["txid"], "vout": seal["vout"]}}
		if v.journal.Closure("SEAL_SPENT", subject) != nil {
			return refused("SESSION_INVALID")
		}
		opts := moduleInputs(in)
		opts["seal"] = seal
		if code := sealCode(opts, false); code != "" {
			if code == "SEAL_SPENT" {
				if c := v.journal.RecordClosure(v.scope, M{"cause": "SEAL_SPENT", "subject": subject, "observed_height": v.chain["tip_height"], "observed_at": sessionNow(v.chain)}, v.root); c != "" {
					return refused(c)
				}
			}
			return sessionMap(refused(code))
		}
	}
	return ledgerVerdict("")
}
func (v *moduleView) sessionUse(session, env, action M) Result {
	in := v.inputs
	gp := Obj(env["payload"])
	parentEnv := Obj(in["parent_grant_env"])
	rootGrant := gp
	if gp["parent"] != nil {
		rootGrant = Obj(parentEnv["payload"])
		if rootGrant == nil || objectSHA(rootGrant) != Obj(gp["parent"])["grant_id"] || rootGrant["network"] != v.chain["network"] || rootGrant["genesis"] != v.chain["genesis"] {
			return refused("SESSION_INVALID")
		}
	}
	ctx := moduleInputs(in)
	ctx["contract"] = in["contract_env"]
	ctx["framework_contract"] = in["framework_contract_env"]
	path := Arr(session["proof_path"])
	for _, g := range []M{rootGrant, gp} {
		if h := Int(v.chain["tip_height"]); h < Int(g["not_before_height"]) || h >= Int(g["not_after_height"]) {
			return refused("SESSION_INVALID")
		}
		if until := g["not_after_unix"]; until != nil && sessionNow(v.chain) >= Int(until) {
			return refused("SESSION_INVALID")
		}
		rev := Obj(g["revocation"])
		if rev["mode"] != "seal" || rev["kind"] != "revocable" {
			return refused("SESSION_INVALID")
		}
	}

	if parentEnv != nil {
		if c := moduleWire(parentEnv, "seallink-grant/1", v.modules, v.root); c != "" {
			return sessionMap(refused(c))
		}
	}
	var tm M
	var c Result
	if len(path) == 0 {
		if gp["parent"] != nil {
			parent := Obj(parentEnv["payload"])
			ref := Obj(gp["parent"])
			tmPre, row, off := findRow(Obj(parent["delegate"]), Int(ref["ordinal"]))
			if tmPre == nil || ref["grant_id"] != objectSHA(parent) {
				return refused("SESSION_INVALID")
			}
			coin := Obj(Obj(v.chain["txs"])[Str(row["txid"])])
			link := lOut(coin, lNum(row["first"])+off)
			spend := Str(link["spent_by_txid"])
			if spend == "" {
				return refused("SESSION_INVALID")
			}
			res := v.verifyLiveGrant(parentEnv, ctx, true)
			if res.Verdict != "ADMIT" {
				return sessionMap(res)
			}
			if rc := DelegationBudget(parent); rc != "" {
				return refused(rc)
			}
			tm, c = rowGrant(v.inputs, parent, env, M{"issuance_txid": spend}, v.modules, v.root, v.journal)
			if c.Verdict == "ADMIT" {
				line := Obj(Obj(v.chain["names"])[Str(Obj(parent["issuer"])["name"])])
				c = v.durableRevocableSpend(gp, issuanceChecks(v.inputs, env, M{"issuance_txid": spend}, line, issuancePolicy{parent: parent}))
			}
		} else {
			c = v.verifyLiveGrant(env, ctx, true)
		}
	} else {
		var notary Result
		tm, c = v.sessionProof(env, parentEnv, ctx, path, &notary)
		if notary.Verdict != "" {
			return notary
		}
	}
	if c.Verdict != "ADMIT" {
		return sessionMap(c)
	}
	// The backing proof verified role continuity from the live block height.
	// A stored opening must identify that same height before it can authorize
	// this request, even if the live name still has the same role policy.
	if recorded := session["root_recent_height"]; recorded != nil {
		recent, found := Obj(v.chain["blocks"])[Str(rootGrant["recent_block"])]
		if !found || Int(recent) != Int(recorded) {
			return refused("SESSION_INVALID")
		}
	}
	if rootGrant["delegate"] != nil {
		if code := DelegationBudget(rootGrant); code != "" {
			return refused(code)
		}
	}
	if (action["requires_contract"] == true || in["action"] == "agent/session") && gp["contract_id"] == nil {
		return refused("GRANT_CONTRACT_REQUIRED")
	}
	if gp["terms_text"] != nil && action["mechanical"] == true {
		return refused("GRANT_TEXT_FORBIDDEN")
	}
	cfg := Obj(in["executor_cfg"])
	if a := cfg["actions"]; a != nil && !containsString(Arr(a), Str(in["action"])) {
		return refused("INVOKE_ACTION_DENIED")
	}
	if action["allows_bearer_session"] != true {
		return refused("SESSION_INVALID")
	}
	if validateActionArguments(v.root, action, in["arguments"]) != "" {
		return refused("WIRE_MEMBER")
	}
	actionID := Str(in["action"])
	caps, _ := targetCapabilities(gp, actionID, Str(in["target"]))
	if len(caps) == 0 {
		return refused("SESSION_INVALID")
	}
	if r := v.sessionTarget(gp, Obj(rootGrant["issuer"]), caps[0]); r.Verdict != "ADMIT" {
		return r
	}
	args := Obj(in["arguments"])
	if c := hostPayloadCheck(actionID, args, in); c != "" {
		return refused(c)
	}
	meta := Obj(in["actual_message_meta"])
	caps = matchingCapabilities(caps, actionID, args, meta)
	if len(caps) == 0 {
		return refused("INVOKE_CONSTRAINT_FAILED")
	}
	for _, cap := range caps {
		if r := v.reserveBearerCapability(action, cap, args, meta, session, gp, tm, rootGrant); r.Refusal != "QUOTA_EXCEEDED" {
			return r
		}
	}
	return refused("QUOTA_EXCEEDED")
}

func sessionQuotaNarrowed(key QuotaKey, n uint64, bounds map[QuotaKey]uint64) bool {
	if limit, ok := bounds[key]; ok {
		return n <= limit
	}
	for q, limit := range bounds {
		if q.Kind != key.Kind || q.Resource != key.Resource || q.Unit != key.Unit || n > limit {
			continue
		}
		if q.Window == "term" {
			return true
		}
		u, a, _ := strings.Cut(q.Window, ":")
		v, b, _ := strings.Cut(key.Window, ":")
		if u == v && a != "" && b != "" {
			x, e := strconv.ParseUint(a, 10, 64)
			y, f := strconv.ParseUint(b, 10, 64)
			if e == nil && f == nil && y <= x {
				return true
			}
		}
	}
	return false
}
func sessionQuotaApplies(key QuotaKey, matched, grant M) bool {
	sameMeter := func(q QuotaKey) bool { return q.Kind == key.Kind && q.Resource == key.Resource && q.Unit == key.Unit }
	sameAction, otherAction, matchedMeter := false, false, false
	for _, v := range Arr(grant["capabilities"]) {
		c := Obj(v)
		for _, x := range Arr(c["quotas"]) {
			if sameMeter(signedQuotaKey(Obj(x))) {
				if c["action"] == matched["action"] {
					sameAction = true
				} else {
					otherAction = true
				}
			}
		}
	}
	if key.Kind == "seallink/count" && otherAction && !sameAction {
		return false
	}
	for _, q := range Arr(matched["quotas"]) {
		if sameMeter(signedQuotaKey(Obj(q))) {
			matchedMeter = true
			break
		}
	}
	if matchedMeter || key.Resource == matched["target"] {
		return true
	}
	if strings.HasPrefix(key.Resource, "station:") || strings.HasPrefix(key.Resource, "mailbox:") || strings.HasPrefix(key.Resource, "ward:") {
		return strings.HasPrefix(Str(matched["target"]), key.Resource+":")
	}
	switch key.Kind {
	case "seallink/count":
		return sameAction
	case "seallink/cost", "seallink/tokens", "seallink/bytes", "seallink/duration", "seallink/coins":
		return true
	}
	return false
}

func (v *moduleView) reserveBearerCapability(action, cap, args, meta, session, gp, tm, rootGrant M) Result {
	in := v.inputs
	own, _ := quotaCaps(cap["quotas"])
	mirror, _ := quotaCaps(session["quotas"])
	if !requiredQuotaKeys(action["required_quotas"], own, Str(cap["target"])) || !requiredQuotaKeys(action["required_quotas"], mirror, Str(cap["target"])) {
		return refused("QUOTA_EXCEEDED")
	}
	row := map[QuotaKey]uint64{}
	if tm != nil {
		r := sessionRowCap(tm, cap)
		if r == nil {
			return refused("SESSION_INVALID")
		}
		row, _ = quotaCaps(r["quotas"])
		if !requiredQuotaKeys(action["required_quotas"], row, Str(cap["target"])) {
			return refused("QUOTA_EXCEEDED")
		}
	}
	pools, _ := quotaCaps(Obj(gp["delegate"])["pools"])
	gid := objectSHA(gp)
	sid := Str(session["session_id"])
	now := sessionNow(v.chain)
	h := Int(v.chain["tip_height"])
	nb := Int(gp["not_before_height"])
	lines := []any{}
	limits := map[BalanceKey]uint64{}
	for _, x := range Arr(cap["quotas"]) {
		q := Obj(x)
		key := signedQuotaKey(q)
		amount, ok := quotaDebit(key, Str(in["action"]), args, meta)
		if !ok {
			return refused("QUOTA_EXCEEDED")
		}
		bucket, ok := quotaBucket(key.Window, nb, h, now)
		if !ok {
			return refused("WIRE_MEMBER")
		}
		for _, acc := range []string{"session", "own", "row"} {
			lim := own[key]
			if acc == "session" {
				var ok bool
				lim, ok = mirror[key]
				if !ok {
					continue
				}
			}
			accountGID := gid
			accountBucket := bucket
			if acc == "own" {
				if pools[key] >= lim {
					lim = 0
				} else {
					lim -= pools[key]
				}
			}
			if acc == "row" {
				if tm == nil {
					continue
				}
				var valid bool
				lim, valid = row[key]
				if !valid {
					continue
				}
				accountGID = objectSHA(rootGrant)
				accountBucket, valid = quotaBucket(key.Window, Int(rootGrant["not_before_height"]), h, now)
				if !valid {
					return refused("QUOTA_EXCEEDED")
				}
			}
			line := M{"account": acc, "grant_id": accountGID, "quota_kind": key.Kind, "resource": key.Resource, "unit": key.Unit, "window": key.Window, "bucket_id": accountBucket, "amount": strconv.FormatUint(amount, 10)}
			if acc == "row" {
				line["row_ordinal"] = Obj(gp["parent"])["ordinal"]
			}
			bk := quotaBalanceKey(line)
			if acc == "session" {
				bk.Account.SessionID = sid
			}
			limits[bk] = lim
			lines = append(lines, line)
		}
	}
	for _, x := range Arr(session["quotas"]) {
		key := signedQuotaKey(Obj(x))
		if _, mirrored := own[key]; mirrored || !sessionQuotaApplies(key, cap, gp) {
			continue
		}
		amt, valid := quotaDebit(key, Str(in["action"]), args, meta)
		bkt, ok := quotaBucket(key.Window, nb, h, now)
		if !ok || !valid {
			return refused("QUOTA_EXCEEDED")
		}
		line := M{"account": "session", "grant_id": gid, "quota_kind": key.Kind, "resource": key.Resource, "unit": key.Unit, "window": key.Window, "bucket_id": bkt, "amount": strconv.FormatUint(amt, 10)}
		k := quotaBalanceKey(line)
		k.Account.SessionID = sid
		limits[k] = mirror[key]
		lines = append(lines, line)
	}
	if len(lines) == 0 {
		return ledgerVerdict("")
	}
	body := M{"session_id": sid, "grant_id": gid, "action": in["action"], "recorded_at": now, "debits": lines}
	if in["action"] == "agent/session" && args["op"] == "halt" {
		body["op"] = "halt"
	}
	return ledgerVerdict(v.journal.ReserveSessionUse(v.scope, body, limits, v.root, session))
}

func (v *moduleView) lifecycle() Result {
	base := v.inputs
	seed := Obj(base["journal"])
	scope := journalRunnerScope(base)
	j, r := JournalFromSeed(seed, scope, v.root, v.modules...)
	if j == nil {
		return refused(r)
	}
	captured := ""
	for _, step := range Arr(base["steps"]) {
		s := Obj(step)
		i := moduleInputs(base)
		for k, x := range s {
			i[k] = x
		}
		v.inputs = i
		v.journal = j
		v.scope = scope
		v.chain = Obj(i["chain"])
		prior := j.Coordinate().Pos
		var got Result
		var token string
		switch s["kind"] {
		case "session_open":
			if !slices.Contains(v.modules, "bearer-sessions") {
				got = refused("ACTION_UNSUPPORTED")
				break
			}
			forced := Str(s["bearer_token"])
			if forced == "__FROM_OPEN__" {
				forced = captured
			}
			got, token = v.sessionOpen(i, forced)
			if token != "" {
				captured = token
			}
		case "bearer_session":
			if !slices.Contains(v.modules, "bearer-sessions") {
				got = refused("ACTION_UNSUPPORTED")
				break
			}
			if s["token"] == "__FROM_OPEN__" {
				i["token"] = captured
			}
			got = v.bearer()
		case "replay_restart":
			priorSessions := j.sessions
			priorNonces := j.nonces
			j, got = journalRestart(j, v.root)
			if got.Verdict == "ADMIT" && (!reflect.DeepEqual(priorSessions, j.sessions) || !reflect.DeepEqual(priorNonces, j.nonces)) {
				return journalFail("session state or consumed nonces changed during replay")
			}
		default:
			return incomplete("unrecognized session operation")
		}
		if match := journalWant(s, got); match.Verdict != "ADMIT" {
			return match
		}
		if s["expect_zero_writes"] == true && j.Coordinate().Pos != prior {
			return journalFail("unexpected session journal writes")
		}
		if want, ok := s["expect_bearer_token"].(bool); ok && want != (len(strictHex(token, 32)) == 32) {
			return journalFail("session bearer token postcondition")
		}
		if n, ok := s["expect_debit_count"]; ok {
			if len(j.entries) == 0 {
				return journalFail("missing session-use journal entry")
			}
			last := journalDecode(j.entries[len(j.entries)-1])
			if last["kind"] != "session-use" || int64(len(Arr(Obj(last["body"])["debits"]))) != Int(n) {
				return journalFail("session debit count mismatch")
			}
		}
		for _, val := range Arr(s["check_balances"]) {
			x := Obj(val)
			scope, id, ok := strings.Cut(Str(x["scope"]), ":")
			if !ok {
				return journalFail("invalid balance scope")
			}
			if scope != "session" {
				if why := journalBalanceAsserts(j, []any{x}); why != "" {
					return journalFail(why)
				}
				continue
			}
			q, ok := fixtureQuotaTuple(x["qkey"])
			if !ok {
				return journalFail("balance assertion requires a four-element qkey")
			}
			srec := j.sessions[id]
			if srec == nil {
				return journalFail("unknown session in balance assertion")
			}
			key := BalanceKey{QuotaAccount{SessionID: id, Account: "session", GrantID: Str(srec["grant_id"]), Key: q}, Str(x["bucket_id"])}
			if j.Balance(key) != uint64(Int(x["expected"])) {
				return journalFail("unexpected session balance")
			}
		}
	}
	return ledgerVerdict("")
}

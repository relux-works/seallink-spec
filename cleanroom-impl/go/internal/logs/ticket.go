package logs

import (
	"strings"

	"seallink-cleanroom/internal/authz"
	"seallink-cleanroom/internal/chain"
	"seallink-cleanroom/internal/merkle"
	"seallink-cleanroom/internal/schema"
	"seallink-cleanroom/internal/wire"
)

// TicketOpts configures verify_artifact_ticket (PROFILE-artifact-v1 §2).
type TicketOpts struct {
	Policy        map[string]any
	Provisional   []any
	BundlesByOID  map[string]any
	ObsCfg        chain.ObsConfig
	RequireObserv bool
}

// gatekeeperMap maps a nested verify_* refusal into the Gatekeeper refusal space:
// LOG_COMPROMISED / CRED_ISSUER_CLOSED / CHAIN_MISMATCH / JOURNAL_* propagate; revocation,
// withdrawal, closure and stale-heartbeat refuse ARTIFACT_POLICY_DENIED; every other proof
// failure is TICKET_PROOF_INVALID.
func gatekeeperMap(code string) string {
	switch code {
	case "":
		return ""
	case cCompromised, cIssuerClose, cMismatch, "JOURNAL_LOST", "JOURNAL_FENCED":
		return code
	case cRevoked, cForCause, cSealSpent, cWindow:
		return traced(cPolicy)
	}
	return traced(cTicket)
}

func pinKey(p map[string]any) string {
	return str(p["name"]) + "|" + string(canon(p["registration"]))
}

type trustedNotary struct {
	Pin       map[string]any
	LogID     string
	Heartbeat int64
	HasHB     bool
}

// VerifyTicket implements verify_artifact_ticket.
func (x *Ctx) VerifyTicket(ticketAny any, o TicketOpts) string {
	if x.V == nil {
		return cUnhealthy
	}
	// 1. journal continuity FIRST, then chain observation.
	if x.J != nil {
		if c := x.J.CheckContinuity(); c != "" {
			return c
		}
	}
	if c := x.V.CheckObservation(o.ObsCfg); c != "" {
		return c
	}
	// Wire ingress (module gate Step 7b, closed schema).
	r := wire.VerifyObject(ticketAny, &wire.Options{Modules: x.Modules, ExpectedType: "seallink-ticket/1"})
	if r.Code != "" {
		return r.Code
	}
	t := r.Obj
	pol := o.Policy
	if pol == nil || !schema.Valid("schemas/profile-artifact.schema.json#/$defs/GatekeeperPolicy", pol) {
		return cWireMember
	}
	mode := str(pol["mode"])
	if be, ok := num(pol["bootstrap_expires_at"]); ok && mode == "standard" && x.V.Now() >= be {
		return traced(cPolicy)
	}
	var trusted []trustedNotary
	seenTN := map[string]bool{}
	for _, tn := range arr(pol["trusted_notaries"]) {
		tm := mp(tn)
		pin := mp(tm["notary_pin"])
		k := pinKey(pin)
		if seenTN[k] {
			return traced(cPolicy)
		}
		seenTN[k] = true
		hb, hasHB := num(tm["heartbeat_max_blocks"])
		trusted = append(trusted, trustedNotary{Pin: pin, LogID: str(tm["log_id"]), Heartbeat: hb, HasHB: hasHB})
	}
	if c := x.chainMatch(t); c != "" {
		return c
	}
	tidB, err := merkle.ArtifactTargetID(mp(t["artifact_identity"]))
	if err != nil {
		return traced(cTicket)
	}
	tid := hx(tidB)
	if str(t["target_sha256"]) != tid {
		return traced(cTicket)
	}
	allowRe, _ := pol["allow_reinstatement"].(bool)

	findTrusted := func(pin map[string]any) int {
		for i, tn := range trusted {
			if pinKey(tn.Pin) == pinKey(pin) {
				return i
			}
		}
		return -1
	}
	// trusted act ids / release id (for provisional gossip)
	notars := arr(t["notarizations"])
	actIDs := map[string]bool{}
	for _, n := range notars {
		na := mp(mp(n)["notary_act"])
		if findTrusted(mp(mp(na["payload"])["notary"])) >= 0 {
			actIDs["act:"+objectID(na)+"|*"] = true
		}
	}
	rel := mp(t["release"])
	relKey := ""
	if rel != nil {
		relKey = "rel:" + objectID(rel) + "|*"
	}

	// 2. Provisional gossip deny-wins.
	for _, pr := range o.Provisional {
		rr := wire.VerifyObject(pr, &wire.Options{Modules: x.Modules, ExpectedType: "seallink-log-revocation/1"})
		if rr.Code != "" {
			continue
		}
		rp := rr.Payload
		key := str(rp["denial_key"])
		if key != "target:"+tid+"|*" && !actIDs[key] && (relKey == "" || key != relKey) {
			continue
		}
		iss := mp(rp["issuer"])
		role := str(rp["role"])
		ok := false
		switch role {
		case "notary":
			ok = findTrusted(iss) >= 0
		case "release":
			for _, tr := range arr(pol["trusted_release_issuers"]) {
				if pinKey(mp(mp(tr)["issuer_pin"])) == pinKey(iss) {
					ok = true
				}
			}
		}
		if !ok {
			continue
		}
		if _, code := authz.VerifyIssuerRole(x.V, iss, rr.Obj, role, nil, authz.IssuerOpts{MaxHistorySteps: x.MaxHistorySteps,
			Profile: x.Profile, RequireWriter: x.RequireWriter, VerifyEnvelope: true}); code == "" {
			return traced(cPolicy)
		}
	}

	// 3. Release verification & release_floor.
	reqRel, _ := pol["require_release"].(bool)
	if rel == nil && reqRel {
		return traced(cPolicy)
	}
	if rel != nil {
		if c := x.ticketRelease(t, rel, tid, pol, allowRe); c != "" {
			return c
		}
	}

	// 4. Notarizations.
	used := map[int]bool{}
	fail := false
	passBy := map[string]map[int]bool{} // claim_id -> notary index set
	anyPass := map[int]bool{}
	for _, n := range notars {
		e := mp(n)
		na := mp(e["notary_act"])
		np := mp(na["payload"])
		ti := findTrusted(mp(np["notary"]))
		if ti < 0 {
			continue // untrusted: skipped before inspecting act_kind / target
		}
		if used[ti] {
			return traced(cTicket)
		}
		used[ti] = true
		tn := trusted[ti]
		if str(np["network"]) != x.V.Network() || str(np["genesis"]) != x.V.Genesis() {
			return cMismatch
		}
		det := mp(np["details"])
		if str(np["act_kind"]) != "artifact-notarization" || str(np["target_sha256"]) != tid || !targetBound(mp(det["artifact_identity"]), tid) {
			return traced(cTicket)
		}
		if c := x.docClosed(na); c != "" {
			return traced(cPolicy)
		}
		if tn.LogID != "" && str(np["lifecycle"]) == "log_tracked" && str(np["log_id"]) != tn.LogID {
			return traced(cTicket)
		}
		do := DocOpts{AnchorTxid: str(e["anchor_txid"]), ExpectedLogID: tn.LogID, Heartbeat: tn.Heartbeat, HasHeartbeat: tn.HasHB,
			AllowReinstatement: allowRe}
		if str(np["lifecycle"]) == "log_tracked" {
			if e["target_smt_proof"] == nil {
				return traced(cTicket)
			}
			do.LogCtx = map[string]any{"checkpoint": e["checkpoint"], "checkpoint_txid": e["checkpoint_txid"], "batch_proof": e["batch_proof"],
				"head_checkpoint": e["head_checkpoint"], "head_checkpoint_txid": e["head_checkpoint_txid"], "checkpoints_proof": e["checkpoints_proof"],
				"smt_proof": e["act_smt_proof"], "state_record": e["act_state_record"], "state_record_inclusion": e["act_state_inclusion"],
				"target_smt_proof": e["target_smt_proof"], "target_state_record": e["target_state_record"], "target_state_inclusion": e["target_state_inclusion"]}
			if pc, ok := e["predecessor_chain"]; ok {
				do.LogCtx["predecessor_chain"] = pc
			}
			for k, v := range do.LogCtx {
				if v == nil {
					delete(do.LogCtx, k)
				}
			}
		}
		if c := gatekeeperMap(x.VerifyNotary(na, do)); c != "" {
			return c
		}
		for _, cl := range arr(det["claims"]) {
			cm := mp(cl)
			switch str(cm["verdict"]) {
			case "fail":
				fail = true
			case "pass":
				id := str(cm["claim_id"])
				if passBy[id] == nil {
					passBy[id] = map[int]bool{}
				}
				passBy[id][ti] = true
				anyPass[ti] = true
			}
		}
	}
	if fail {
		return traced(cPolicy)
	}

	// 5. Absent trusted notaries.
	absent := map[string]bool{}
	for _, a := range arr(t["absent_notary_proofs"]) {
		am := mp(a)
		lid := str(am["log_id"])
		if absent[lid] {
			return traced(cTicket)
		}
		absent[lid] = true
		ti := -1
		for i, tn := range trusted {
			if tn.LogID != "" && tn.LogID == lid {
				ti = i
			}
		}
		if ti < 0 {
			continue
		}
		if used[ti] {
			return traced(cTicket)
		}
		if c := x.absentProof(am, trusted[ti], tid, allowRe); c != "" {
			return c
		}
	}
	if mode == "hardened" {
		for i, tn := range trusted {
			if tn.LogID != "" && !used[i] && !absent[tn.LogID] {
				return traced(cTicket)
			}
		}
	}

	// 6. Quorum.
	qm, _ := num(pol["quorum_m"])
	rc := arr(pol["required_claims"])
	if len(rc) > 0 {
		for _, c := range rc {
			if int64(len(passBy[str(c)])) < qm {
				return traced(cPolicy)
			}
		}
	} else if int64(len(anyPass)) < qm {
		return traced(cPolicy)
	}
	return ""
}

// ticketRelease verifies the ticket release against the trusted release issuers.
func (x *Ctx) ticketRelease(t, rel map[string]any, tid string, pol map[string]any, allowRe bool) string {
	rp := mp(rel["payload"])
	if str(rp["target_sha256"]) != tid {
		return traced(cTicket)
	}
	var tr map[string]any
	for _, e := range arr(pol["trusted_release_issuers"]) {
		if pinKey(mp(mp(e)["issuer_pin"])) == pinKey(mp(rp["issuer"])) {
			tr = mp(e)
		}
	}
	if tr == nil {
		return traced(cPolicy)
	}
	pid := str(rp["product_id"])
	okPrefix := false
	for _, pfx := range arr(tr["allowed_product_prefixes"]) {
		if s := str(pfx); strings.HasSuffix(s, "/") && strings.HasPrefix(pid, s) {
			okPrefix = true
		}
	}
	if !okPrefix {
		return traced(cPolicy)
	}
	pinned := str(tr["log_id"])
	lc := str(rp["lifecycle"])
	if lc == "log_tracked" && pinned == "" {
		return traced(cPolicy)
	}
	if fl, ok := num(mp(pol["release_floor"])[pid]); ok {
		if rs, _ := num(rp["release_seq"]); rs < fl {
			return traced(cPolicy)
		}
	}
	do := DocOpts{AnchorTxid: str(t["release_anchor_txid"]), ExpectedLogID: pinned, AllowReinstatement: allowRe}
	if hb, ok := num(tr["heartbeat_max_blocks"]); ok {
		do.Heartbeat, do.HasHeartbeat = hb, true
	}
	if lc == "log_tracked" {
		do.LogCtx = map[string]any{}
		for k, v := range map[string]string{"checkpoint": "release_checkpoint", "checkpoint_txid": "release_checkpoint_txid",
			"batch_proof": "release_batch_proof", "head_checkpoint": "release_head_checkpoint", "head_checkpoint_txid": "release_head_checkpoint_txid",
			"checkpoints_proof": "release_checkpoints_proof", "predecessor_chain": "release_predecessor_chain", "smt_proof": "release_smt_proof",
			"state_record": "release_state_record", "state_record_inclusion": "release_state_inclusion"} {
			if val, ok := t[v]; ok {
				do.LogCtx[k] = val
			}
		}
	}
	code := x.VerifyRelease(rel, do)
	if code == cFrame && pinned != "" && lc == "log_tracked" && str(rp["log_id"]) != pinned {
		return traced(cPolicy)
	}
	return gatekeeperMap(code)
}

// absentProof verifies an AbsentNotaryProof: fresh head of the pinned log, issuer binding,
// and target:<target_id>|* not revoked.
func (x *Ctx) absentProof(am map[string]any, tn trustedNotary, tid string, allowRe bool) string {
	if x.logClosed(tn.LogID) {
		return cCompromised
	}
	ho := CPOpts{IsHead: true, Journal: true}
	if pc, ok := am["predecessor_chain"]; ok {
		ho.PredChain, _ = pc.([]any)
		ho.HasPredChain = true
	}
	head, code := x.VerifyCheckpoint(am["head_checkpoint"], str(am["head_checkpoint_txid"]), ho)
	if code != "" {
		return gatekeeperMap(code)
	}
	hi := mp(head.P["issuer"])
	if head.Role != "notary" || !head.inLineage(tn.LogID) || head.LogID != str(am["log_id"]) ||
		!sameIssuer(str(hi["name"]), hi["registration"], str(tn.Pin["name"]), tn.Pin["registration"]) {
		return traced(cTicket)
	}
	for _, l := range head.Lineage {
		if x.logClosed(l) {
			return cCompromised
		}
	}
	if tn.HasHB && !(head.Terminal && !head.Handover) && x.V.TipHeight()-head.Height > tn.Heartbeat {
		return traced(cPolicy)
	}
	d := x.CheckDenial(head, "target:"+tid+"|*", mp(am["target_smt_proof"]), mp(am["target_state_record"]), mp(am["target_state_inclusion"]), allowRe)
	return gatekeeperMap(d.Code)
}

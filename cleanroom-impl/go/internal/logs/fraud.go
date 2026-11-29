package logs

import (
	"math/bits"
	"sort"

	"seallink-cleanroom/internal/authz"
	"seallink-cleanroom/internal/merkle"
	"seallink-cleanroom/internal/names"
	"seallink-cleanroom/internal/wire"
)

// FraudResult reports a verified seallink-log-fraud/1.
type FraudResult struct {
	LogID string
	Role  string
}

// conclusiveSig lists refusals that make a state-record signature conclusively invalid
// (SPEC-05 §6 item 4, anti-kill-switch rule (iii)).
var conclusiveSig = map[string]bool{"WIRE_SIGNATURE": true, "NAME_OWNER_MISMATCH": true, "NAME_ROLE_CHANGED": true,
	"CRED_ISSUER_CLOSED": true, "NAME_NOT_FOUND": true, "NAME_VALUE_INVALID": true}

type fraudCtx struct {
	x     *Ctx
	f     map[string]any
	logID string
	role  string
	gso   outpoint
	main  *CP
}

// other verifies a further checkpoint of the fraud proof (cp_a, cp_prev, inclusion checkpoints):
// it must belong to log_id (same genesis_seal_outpoint) or an authenticated predecessor log.
func (fc *fraudCtx) other(env any, txid string) (*CP, string) {
	x := fc.x
	_, p, code := x.parseCP(env)
	if code != "" {
		return nil, frame()
	}
	lid := str(p["log_id"])
	if !fc.main.inLineage(lid) || str(p["role"]) != fc.role {
		return nil, frame()
	}
	if lid == fc.logID && !opOf(p["genesis_seal_outpoint"]).eq(fc.gso) {
		return nil, frame()
	}
	dr := ""
	if pl := str(p["predecessor_log_id"]); pl != "" {
		dr = fc.main.PredRoots[pl]
	}
	cp, code := x.VerifyCheckpoint(env, txid, CPOpts{SkipPred: true, PredTermDR: dr, Lenient: true})
	if code != "" {
		return nil, code
	}
	return cp, ""
}

// precedes proves that a (in log_id or a predecessor log) is cp_b itself or an ancestor of b.
// strict demands a strictly earlier checkpoint.
func (fc *fraudCtx) precedes(a, b *CP, proof map[string]any, strict bool) bool {
	if a.LogID != b.LogID {
		// cross-handover: a must be at/before its log's authenticated terminal checkpoint.
		ts, ok := b.PredSeq[a.LogID]
		if !ok {
			return false
		}
		if a.Seq == ts {
			return a.ObjectID == b.PredObj[a.LogID]
		}
		return false
	}
	if a.Seq == b.Seq {
		return !strict && a.ObjectID == b.ObjectID
	}
	if a.Seq > b.Seq || proof == nil {
		return false
	}
	pr, err := merkle.ParseCheckpointsInclusionProof(proof)
	if err != nil || pr.LeafIndex != uint64(a.Seq-1) || pr.TreeSize != uint64(b.Seq-1) {
		return false
	}
	leaf, err := merkle.CkptLeaf(uint64(a.Seq-1), mustHex(a.ObjectID))
	if err != nil {
		return false
	}
	_, err = merkle.VerifyCheckpointsInclusion(leaf, pr, mustHex(str(b.P["checkpoints_root"])))
	return err == nil
}

// smt parses and verifies an SmtProof against a checkpoint's denials_root.
func smtAgainst(proof map[string]any, cp *CP) (*merkle.SmtProof, bool) {
	sp, err := merkle.ParseSmtProof(proof)
	if err != nil || hx(sp.Root) != str(cp.P["denials_root"]) {
		return nil, false
	}
	if _, err := merkle.VerifySmtProof(sp); err != nil {
		return nil, false
	}
	return sp, true
}

// record wire-validates a LogStateRecord.
func (fc *fraudCtx) record(v any) (map[string]any, map[string]any, string, bool) {
	if v == nil {
		return nil, nil, "", false
	}
	r := wire.VerifyObject(v, &wire.Options{Modules: fc.x.Modules})
	if r.Code != "" || (r.Type != "seallink-log-revocation/1" && r.Type != "seallink-log-reinstatement/1") {
		return nil, nil, "", false
	}
	return r.Obj, r.Payload, r.Type, true
}

// structurallyBound reports log lineage / role / issuer / denial_key binding of a record.
func (fc *fraudCtx) structurallyBound(rp map[string]any, key string) bool {
	hi := mp(fc.main.P["issuer"])
	ri := mp(rp["issuer"])
	return fc.main.inLineage(str(rp["log_id"])) && str(rp["role"]) == fc.role && str(rp["denial_key"]) == key &&
		sameIssuer(str(hi["name"]), hi["registration"], str(ri["name"]), ri["registration"]) &&
		str(rp["network"]) == str(fc.f["network"]) && str(rp["genesis"]) == str(fc.f["genesis"])
}

// sigFraud evaluates whether rec's signature fails conclusively against EVERY (owner_policy,
// link.<role>) policy active across [lo, hi] (lo < 0: genesis, every policy up to hi),
// with the 0x0b cutoff evaluated at hIntro. Transient errors refuse with that code.
func (fc *fraudCtx) sigFraud(rec, rp map[string]any, lo, hi, hIntro int64) (bool, string) {
	x := fc.x
	iss := mp(rp["issuer"])
	res, code := names.Resolve(x.V, str(iss["name"]), names.Opts{ExpectedRegistration: mp(iss["registration"]),
		MaxHistorySteps: x.MaxHistorySteps, Profile: x.Profile})
	if res == nil || len(res.All) == 0 {
		if code == "" || conclusiveSig[code] {
			return true, ""
		}
		return false, code
	}
	// SPEC-GAP L-07: SPEC-05 writes the window as (h_a, h_intro]; vectors require the policy
	// active AT h_a itself to count (queued records signed just before a routine rotation).
	hs := map[int64]bool{}
	if lo >= 0 {
		hs[lo] = true
	}
	for _, u := range res.All {
		if !u.Confirmed {
			continue
		}
		if u.Height > lo && u.Height <= hi {
			hs[u.Height] = true
		}
	}
	var heights []int64
	for h := range hs {
		heights = append(heights, h)
	}
	sort.Slice(heights, func(i, j int) bool { return heights[i] < heights[j] })
	if len(heights) == 0 {
		return true, ""
	}
	for _, h := range heights {
		hh := h
		r, code := authz.VerifyIssuerRole(x.V, iss, rec, fc.role, &hh, authz.IssuerOpts{MaxHistorySteps: x.MaxHistorySteps,
			Profile: x.Profile, RequireWriter: x.RequireWriter, VerifyEnvelope: true})
		if code == "" && r != nil {
			if hc, ok := authz.MinHC(r.Breaks, fc.role, names.PolicyHash(r.Policy)); ok && hIntro >= hc {
				continue // CRED_ISSUER_CLOSED under this policy
			}
			return false, ""
		}
		if !conclusiveSig[code] {
			return false, code
		}
	}
	return true, ""
}

// recInclusion verifies rec_b_inclusion and returns the introduction checkpoint.
func (fc *fraudCtx) recInclusion(inc map[string]any, rec map[string]any, typ string) (*CP, string) {
	if len(inc) < 3 || mp(inc["checkpoint"]) == nil || !hex64.MatchString(str(inc["checkpoint_txid"])) || mp(inc["batch_proof"]) == nil {
		return nil, frame()
	}
	for k := range inc {
		switch k {
		case "checkpoint", "checkpoint_txid", "batch_proof", "checkpoints_proof":
		default:
			return nil, frame()
		}
	}
	if str(mp(mp(inc["checkpoint"])["payload"])["log_id"]) != fc.logID {
		return nil, frame()
	}
	cp, code := fc.other(inc["checkpoint"], str(inc["checkpoint_txid"]))
	if code != "" {
		return nil, frame()
	}
	kind := merkle.LogEntryRevocation
	if typ == "seallink-log-reinstatement/1" {
		kind = merkle.LogEntryReinstatement
	}
	if c := batchIncluded(mp(inc["batch_proof"]), kind, contentAddr(rec), str(cp.P["batch_root"])); c != "" {
		return nil, c
	}
	if !fc.precedes(cp, fc.main, mp(inc["checkpoints_proof"]), false) {
		return nil, frame()
	}
	return cp, ""
}

// VerifyFraud implements verify_log_fraud (SPEC-05 §6 item 4). On a completely proven fraud it
// durably records ClosureSubject(log) / LOG_COMPROMISED; before that it performs zero writes.
func (x *Ctx) VerifyFraud(fAny any) (*FraudResult, string) {
	if x.V == nil {
		return nil, cUnhealthy
	}
	r := wire.VerifyObject(fAny, &wire.Options{Modules: x.Modules, ExpectedType: "seallink-log-fraud/1"})
	if r.Code != "" {
		return nil, r.Code
	}
	f := r.Obj
	if c := x.chainMatch(f); c != "" {
		return nil, c
	}
	fc := &fraudCtx{x: x, f: f, logID: str(f["log_id"]), role: str(f["role"]), gso: opOf(f["genesis_seal_outpoint"])}
	mode := str(f["fraud_mode"])
	mainKey := "cp_b"
	if mode == "invalid_checkpoint_chain" {
		mainKey = "cp_next"
	}
	o := CPOpts{Lenient: true}
	if pc, ok := f["predecessor_chain"]; ok {
		o.PredChain, _ = pc.([]any)
		o.HasPredChain = true
	}
	// Bind the main checkpoint to the outer proof before authenticating it.
	mp0 := mp(mp(f[mainKey])["payload"])
	if str(mp0["log_id"]) != fc.logID || str(mp0["role"]) != fc.role || !opOf(mp0["genesis_seal_outpoint"]).eq(fc.gso) ||
		str(mp0["predecessor_log_id"]) != str(f["predecessor_log_id"]) {
		return nil, frame()
	}
	main, code := x.VerifyCheckpoint(f[mainKey], str(f[mainKey+"_txid"]), o)
	if code != "" {
		return nil, code
	}
	fc.main = main
	var proven bool
	switch mode {
	case "revocation_omission":
		proven, code = fc.mode2()
	case "illegal_reversion":
		proven, code = fc.mode3()
	case "invalid_checkpoint_chain":
		proven, code = fc.mode4()
	default:
		return nil, cWireMember
	}
	if code != "" {
		return nil, code
	}
	if !proven {
		return nil, frame()
	}
	if !x.logClosed(fc.logID) {
		if c := x.closeLog(fc.logID, fc.role); c != "" {
			return nil, c
		}
	}
	return &FraudResult{LogID: fc.logID, Role: fc.role}, ""
}

// mode2: revocation_omission.
func (fc *fraudCtx) mode2() (bool, string) {
	f := fc.f
	cpA, code := fc.other(f["cp_a"], str(f["cp_a_txid"]))
	if code != "" {
		return false, code
	}
	rev, rp, typ, ok := fc.record(f["revocation"])
	if !ok || typ != "seallink-log-revocation/1" {
		return false, frame()
	}
	key := str(rp["denial_key"])
	if !fc.structurallyBound(rp, key) {
		return false, frame()
	}
	if c := batchIncluded(mp(f["batch_proof"]), merkle.LogEntryRevocation, contentAddr(rev), str(cpA.P["batch_root"])); c != "" {
		return false, frame()
	}
	if !fc.precedes(cpA, fc.main, mp(f["checkpoints_proof"]), false) {
		return false, frame()
	}
	sp, ok := smtAgainst(mp(f["smt_proof"]), fc.main)
	if !ok || sp.KeyStr != key {
		return false, frame()
	}
	if sp.State == merkle.SmtAbsent {
		return true, "" // (2a)
	}
	if hx(sp.Value) == contentAddr(rev) {
		return false, ""
	}
	recB, rbp, typB, ok := fc.record(f["rec_b"])
	if !ok || contentAddr(recB) != hx(sp.Value) {
		return false, frame()
	}
	revSeq, _ := num(rp["state_seq"])
	bSeq, _ := num(rbp["state_seq"])
	if bSeq < revSeq && fc.main.inLineage(str(rbp["log_id"])) {
		return true, "" // (2b) stale record
	}
	// (2c): rec_b with state_seq >= revocation.state_seq must fail conclusively.
	if !fc.structurallyBound(rbp, key) {
		return true, ""
	}
	lo, hi, hIntro := cpA.Height, fc.main.Height, fc.main.Height
	if inc := mp(f["rec_b_inclusion"]); inc != nil {
		icp, code := fc.recInclusion(inc, recB, typB)
		if code != "" {
			return false, code
		}
		lower := cpA.Seq
		if cpA.LogID != fc.logID {
			lower = 1
		}
		if icp.Seq < lower || icp.Seq > fc.main.Seq {
			return false, frame()
		}
		hi, hIntro = icp.Height, icp.Height
	}
	return fc.sigFraud(recB, rbp, lo, hi, hIntro)
}

// initialViolation checks the initial-entry invariants of a record entering an empty slot.
func (fc *fraudCtx) initialViolation(rp map[string]any, typ, key string) bool {
	seq, _ := num(rp["state_seq"])
	return typ != "seallink-log-revocation/1" || seq != 1 || !fc.structurallyBound(rp, key)
}

// mode3: illegal_reversion.
func (fc *fraudCtx) mode3() (bool, string) {
	f := fc.f
	main := fc.main
	spB, ok := smtAgainst(mp(f["smt_proof_b"]), main)
	if !ok {
		return false, frame()
	}
	key := spB.KeyStr
	recB, rbp, typB, hasB := fc.record(f["rec_b"])
	if f["rec_b"] != nil && !hasB {
		return false, frame()
	}
	if hasB && (spB.State != merkle.SmtIncluded || contentAddr(recB) != hx(spB.Value)) {
		return false, frame()
	}
	// rec_b_inclusion (anti-kill-switch rule (i): log_id binding; malformed refuses).
	var icp *CP
	if inc := mp(f["rec_b_inclusion"]); inc != nil {
		if !hasB {
			return false, frame()
		}
		c, code := fc.recInclusion(inc, recB, typB)
		if code != "" {
			return false, code
		}
		icp = c
	} else if f["rec_b_inclusion"] != nil {
		return false, frame()
	}
	if f["cp_a"] == nil {
		// genesis seq == 1, implicit SMT_EMPTY_ROOT predecessor.
		if main.Seq != 1 || str(main.P["predecessor_log_id"]) != "" || !hasB {
			return false, frame()
		}
		if fc.initialViolation(rbp, typB, key) {
			return true, ""
		}
		hIntro := main.Height
		if icp != nil {
			hIntro = icp.Height
		}
		return fc.sigFraud(recB, rbp, -1, hIntro, hIntro)
	}
	cpA, code := fc.other(f["cp_a"], str(f["cp_a_txid"]))
	if code != "" {
		return false, code
	}
	spA, ok := smtAgainst(mp(f["smt_proof_a"]), cpA)
	if !ok || spA.KeyStr != key {
		return false, frame()
	}
	if !fc.precedes(cpA, main, mp(f["checkpoints_proof"]), true) {
		return false, frame()
	}
	sameLog := cpA.LogID == fc.logID
	adjacent := sameLog && main.Seq == cpA.Seq+1
	if icp != nil {
		if sameLog && !(icp.Seq > cpA.Seq && icp.Seq <= main.Seq) {
			return false, frame()
		}
		if !sameLog && !(icp.Seq >= 1 && icp.Seq <= main.Seq) {
			return false, frame()
		}
	}
	sigAllowed := adjacent || icp != nil
	lo, hIntro := cpA.Height, main.Height
	if icp != nil {
		hIntro = icp.Height
	}
	if spA.State == merkle.SmtAbsent {
		if f["rec_a"] != nil || !hasB {
			return false, frame()
		}
		if fc.initialViolation(rbp, typB, key) {
			return true, ""
		}
		if !sigAllowed {
			return false, ""
		}
		return fc.sigFraud(recB, rbp, lo, hIntro, hIntro)
	}
	recA, rap, _, ok := fc.record(f["rec_a"])
	if !ok || contentAddr(recA) != hx(spA.Value) {
		return false, frame()
	}
	if spB.State == merkle.SmtAbsent {
		return true, "" // (3a) deletion back to D[0]
	}
	if !hasB {
		return false, frame()
	}
	if contentAddr(recB) == contentAddr(recA) {
		return false, "" // unchanged leaf
	}
	aSeq, _ := num(rap["state_seq"])
	bSeq, _ := num(rbp["state_seq"])
	if bSeq <= aSeq {
		return true, "" // (3b)
	}
	if bSeq == aSeq+1 && str(rbp["prev_record_id"]) != contentAddr(recA) {
		return true, "" // (3c)
	}
	if !fc.structurallyBound(rbp, key) {
		return true, "" // (3d) structural
	}
	if !sigAllowed {
		return false, ""
	}
	return fc.sigFraud(recB, rbp, lo, hIntro, hIntro) // (3d) signature
}

// mode4: invalid_checkpoint_chain.
func (fc *fraudCtx) mode4() (bool, string) {
	f := fc.f
	n := fc.main
	bc, _ := num(n.P["batch_count"])
	cum, _ := num(n.P["cumulative_entries_count"])
	if n.Seq == 1 {
		if str(n.P["checkpoints_root"]) != hx(merkle.CkptEmptyRoot()) || cum != bc || n.PredRootMismatch {
			return true, ""
		}
		if pd := str(n.P["predecessor_terminal_denials_root"]); pd != "" && str(n.P["denials_root"]) != pd {
			return true, ""
		}
		return false, ""
	}
	if f["cp_prev"] == nil {
		return false, frame()
	}
	prev, code := fc.other(f["cp_prev"], str(f["cp_prev_txid"]))
	if code != "" {
		return false, code
	}
	if prev.LogID != fc.logID || prev.Seq != n.Seq-1 || prev.ObjectID != str(n.P["prev_checkpoint_id"]) ||
		!opOf(n.P["prev_log_outpoint"]).eq(outpoint{Txid: prev.Txid, Vout: 1, OK: true}) {
		return false, frame()
	}
	var peaks [][]byte
	for _, pk := range arr(f["peaks"]) {
		b, err := merkle.DecodeHex32(str(pk))
		if err != nil {
			return false, frame()
		}
		peaks = append(peaks, b)
	}
	size := uint64(n.Seq - 2)
	if len(peaks) != bits.OnesCount64(size) || hx(merkle.RootFromPeaks(peaks)) != str(prev.P["checkpoints_root"]) {
		return false, frame()
	}
	leaf, err := merkle.CkptLeaf(size, mustHex(prev.ObjectID))
	if err != nil {
		return false, frame()
	}
	_, root, err := merkle.AppendLeaf(peaks, size, leaf)
	if err != nil {
		return false, frame()
	}
	pcum, _ := num(prev.P["cumulative_entries_count"])
	if hx(root) != str(n.P["checkpoints_root"]) || cum != pcum+bc {
		return true, ""
	}
	return false, ""
}

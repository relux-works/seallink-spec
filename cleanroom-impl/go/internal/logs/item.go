package logs

import (
	"seallink-cleanroom/internal/authz"
	"seallink-cleanroom/internal/merkle"
	"seallink-cleanroom/internal/wire"
)

// ItemOpts configures verification of one log_tracked item against a presented log_ctx.
type ItemOpts struct {
	Role               string // log role: cred | notary | release
	EntryKind          byte   // batch entry kind (0x01 issue)
	ExpectedLogID      string
	Heartbeat          int64
	HasHeartbeat       bool
	AllowReinstatement bool
}

// ItemResult reports the authenticated inclusion of a log_tracked item.
type ItemResult struct {
	Head      *CP
	Inclusion *CP
	HAnchor   int64 // h_cp (confirming checkpoint height)
}

// DenialResult is the outcome of one SMT denial-key evaluation.
type DenialResult struct {
	State   string // absent | revoked | reinstated
	Record  map[string]any
	Code    string
	Allowed bool
}

// VerifyLogItem verifies inclusion of item (issue entry 0x01 || content_addr(item)) in a
// role-scoped 0x14 log: closure, head checkpoint (freshness, journal rules, handover chain),
// expected_log_id, inclusion checkpoint & checkpoints_proof, batch proof, heartbeat.
func (x *Ctx) VerifyLogItem(item map[string]any, itemLogID string, lc map[string]any, o ItemOpts) (*ItemResult, string) {
	if x.logClosed(itemLogID) {
		return nil, cCompromised
	}
	if lc == nil {
		return nil, frame()
	}
	cpEnv := mp(lc["checkpoint"])
	cpTxid := str(lc["checkpoint_txid"])
	headEnv := mp(lc["head_checkpoint"])
	headTxid := str(lc["head_checkpoint_txid"])
	if headEnv == nil {
		headEnv, headTxid = cpEnv, cpTxid
	}
	if cpEnv == nil || cpTxid == "" || headTxid == "" {
		return nil, frame()
	}
	ho := CPOpts{IsHead: true, Journal: true}
	if pc, ok := lc["predecessor_chain"]; ok {
		ho.PredChain, _ = pc.([]any)
		ho.HasPredChain = true
		if ho.PredChain == nil {
			return nil, frame()
		}
	}
	head, code := x.VerifyCheckpoint(headEnv, headTxid, ho)
	if code != "" {
		return nil, code
	}
	if head.Role != o.Role {
		return nil, frame()
	}
	for _, l := range head.Lineage {
		if x.logClosed(l) {
			return nil, cCompromised
		}
	}
	if o.ExpectedLogID != "" && !head.inLineage(o.ExpectedLogID) {
		return nil, frame()
	}
	inc, code := x.inclusionCP(head, cpEnv, cpTxid, mp(lc["checkpoints_proof"]))
	if code != "" {
		return nil, code
	}
	if inc.LogID != itemLogID {
		return nil, frame()
	}
	if code := batchIncluded(mp(lc["batch_proof"]), o.EntryKind, contentAddr(item), str(inc.P["batch_root"])); code != "" {
		return nil, code
	}
	if o.HasHeartbeat && !(head.Terminal && !head.Handover) {
		if x.V.TipHeight()-head.Height > o.Heartbeat {
			return nil, cWindow
		}
	}
	return &ItemResult{Head: head, Inclusion: inc, HAnchor: inc.Height}, ""
}

// inclusionCP verifies the checkpoint that batched an item / state record and its membership
// in head.checkpoints_root (RFC 9162 inclusion of C_{seq-1}).
func (x *Ctx) inclusionCP(head *CP, cpEnv map[string]any, cpTxid string, proof map[string]any) (*CP, string) {
	if cpTxid == head.Txid && sameJSON(cpEnv, head.Env) {
		return head, ""
	}
	if cpEnv == nil {
		return nil, frame()
	}
	_, p, code := x.parseCP(cpEnv)
	if code != "" {
		return nil, frame()
	}
	dr := ""
	if pl := str(p["predecessor_log_id"]); pl != "" {
		dr = head.PredRoots[pl]
	}
	inc, code := x.VerifyCheckpoint(cpEnv, cpTxid, CPOpts{SkipPred: true, PredTermDR: dr})
	if code != "" {
		// SPEC-05 §6 item 3: CRED_ISSUER_CLOSED, LOG_COMPROMISED, JOURNAL_LOST and JOURNAL_FENCED
		// propagate unconditionally; every other inclusion failure is CHAIN_FRAME_INVALID.
		switch code {
		case cCompromised, cIssuerClose, "JOURNAL_LOST", "JOURNAL_FENCED":
			return nil, code
		}
		return nil, frame()
	}
	if !head.inLineage(inc.LogID) {
		return nil, frame()
	}
	if inc.LogID != head.LogID {
		// ancestor in an authenticated predecessor log: bounded by that log's terminal height
		if ph, ok := head.PredHeights[inc.LogID]; ok && inc.Height > ph {
			return nil, frame()
		}
		return inc, ""
	}
	if inc.Seq >= head.Seq {
		if inc.Seq == head.Seq && inc.ObjectID == head.ObjectID {
			return inc, ""
		}
		return nil, frame()
	}
	if proof == nil {
		return nil, frame()
	}
	pr, err := merkle.ParseCheckpointsInclusionProof(proof)
	if err != nil || pr.LeafIndex != uint64(inc.Seq-1) || pr.TreeSize != uint64(head.Seq-1) {
		return nil, frame()
	}
	leaf, err := merkle.CkptLeaf(uint64(inc.Seq-1), mustHex(inc.ObjectID))
	if err != nil {
		return nil, frame()
	}
	if _, err := merkle.VerifyCheckpointsInclusion(leaf, pr, mustHex(str(head.P["checkpoints_root"]))); err != nil {
		return nil, frame()
	}
	return inc, ""
}

// batchIncluded verifies a BatchMerkleProof of H_tag("seallink-log-entry/1", kind || ca) under root.
func batchIncluded(bp map[string]any, kind byte, ca, root string) string {
	if bp == nil {
		return frame()
	}
	pr, err := merkle.ParseMerkleProof(bp)
	if err != nil {
		return frame()
	}
	ld, err := merkle.LogEntryDigest(kind, mustHex(ca))
	if err != nil || hx(pr.LeafDigest) != hx(ld) {
		return frame()
	}
	if _, err := merkle.VerifyBatchProof(pr); err != nil {
		return frame()
	}
	if hx(pr.Root) != root {
		return frame()
	}
	return ""
}

// CheckDenial evaluates the canonical SMT denial proof for key against head.denials_root.
// rec is the presented state record (required when included); inc the optional
// StateRecordInclusion.
func (x *Ctx) CheckDenial(head *CP, key string, proof map[string]any, rec map[string]any, inc map[string]any, allowReinstate bool) DenialResult {
	if proof == nil {
		return DenialResult{Code: frame()}
	}
	sp, err := merkle.ParseSmtProof(proof)
	if err != nil || sp.KeyStr != key || hx(sp.Root) != str(head.P["denials_root"]) {
		return DenialResult{Code: frame()}
	}
	if _, err := merkle.VerifySmtProof(sp); err != nil {
		return DenialResult{Code: frame()}
	}
	if sp.State == merkle.SmtAbsent {
		return DenialResult{State: "absent", Allowed: true}
	}
	if rec == nil {
		return DenialResult{Code: frame()}
	}
	r := wire.VerifyObject(rec, &wire.Options{Modules: x.Modules})
	if r.Code != "" {
		return DenialResult{Code: frame()}
	}
	rp := r.Payload
	typ := r.Type
	if typ != "seallink-log-revocation/1" && typ != "seallink-log-reinstatement/1" {
		return DenialResult{Code: frame()}
	}
	if contentAddr(r.Obj) != hx(sp.Value) {
		return DenialResult{Code: frame()}
	}
	if str(rp["denial_key"]) != key || str(rp["role"]) != head.Role || !head.inLineage(str(rp["log_id"])) {
		return DenialResult{Code: frame()}
	}
	if str(rp["network"]) != str(head.P["network"]) || str(rp["genesis"]) != str(head.P["genesis"]) {
		return DenialResult{Code: frame()}
	}
	hi := mp(head.P["issuer"])
	ri := mp(rp["issuer"])
	if !sameIssuer(str(hi["name"]), hi["registration"], str(ri["name"]), ri["registration"]) {
		return DenialResult{Code: frame()}
	}
	// Signature height: h_intro via StateRecordInclusion, else h_head.
	h := head.Height
	if inc != nil {
		hIntro, code := x.stateRecordInclusion(head, r.Obj, typ, inc)
		if code != "" {
			return DenialResult{Code: code}
		}
		h = hIntro
	}
	hh := h
	if _, code := authz.VerifyIssuerRole(x.V, ri, r.Obj, head.Role, &hh, authz.IssuerOpts{MaxHistorySteps: x.MaxHistorySteps,
		Profile: x.Profile, RequireWriter: x.RequireWriter, VerifyEnvelope: true}); code != "" {
		return DenialResult{Code: code}
	}
	if typ == "seallink-log-revocation/1" {
		return DenialResult{State: "revoked", Record: r.Obj, Code: cRevoked}
	}
	if !allowReinstate {
		return DenialResult{State: "reinstated", Record: r.Obj, Code: cRevoked}
	}
	return DenialResult{State: "reinstated", Record: r.Obj, Allowed: true}
}

// stateRecordInclusion verifies a StateRecordInclusion and returns h_intro.
func (x *Ctx) stateRecordInclusion(head *CP, rec map[string]any, typ string, inc map[string]any) (int64, string) {
	if len(inc) < 3 || mp(inc["checkpoint"]) == nil || str(inc["checkpoint_txid"]) == "" || mp(inc["batch_proof"]) == nil {
		return 0, frame()
	}
	for k := range inc {
		switch k {
		case "checkpoint", "checkpoint_txid", "batch_proof", "checkpoints_proof":
		default:
			return 0, frame()
		}
	}
	cp, code := x.inclusionCP(head, mp(inc["checkpoint"]), str(inc["checkpoint_txid"]), mp(inc["checkpoints_proof"]))
	if code != "" {
		return 0, code
	}
	kind := merkle.LogEntryRevocation
	if typ == "seallink-log-reinstatement/1" {
		kind = merkle.LogEntryReinstatement
	}
	if c := batchIncluded(mp(inc["batch_proof"]), kind, contentAddr(rec), str(cp.P["batch_root"])); c != "" {
		return 0, c
	}
	if cp.Height > head.Height {
		return 0, frame()
	}
	return cp.Height, ""
}

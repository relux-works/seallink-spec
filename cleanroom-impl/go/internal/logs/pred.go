package logs

import (
	"regexp"

	"seallink-cleanroom/internal/chain"
	"seallink-cleanroom/internal/journal"
)

// MaxPredHops bounds the handover chain (predecessor_chain maxItems 64).
const MaxPredHops = 64

type predNode struct {
	LogID, Pred, DR    string
	Terminal, Handover bool
	HandoverOp         outpoint
	HandoverKnown      bool
	IssuerName         string
	IssuerReg          any
	Env                any
	Txid               string
	FromJournal        bool
	Height             int64
}

var hex64 = regexp.MustCompile(`^[0-9a-f]{64}$`)

// presentedPreds merges predecessor_terminal_checkpoint (single O(1) hop) and predecessor_chain.
func presentedPreds(o CPOpts) []any {
	var out []any
	if o.PredTerminal != nil {
		out = append(out, o.PredTerminal)
	}
	return append(out, o.PredChain...)
}

// resolvePred authenticates the handover chain of cp iteratively (zero recursion, <= 64 hops,
// shared 0x14 step budget), returning the authenticated predecessor terminal denials_root bound
// into cp.log_id and the predecessor lineage (nearest first).
func (x *Ctx) resolvePred(cp *CP, o CPOpts) (string, []string, string) {
	presented := presentedPreds(o)
	need := str(cp.P["predecessor_log_id"])
	if need == "" {
		if len(presented) > 0 || (o.HasPredChain && o.PredChain != nil) {
			return "", nil, frame()
		}
		return "", nil, ""
	}
	var nodes []predNode
	seen := map[string]bool{cp.LogID: true}
	idx := 0
	childName, childReg := issuerName(cp.P), mp(cp.P["issuer"])["registration"]
	childGSO := opOf(cp.P["genesis_seal_outpoint"])
	for need != "" {
		if len(nodes) >= MaxPredHops {
			return "", nil, frame()
		}
		if seen[need] {
			return "", nil, frame()
		}
		seen[need] = true
		if x.logClosed(need) {
			return "", nil, cCompromised
		}
		var n predNode
		if idx < len(presented) {
			pm := mp(presented[idx])
			idx++
			if pm == nil || len(pm) != 2 || mp(pm["checkpoint"]) == nil || !hex64.MatchString(str(pm["checkpoint_txid"])) {
				return "", nil, frame()
			}
			_, p, code := x.parseCP(pm["checkpoint"])
			if code != "" {
				return "", nil, frame()
			}
			n = predNode{LogID: str(p["log_id"]), Pred: str(p["predecessor_log_id"]), DR: str(p["denials_root"]),
				IssuerName: issuerName(p), IssuerReg: mp(p["issuer"])["registration"], Env: pm["checkpoint"], Txid: str(pm["checkpoint_txid"])}
			n.Terminal, _ = p["terminal"].(bool)
			n.Handover = n.Terminal && p["handover_next_policy"] != nil
			if n.Handover {
				n.HandoverOp, n.HandoverKnown = outpoint{Txid: n.Txid, Vout: 1, OK: true}, true
			}
		} else if x.J != nil && x.J.LogHeads[need] != nil {
			jh := x.J.LogHeads[need]
			n = predNode{LogID: str(jh["log_id"]), Pred: str(jh["predecessor_log_id"]), DR: str(jh["denials_root"]),
				IssuerName: str(jh["issuer_name"]), IssuerReg: jh["issuer_registration"], FromJournal: true}
			if n.LogID == "" {
				n.LogID = need
			}
			n.Terminal, _ = jh["terminal"].(bool)
			if ho := opOf(jh["handover_next_outpoint"]); ho.OK {
				n.HandoverOp, n.HandoverKnown, n.Handover = ho, true, true
			}
			n.Height, _ = num(jh["confirmed_height"])
		} else {
			return "", nil, frame()
		}
		if n.LogID != need || !n.Terminal {
			return "", nil, frame()
		}
		if n.IssuerName != "" && !sameIssuer(childName, childReg, n.IssuerName, n.IssuerReg) {
			return "", nil, frame()
		}
		if !n.FromJournal && !n.Handover {
			return "", nil, frame()
		}
		if n.HandoverKnown && childGSO.OK && !n.HandoverOp.eq(childGSO) {
			return "", nil, frame()
		}
		nodes = append(nodes, n)
		need = n.Pred
		childName, childReg = n.IssuerName, n.IssuerReg
		if n.FromJournal {
			childGSO = outpoint{}
		} else {
			childGSO = opOf(mp(mp(n.Env)["payload"])["genesis_seal_outpoint"])
		}
	}
	if idx < len(presented) {
		return "", nil, frame()
	}
	// Bottom-up authentication of every presented terminal predecessor checkpoint.
	for i := len(nodes) - 1; i >= 0; i-- {
		n := nodes[i]
		cp.PredRoots[n.LogID] = n.DR
		if n.FromJournal {
			cp.PredHeights[n.LogID] = n.Height
			continue
		}
		dr := ""
		if i+1 < len(nodes) {
			dr = nodes[i+1].DR
		}
		pcp, code := x.VerifyCheckpoint(n.Env, n.Txid, CPOpts{SkipPred: true, PredTermDR: dr})
		if code == cCompromised {
			return "", nil, code
		}
		if code != "" {
			return "", nil, frame()
		}
		cp.PredHeights[n.LogID] = pcp.Height
		cp.PredSeq[n.LogID] = pcp.Seq
		cp.PredObj[n.LogID] = pcp.ObjectID
	}
	var lineage []string
	for _, n := range nodes {
		lineage = append(lineage, n.LogID)
	}
	return nodes[0].DR, lineage, ""
}

// orphaned reports that a persisted head's anchor is no longer on the active chain.
func (x *Ctx) orphaned(ex map[string]any) bool {
	txid := str(ex["checkpoint_txid"])
	h, ok := x.confirmedTx(txid)
	if !ok {
		return true
	}
	if eh, ok := num(ex["confirmed_height"]); ok && eh != h {
		return true
	}
	if bh := str(ex["block_hash"]); bh != "" && chain.S(x.V.Tx(txid), "block_hash") != bh {
		return true
	}
	return false
}

// closeLog durably records LOG_COMPROMISED for log_id.
func (x *Ctx) closeLog(logID, role string) string {
	if x.J == nil {
		return ""
	}
	subj := map[string]any{"subject_kind": "log", "log_id": logID, "role": role}
	return x.J.AddClosure(subj, cCompromised, x.V.Now(), map[string]any{"observed_height": jnum(x.V.TipHeight())})
}

// applyJournal enforces the persisted log-head rules and persists the verified head.
func (x *Ctx) applyJournal(cp *CP, ex map[string]any) string {
	if ex != nil {
		// The issuer (name, registration) of the same log is already bound by the recomputed
		// log_id; ex_head.issuer_* is not re-compared here (SPEC-GAP L-03).
		ms, _ := num(ex["max_seq"])
		switch {
		case cp.Seq < ms:
			return frame()
		case cp.Seq == ms:
			if cp.StateID != str(ex["checkpoint_state_id"]) {
				if c := x.closeLog(cp.LogID, cp.Role); c != "" {
					return c
				}
				return cCompromised
			}
			if cp.Txid == str(ex["checkpoint_txid"]) || !x.orphaned(ex) {
				return ""
			}
			return x.persistHead(cp)
		default:
			if t, _ := ex["terminal"].(bool); t {
				return frame()
			}
			if cp.Seq == ms+1 {
				if str(cp.P["prev_checkpoint_id"]) != str(ex["checkpoint_object_id"]) {
					return frame()
				}
				if no := opOf(ex["next_log_outpoint"]); no.OK && !opOf(cp.P["prev_log_outpoint"]).eq(no) {
					return frame()
				}
			}
			return x.persistHead(cp)
		}
	}
	return x.persistHead(cp)
}

// HeadBody builds the log-head journal body of a verified checkpoint.
func HeadBody(cp *CP) map[string]any {
	p := cp.P
	iss := mp(p["issuer"])
	b := map[string]any{
		"log_id": cp.LogID, "role": cp.Role, "issuer_name": str(iss["name"]), "issuer_registration": iss["registration"],
		"max_seq": jnum(cp.Seq), "checkpoint_id": cp.ContentAddr, "checkpoint_object_id": cp.ObjectID,
		"checkpoint_state_id": cp.StateID, "checkpoint_txid": cp.Txid, "block_hash": cp.BlockHash,
		"confirmed_height": jnum(cp.Height), "denials_root": p["denials_root"], "checkpoints_root": p["checkpoints_root"],
		"terminal": cp.Terminal,
	}
	if pl := str(p["predecessor_log_id"]); pl != "" {
		b["predecessor_log_id"] = pl
	}
	if !cp.Terminal {
		b["next_log_outpoint"] = outpoint{Txid: cp.Txid, Vout: 1, OK: true}.json()
		b["next_log_policy"] = p["next_log_policy"]
	} else if cp.Handover {
		b["handover_next_outpoint"] = outpoint{Txid: cp.Txid, Vout: 1, OK: true}.json()
		b["handover_next_policy"] = p["handover_next_policy"]
	}
	return b
}

func (x *Ctx) persistHead(cp *CP) string {
	if !hex64.MatchString(cp.BlockHash) {
		return cUnhealthy
	}
	if x.V.Depth(cp.Height) < x.EffDepth() {
		return cDepth
	}
	_, code := x.J.Append("log-head", HeadBody(cp))
	return code
}

// ReplayCheck re-derives the journal from its persisted entries (restart) and verifies
// the replayed log-heads equal the live ones.
func ReplayCheck(j *journal.Journal) bool {
	if j == nil {
		return true
	}
	var ents []any
	for _, e := range j.Entries {
		ents = append(ents, e)
	}
	pos := j.Pos
	r, code := journal.ReplayPersisted(j.ID, ents, true, &pos, j.Witness.Commitment, true)
	if code != "" {
		return false
	}
	for k, v := range j.LogHeads {
		if !sameJSON(r.LogHeads[k], v) {
			// heads seeded from a non-entry dict are not replayable; only check entry-derived ones
			found := false
			for _, e := range j.Entries {
				if str(mp(e)["kind"]) == "log-head" && str(mp(mp(e)["body"])["log_id"]) == k {
					found = true
				}
			}
			if found {
				return false
			}
		}
	}
	return true
}

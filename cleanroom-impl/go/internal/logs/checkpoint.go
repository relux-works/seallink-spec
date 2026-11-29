package logs

import (
	"bytes"
	"encoding/hex"

	"seallink-cleanroom/internal/authz"
	"seallink-cleanroom/internal/chain"
	"seallink-cleanroom/internal/ledger"
	"seallink-cleanroom/internal/merkle"
	"seallink-cleanroom/internal/wire"
)

// CPOpts configures one checkpoint verification.
type CPOpts struct {
	IsHead      bool
	Prev        map[string]any // optional cp_{seq-1} envelope
	PrevTxid    string
	GenesisSeal map[string]any // optional {txid, vout, script_policy}
	// Predecessor handover inputs (ignored when SkipPred).
	PredChain    []any          // predecessor_chain (nearest predecessor first)
	PredTerminal map[string]any // predecessor_terminal_checkpoint (O(1) single hop)
	HasPredChain bool
	// SkipPred: the caller authenticates the handover chain and supplies PredTermDR.
	SkipPred   bool
	PredTermDR string
	// Journal: apply persisted log-head rules (stale / equivocation / RBF) and persist the head.
	Journal bool
	// Lenient: authenticate anchor, signature, layout, walk and log_id only, without enforcing
	// the content invariants a Mode 4 fraud proof demonstrates (seq 1 empty checkpoints_root,
	// cumulative counts, predecessor terminal denials root).
	Lenient bool
}

// CP is a verified checkpoint.
type CP struct {
	Env         map[string]any
	P           map[string]any
	Txid        string
	Height      int64
	Seq         int64
	LogID       string
	Role        string
	ObjectID    string
	ContentAddr string
	StateID     string
	Terminal    bool
	Handover    bool
	BlockHash   string
	Lineage     []string          // log_id followed by authenticated predecessor log ids
	PredRoots   map[string]string // predecessor log_id -> terminal denials_root
	PredHeights map[string]int64  // predecessor log_id -> terminal checkpoint height
	PredSeq     map[string]int64  // predecessor log_id -> terminal seq (presented only)
	PredObj     map[string]string // predecessor log_id -> terminal object_id (presented only)
	// PredRootMismatch: seq 1 handover whose predecessor_terminal_denials_root differs from the
	// authenticated predecessor terminal denials_root (recorded in Lenient mode only).
	PredRootMismatch bool
}

func (c *CP) inLineage(logID string) bool {
	for _, l := range c.Lineage {
		if l == logID {
			return true
		}
	}
	return false
}

// parseCP runs the SPEC-01 §7 wire pipeline over a checkpoint envelope.
func (x *Ctx) parseCP(v any) (map[string]any, map[string]any, string) {
	r := wire.VerifyObject(v, &wire.Options{Modules: x.Modules, ExpectedType: "seallink-log-checkpoint/1"})
	if r.Code != "" {
		return nil, nil, r.Code
	}
	return r.Obj, r.Payload, ""
}

// computeLogID recomputes log_id from a checkpoint (or fraud proof) payload.
func computeLogID(p map[string]any, predTermDR string) (string, bool) {
	iss := mp(p["issuer"])
	gso, err1 := merkle.ParseOutpoint(mp(p["genesis_seal_outpoint"]))
	reg, err2 := merkle.ParseOutpoint(mp(iss["registration"]))
	if err1 != nil || err2 != nil {
		return "", false
	}
	in := merkle.LogIDInput{Genesis: str(p["genesis"]), GenesisSealOutpoint: gso, IssuerName: str(iss["name"]),
		IssuerRegistration: reg, Network: str(p["network"]), Role: str(p["role"])}
	if pl := str(p["predecessor_log_id"]); pl != "" {
		in.PredecessorLogID = pl
		in.PredecessorTerminalDenialsRoot = predTermDR
	}
	id, err := merkle.ComputeLogID(in)
	if err != nil {
		return "", false
	}
	return hx(id), true
}

// chainMatch checks payload network/genesis against the snapshot and verifier pins.
func (x *Ctx) chainMatch(p map[string]any) string {
	if x.V == nil {
		return cUnhealthy
	}
	if c := x.V.CheckChainID(x.PinNet, x.PinGenesis); c != "" {
		return c
	}
	if str(p["network"]) != x.V.Network() || str(p["genesis"]) != x.V.Genesis() {
		return cMismatch
	}
	return ""
}

// checkLayout enforces the canonical 0x14 output layout (SPEC-05 §6 item 2).
func (x *Ctx) checkLayout(tx map[string]any, p map[string]any, ca string) string {
	lay, conflict := txLayout(tx)
	if conflict {
		return frame()
	}
	o0, ok := lay[0]
	if !ok || !ledger.IsSLNK(o0.Script) {
		return frame()
	}
	f, err := ledger.DecodeOpReturn(o0.Script)
	if err != nil || f == nil || f.Action != ledger.ActionLogCheckpoint || hx(f.Commitment) != ca {
		return frame()
	}
	if o0.HasVal && o0.Value != 0 {
		return frame()
	}
	// no other 0x14 frame anywhere
	for vo, o := range lay {
		if vo != 0 && ledger.IsOpReturn(o.Script) && ledger.IsSLNK(o.Script) {
			if g, err := ledger.DecodeOpReturn(o.Script); err != nil || (g != nil && g.Action == ledger.ActionLogCheckpoint) {
				return frame()
			}
		}
	}
	terminal, _ := p["terminal"].(bool)
	o1, has1 := lay[1]
	switch {
	case !terminal:
		spk, _, err := ledger.CompilePolicy(mp(p["next_log_policy"]))
		if err != nil || !has1 || ledger.IsP2A(o1.Script) || !bytes.Equal(o1.Script, spk) {
			return frame()
		}
	case p["handover_next_policy"] != nil:
		spk, _, err := ledger.CompilePolicy(mp(p["handover_next_policy"]))
		if err != nil || !has1 || ledger.IsP2A(o1.Script) || !bytes.Equal(o1.Script, spk) {
			return frame()
		}
	default: // permanent EOL
		for vo := range lay {
			if vo >= 3 {
				return frame()
			}
		}
		if has1 {
			if !ledger.IsP2A(o1.Script) {
				return frame()
			}
		} else if _, has2 := lay[2]; has2 {
			return frame()
		}
	}
	return ""
}

// walk authenticates prev_log_outpoint backwards to genesis_seal_outpoint (or to the
// persisted ex_head continuation `stop`) via confirmed 0x14 transactions spending vout 1.
func (x *Ctx) walk(p map[string]any, stop outpoint, stopSeq int64) string {
	seq, _ := num(p["seq"])
	gso := opOf(p["genesis_seal_outpoint"])
	op := opOf(p["prev_log_outpoint"])
	if !gso.OK || !op.OK {
		return frame()
	}
	hops := int64(0)
	for {
		if op.eq(gso) {
			if hops != seq-1 {
				return frame()
			}
			return ""
		}
		if stop.OK && op.eq(stop) {
			if hops != seq-stopSeq-1 {
				return frame()
			}
			return ""
		}
		x.Steps++
		if x.MaxSteps > 0 && x.Steps > x.MaxSteps {
			return frame()
		}
		hops++
		if hops > seq {
			return frame()
		}
		if op.Vout != 1 {
			return frame()
		}
		tx := x.V.Tx(op.Txid)
		if tx == nil {
			return frame()
		}
		if _, ok := x.confirmedTx(op.Txid); !ok {
			return frame()
		}
		if !is0x14Tx(tx) {
			return frame()
		}
		lay, _ := txLayout(tx)
		if o1, ok := lay[1]; !ok || ledger.IsP2A(o1.Script) {
			return frame()
		}
		next := outpoint{}
		for _, in := range chain.A(tx, "inputs") {
			im := mp(in)
			pv, _ := chain.I(im, "prev_vout")
			cand := outpoint{Txid: chain.S(im, "prev_txid"), Vout: pv, OK: true}
			if cand.eq(gso) || (stop.OK && cand.eq(stop)) {
				next = cand
				break
			}
			if pv == 1 {
				if ptx := x.V.Tx(cand.Txid); ptx != nil && is0x14Tx(ptx) {
					next = cand
				}
			}
		}
		if !next.OK {
			return frame()
		}
		op = next
	}
}

// spentByOther reports that op's snapshot spent_by_txid hint names a tx other than txid.
func (x *Ctx) spentByOther(op outpoint, txid string) bool {
	o := x.V.Output(op.Txid, op.Vout)
	if sb := chain.S(o, "spent_by_txid"); sb != "" && sb != txid {
		return true
	}
	return false
}

// headFresh implements head freshness with maturing-successor grace.
func (x *Ctx) headFresh(cp *CP) string {
	if cp.Terminal && !cp.Handover {
		return ""
	}
	sp, spent := x.V.SpendOf(cp.Txid, 1)
	if !spent {
		return ""
	}
	if !sp.Known || sp.Tx == nil {
		return frame()
	}
	if !is0x14Tx(sp.Tx) {
		return frame()
	}
	if h, ok := x.confirmedTx(sp.Txid); ok {
		if x.V.Depth(h) >= x.EffDepth() {
			return frame()
		}
		return ""
	}
	if inMempool(sp.Tx) {
		return ""
	}
	return frame()
}

// VerifyCheckpoint verifies one seallink-log-checkpoint/1 anchored by txid.
func (x *Ctx) VerifyCheckpoint(env any, txid string, o CPOpts) (*CP, string) {
	obj, p, code := x.parseCP(env)
	if code != "" {
		return nil, code
	}
	if c := x.chainMatch(p); c != "" {
		return nil, c
	}
	cp := &CP{Env: obj, P: p, Txid: txid, LogID: str(p["log_id"]), Role: str(p["role"]),
		ObjectID: objectID(obj), ContentAddr: contentAddr(obj), StateID: stateID(p), PredRoots: map[string]string{}, PredHeights: map[string]int64{},
		PredSeq: map[string]int64{}, PredObj: map[string]string{}}
	cp.Seq, _ = num(p["seq"])
	cp.Terminal, _ = p["terminal"].(bool)
	cp.Handover = cp.Terminal && p["handover_next_policy"] != nil
	cp.Lineage = []string{cp.LogID}

	// Predecessor handover chain & log_id binding (checked BEFORE any journal write).
	predTermDR := o.PredTermDR
	if !o.SkipPred {
		dr, lineage, code := x.resolvePred(cp, o)
		if code != "" {
			return cp, code
		}
		predTermDR = dr
		cp.Lineage = append(cp.Lineage, lineage...)
	}
	if str(p["predecessor_log_id"]) != "" && cp.Seq == 1 {
		if str(p["predecessor_terminal_denials_root"]) != predTermDR && predTermDR != "" {
			if !o.Lenient {
				return cp, frame()
			}
			cp.PredRootMismatch = true
		}
		predTermDR = str(p["predecessor_terminal_denials_root"])
	}
	if id, ok := computeLogID(p, predTermDR); !ok || id != cp.LogID {
		return cp, frame()
	}
	if o.Journal && x.logClosed(cp.LogID) {
		return cp, cCompromised
	}

	// Anchor & depth.
	h, code := x.AnchorFrame(txid, ledger.ActionLogCheckpoint, cp.ContentAddr)
	if code != "" {
		return cp, code
	}
	cp.Height = h
	tx := x.V.Tx(txid)
	cp.BlockHash = chain.S(tx, "block_hash")
	if x.V.Depth(h) < x.EffDepth() {
		return cp, cDepth
	}
	if c := x.checkLayout(tx, p, cp.ContentAddr); c != "" {
		return cp, c
	}

	// Issuer link.<role> at h_cp.
	if c := x.issuerAt(p, obj, cp.Role, h); c != "" {
		return cp, c
	}

	// Payload invariants.
	bc, _ := num(p["batch_count"])
	cum, _ := num(p["cumulative_entries_count"])
	if bc == 0 && str(p["batch_root"]) != hx(merkle.BatchEmptyRoot()) {
		return cp, frame()
	}
	gso := opOf(p["genesis_seal_outpoint"])
	prevOp := opOf(p["prev_log_outpoint"])
	if cp.Seq == 1 {
		if !prevOp.eq(gso) {
			return cp, frame()
		}
		if !o.Lenient {
			if str(p["checkpoints_root"]) != hx(merkle.CkptEmptyRoot()) || cum != bc {
				return cp, frame()
			}
			if pd := str(p["predecessor_terminal_denials_root"]); pd != "" && str(p["denials_root"]) != pd {
				return cp, frame()
			}
		}
	} else if cum < bc && !o.Lenient {
		return cp, frame()
	}
	if o.GenesisSeal != nil {
		gs := opOf(o.GenesisSeal)
		if !gs.eq(gso) {
			return cp, frame()
		}
		spk, _, err := ledger.CompilePolicy(mp(o.GenesisSeal["script_policy"]))
		got, ok := x.V.OutputScript(gs.Txid, gs.Vout)
		if err != nil || !ok || !bytes.Equal(spk, got) {
			return cp, frame()
		}
		if _, ok := x.confirmedTx(gs.Txid); !ok {
			return cp, frame()
		}
	}

	// cp tx spends prev_log_outpoint (and no conflicting spender is observed).
	if !spendsOutpoint(tx, prevOp) || x.spentByOther(prevOp, txid) {
		return cp, frame()
	}

	// Journal ex_head (for walk termination).
	var ex map[string]any
	if o.Journal && x.J != nil {
		ex = x.J.LogHeads[cp.LogID]
	}
	stop, stopSeq := outpoint{}, int64(0)
	if ex != nil {
		ms, _ := num(ex["max_seq"])
		if t, _ := ex["terminal"].(bool); !t && cp.Seq > ms {
			stop, stopSeq = opOf(ex["next_log_outpoint"]), ms
		}
	}
	if cp.Seq >= 2 {
		if c := x.walk(p, stop, stopSeq); c != "" {
			return cp, c
		}
	}

	// Optional explicit predecessor checkpoint cp_{seq-1}.
	if o.Prev != nil {
		if c := x.checkPrev(cp, o.Prev, o.PrevTxid); c != "" {
			return cp, c
		}
	}

	if o.IsHead {
		if c := x.headFresh(cp); c != "" {
			return cp, c
		}
	}
	if o.Journal && x.J != nil {
		if c := x.applyJournal(cp, ex); c != "" {
			return cp, c
		}
	}
	return cp, ""
}

// issuerAt verifies the envelope under issuer link.<role> at height h (with 0x0b cutoff).
func (x *Ctx) issuerAt(p map[string]any, env map[string]any, role string, h int64) string {
	pin := mp(p["issuer"])
	if pin == nil {
		pin = mp(p["notary"])
	}
	hh := h
	_, code := authz.VerifyIssuerRole(x.V, pin, env, role, &hh, authz.IssuerOpts{MaxHistorySteps: x.MaxHistorySteps,
		Profile: x.Profile, RequireWriter: x.RequireWriter, VerifyEnvelope: true})
	return code
}

// checkPrev verifies an explicitly supplied cp_{seq-1}.
func (x *Ctx) checkPrev(cp *CP, prevEnv map[string]any, prevTxid string) string {
	sub := *x
	prev, code := x.VerifyCheckpoint(prevEnv, prevTxid, CPOpts{SkipPred: true, PredTermDR: x.predRootFor(cp)})
	_ = sub
	if code != "" {
		return frame()
	}
	if prev.LogID != cp.LogID || prev.Seq != cp.Seq-1 || prev.Terminal {
		return frame()
	}
	if str(cp.P["prev_checkpoint_id"]) != prev.ObjectID {
		return frame()
	}
	if !opOf(cp.P["prev_log_outpoint"]).eq(outpoint{Txid: prevTxid, Vout: 1, OK: true}) {
		return frame()
	}
	bc, _ := num(cp.P["batch_count"])
	cum, _ := num(cp.P["cumulative_entries_count"])
	pcum, _ := num(prev.P["cumulative_entries_count"])
	if cum != pcum+bc {
		return frame()
	}
	if cp.Seq == 2 {
		leaf, err := merkle.CkptLeaf(0, mustHex(prev.ObjectID))
		if err != nil || str(cp.P["checkpoints_root"]) != hx(merkle.MTH([][]byte{leaf})) {
			return frame()
		}
	}
	return ""
}

// predRootFor returns the predecessor terminal denials root bound into cp.log_id.
func (x *Ctx) predRootFor(cp *CP) string {
	pl := str(cp.P["predecessor_log_id"])
	if pl == "" {
		return ""
	}
	if r, ok := cp.PredRoots[pl]; ok {
		return r
	}
	return str(cp.P["predecessor_terminal_denials_root"])
}

func mustHex(s string) []byte { b, _ := hex.DecodeString(s); return b }

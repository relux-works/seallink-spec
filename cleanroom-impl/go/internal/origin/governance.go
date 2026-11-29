package origin

import (
	"encoding/hex"
	"sort"

	"seallink-cleanroom/internal/chain"
	"seallink-cleanroom/internal/ledger"
	"seallink-cleanroom/internal/names"
)

// pending is one open binding transition (SPEC-04 §6 recovery / §6.1 voluntary rebind).
type pending struct {
	kind    string // rec | rb | unk | stalled
	cand    map[string]any
	from    map[string]any // binding being superseded
	start   int64          // h_rec / h_13
	d       int64          // delay window length
	commit  string         // id(cand) or raw frame commitment
	nrv     int64          // continuation vout of the recovery seal
	txid    string         // recovery spend txid
	cancelH int64          // earliest valid 0x10 cancel height in [start, start+d), -1 if none
}

func (p *pending) deadline() int64 { return p.start + p.d }

// hist returns the confirmed updates of binding b usable at heights < bound (first_error_height).
type bhist struct {
	ups       []*names.Update
	feh       int64
	hasFeh    bool
	truncated bool
	ok        bool
}

func (c *Ctx) hist(b map[string]any) bhist {
	all, feh, hasFeh, tr, ok := names.History(c.V, chain.S(b, "name"), chain.Mp(b, "registration"))
	return bhist{all, feh, hasFeh, tr, ok}
}

// knownThrough reports whether b's history is available for height h.
func (h bhist) knownThrough(x int64) bool {
	if !h.ok {
		return false
	}
	if h.hasFeh {
		return x < h.feh
	}
	return !h.truncated
}

// cancelHeight returns the earliest owner-authored 0x10 on binding b committing commit at a
// height in [lo, hi) and <= EvalH that is not locked out; -1 if none.
func (c *Ctx) cancelHeight(b map[string]any, commit string, lo, hi int64) int64 {
	if b == nil {
		return -1
	}
	h := c.hist(b)
	best := int64(-1)
	for _, u := range h.ups {
		if !u.Confirmed || !u.Authored || u.Height < lo || u.Height >= hi || u.Height > c.EvalH {
			continue
		}
		if h.hasFeh && u.Height >= h.feh {
			continue
		}
		for _, f := range u.Frames {
			if f.Err != "" || f.F == nil || f.F.Action != 0x10 || hex.EncodeToString(f.F.Commitment) != commit {
				continue
			}
			if c.lockedOut(u) {
				continue
			}
			if best < 0 || u.Height < best {
				best = u.Height
			}
		}
	}
	return best
}

func minPos(a, b int64) int64 {
	if a < 0 {
		return b
	}
	if b < 0 || a < b {
		return a
	}
	return b
}

// emancipatedBy reports State-4 emancipation completed at or before height h on any binding
// the origin has held.
func (c *Ctx) emancipatedBy(h int64) bool {
	for _, b := range c.held {
		if eh, ok := c.emancipationHeight(b); ok && eh <= h {
			return true
		}
	}
	return false
}

// governance runs the combined recovery-seal / voluntary-rebind automaton in ascending event
// height order with the SL-ORIG-017 per-height subphases 1 -> 2 -> 3 -> 4 -> 4b.
func (c *Ctx) governance() string {
	v := c.V
	nr := chain.Mp(c.P, "name_recovery")
	mode := chain.S(nr, "mode")
	recDelay, _ := chain.I(nr, "delay_blocks")
	var cands []map[string]any
	if rbRaw, has := c.Bundle["recovery_bindings"]; has {
		l, ok := rbRaw.([]any)
		if !ok {
			return "ORIGIN_STATUS_INCOMPLETE"
		}
		for _, x := range l {
			if m, ok := x.(map[string]any); ok {
				cands = append(cands, m)
			}
		}
	}
	recActive := mode == "dual_party_delayed"
	if !recActive && len(cands) > 0 {
		return "RECOVERY_FORBIDDEN"
	}
	want := BothOf2(nr["disposer_pk"], nr["arbiter_pk"])
	wantSpk, _, _ := ledger.CompilePolicy(want)
	var recTxid string
	var recVout int64
	if recActive {
		recTxid, recVout = outpoint(chain.Mp(nr, "recovery_seal"))
		if _, ok := v.Confirmed(recTxid); !ok || v.Output(recTxid, recVout) == nil {
			return "ORIGIN_STATUS_INCOMPLETE"
		}
	}
	maxDelay := c.profile().VoluntaryRebindMaxDelay
	if maxDelay == 0 {
		maxDelay = 35000
	}
	minD := int64(144)
	if mode == "dual_party_delayed" && recDelay > minD {
		minD = recDelay
	}
	budget := c.O.MaxAutomatonSteps
	if budget <= 0 {
		budget = 1024
	}
	cur := c.ActiveBinding
	c.held = []map[string]any{cur}
	var p *pending
	awaiting := false
	actH := int64(-1)
	activatedVia13 := false
	from13 := int64(0)
	steps := map[int64]bool{}
	burn := func() {
		c.RecoveryBurned = true
		c.RecoveryOutcome = "burned"
		recActive = false
	}
	setCur := func(b map[string]any) {
		c.superseded = append(c.superseded, idOf(cur))
		cur = b
		c.held = append(c.held, b)
		c.ActiveBinding = b
		c.ActiveBindingID = idOf(b)
	}
	// next owner-authored 0x13 frame on cur at height >= from13
	next13 := func() (*names.Update, string, int64, string) {
		h := c.hist(cur)
		for _, u := range h.ups {
			if !u.Confirmed || u.Height < from13 || u.Height > c.EvalH || !u.Authored {
				continue
			}
			if !h.knownThrough(u.Height) {
				return nil, "", 0, ""
			}
			if u.FrameErr != "" {
				return u, "", u.Height, "CHAIN_FRAME_INVALID"
			}
			for _, f := range u.Frames {
				if f.F != nil && f.F.Action == 0x13 {
					return u, hex.EncodeToString(f.F.Commitment), u.Height, ""
				}
			}
		}
		return nil, "", -1, ""
	}
	for iter := 0; iter < 4096; iter++ {
		// candidate event heights
		H := int64(-1)
		var sp chain.Spend
		recH := int64(-1)
		if recActive && (p == nil || p.kind != "rec") {
			s, spent := v.SpendOf(recTxid, recVout)
			if spent {
				if !s.Known || s.Tx == nil || !s.Confirmed {
					return "ORIGIN_STATUS_INCOMPLETE"
				}
				if s.Height <= c.EvalH {
					sp, recH = s, s.Height
				}
			}
		}
		H = minPos(H, recH)
		fu, fcommit, fH, fcode := next13()
		if fu == nil && fH == 0 {
			// cur history unavailable at a height we need
			if h := c.hist(cur); h.hasFeh && h.feh <= c.EvalH {
				// only matters while transitions on cur are open or cur stays active
				fH = -1
			}
		}
		if fu != nil {
			H = minPos(H, fH)
		}
		if p != nil {
			if p.kind != "stalled" && p.deadline() <= c.EvalH {
				H = minPos(H, p.deadline())
			}
			if p.cancelH >= 0 {
				H = minPos(H, p.cancelH)
			}
		}
		if awaiting && actH >= 0 {
			H = minPos(H, actH)
		}
		if H < 0 || H > c.EvalH {
			break
		}
		steps[H] = true
		if int64(len(steps)) > budget {
			return "ORIGIN_STATUS_INCOMPLETE"
		}
		// Phase 2: maturity (activation at exactly the deadline handled right after)
		if p != nil && p.kind != "stalled" && p.deadline() == H && (p.cancelH < 0 || p.cancelH >= H) {
			switch p.kind {
			case "rec":
				if p.cand == nil {
					return "ORIGIN_STATUS_INCOMPLETE"
				}
				c.RecoveryOutcome = "promoted"
				c.promotions = append(c.promotions, promotion{binding: p.cand, hRec: p.start, hPromo: H})
				setCur(p.cand)
				recTxid, recVout = p.txid, p.nrv
				awaiting = false
				from13 = H
			case "unk":
				p.kind = "stalled"
				p.cancelH = -1
			case "rb":
				if h1 := c.hist(p.from); !h1.knownThrough(H - 1) {
					return "ORIGIN_STATUS_INCOMPLETE"
				}
				h2 := c.hist(p.cand)
				if !h2.ok || h2.truncated && (!h2.hasFeh || h2.feh <= H) {
					return "ORIGIN_STATUS_INCOMPLETE"
				}
				invalid := false
				for _, u := range h2.ups {
					if !u.Confirmed || u.Height <= p.start || u.Height > H {
						continue
					}
					if !names.SamePolicy(u.OwnerPolicy, p.cand["owner_policy"]) || (linkOriginOf(u.Value) != "" && u.Height < H) {
						invalid = true
					}
				}
				if invalid {
					c.RebindOutcome = "aborted_b2_invalid"
					from13 = p.start + 1
				} else {
					c.RebindOutcome = "promoted"
					setCur(p.cand)
					awaiting = true
					actH = -1
					for _, u := range h2.ups {
						if u.Confirmed && u.Height >= H && u.Height <= c.EvalH && u.Authored && u.SelfUpdate && linkOriginOf(u.Value) == c.OID {
							actH = u.Height
							break
						}
					}
					from13 = H
				}
			}
			if p.kind != "stalled" {
				p = nil
			}
		}
		// Phase 1 (Step 3 activation; also at H == deadline after maturity)
		if awaiting && actH == H {
			awaiting = false
			activatedVia13 = true
			from13 = H
		}
		// Phase 3: cancels on transitions opened before H
		if p != nil && p.start < H && p.cancelH == H && p.kind != "stalled" {
			c.cancelP(p, &recTxid, &recVout, &from13)
			p = nil
		}
		// Phase 4: new 0x0c proposal (strictly before 0x13)
		if recH == H {
			np, code := c.recProposal(sp, cur, p, cands, want, wantSpk, recDelay, awaiting)
			switch {
			case code != "":
				return code
			case np == nil:
				burn()
			default:
				if p != nil && (p.kind == "rb" || p.kind == "unk" || p.kind == "stalled") {
					if p.start == H {
						c.RebindOutcome = "rejected"
					} else {
						c.RebindOutcome = "intercepted_by_0x0c"
					}
				}
				p = np
				if p.cand == nil && p.cancelH < 0 {
					return "ORIGIN_STATUS_INCOMPLETE"
				}
			}
		}
		// Phase 4: new 0x13 proposal
		if fu != nil && fH == H {
			from13 = H + 1
			if fcode != "" {
				return fcode
			}
			guarded := chain.Mp(c.P, "guardian_policy") != nil
			switch {
			case guarded && !c.emancipatedBy(H):
				// inert before State 4
			case awaiting:
				c.RebindOutcome = "rejected"
			case p != nil && (p.kind == "unk" || p.kind == "stalled"):
				p.kind = "stalled"
				p.cancelH = -1
			case p != nil:
				c.RebindOutcome = "rejected"
			default:
				var cand map[string]any
				for _, x := range chain.A(c.Bundle, "voluntary_rebind_bindings") {
					if m, ok := x.(map[string]any); ok && idOf(m) == fcommit {
						cand = m
					}
				}
				if cand == nil {
					if minD > maxDelay {
						c.RebindOutcome = "rejected"
						break
					}
					p = &pending{kind: "unk", from: cur, start: H, d: minD, commit: fcommit}
					p.cancelH = c.cancelHeight(cur, fcommit, H, H+minD)
					break
				}
				ok, incomplete := c.validRebind(cur, cand, rebindFrame{u: fu, commit: fcommit}, H, minD, maxDelay)
				if incomplete {
					return "ORIGIN_STATUS_INCOMPLETE"
				}
				if !ok {
					c.RebindOutcome = "rejected"
					break
				}
				D, _ := chain.I(cand, "delay_blocks")
				cid := idOf(cand)
				p = &pending{kind: "rb", cand: cand, from: cur, start: H, d: D, commit: cid}
				p.cancelH = minPos(c.cancelHeight(cur, cid, H, H+D), c.cancelHeight(cand, cid, H, H+D))
			}
		}
		// Phase 4b: same-block cancels of transitions opened at H
		if p != nil && p.start == H && p.cancelH == H && p.kind != "stalled" {
			c.cancelP(p, &recTxid, &recVout, &from13)
			p = nil
		}
	}
	if p != nil {
		switch p.kind {
		case "rec":
			if p.cand == nil {
				return "ORIGIN_STATUS_INCOMPLETE"
			}
			c.aborted = append(c.aborted, idOf(p.cand))
			c.RecoveryOutcome = "pending"
			return "RECOVERY_FORBIDDEN"
		case "rb":
			c.aborted = append(c.aborted, p.commit)
			return "RECOVERY_FORBIDDEN"
		default:
			return "ORIGIN_STATUS_INCOMPLETE"
		}
	}
	if awaiting {
		return "ORIGIN_BINDING_INVALID"
	}
	if activatedVia13 {
		h2 := c.hist(cur)
		prevH := int64(-1)
		var last *names.Update
		for _, u := range h2.ups {
			if !u.Confirmed || u.Height > c.EvalH {
				continue
			}
			if prevH >= 0 && u.Height >= prevH+c.profile().NameExpiry {
				return "ORIGIN_BINDING_INVALID"
			}
			prevH = u.Height
			last = u
		}
		if last == nil || c.EvalH >= last.Height+c.profile().NameExpiry || !last.WriterVerified {
			return "ORIGIN_BINDING_INVALID"
		}
		c.St.EffectiveOwnerPolicy = last.OwnerPolicy
	}
	if recActive {
		c.RecoverySeal = map[string]any{"txid": recTxid, "vout": recVout}
	}
	return ""
}

func (c *Ctx) cancelP(p *pending, recTxid *string, recVout *int64, from13 *int64) {
	switch p.kind {
	case "rec":
		c.RecoveryOutcome = "cancelled_restored"
		if p.cand != nil {
			c.aborted = append(c.aborted, idOf(p.cand))
		}
		*recTxid, *recVout = p.txid, p.nrv
	default:
		c.RebindOutcome = "cancelled_restored"
		c.aborted = append(c.aborted, p.commit)
		*from13 = p.start + 1
	}
}

// recProposal evaluates a confirmed recovery-seal spend against the active binding. Returns
// (nil, "") when the spend burns recovery.
func (c *Ctx) recProposal(sp chain.Spend, cur map[string]any, p *pending, cands []map[string]any, want map[string]any, wantSpk []byte, delay int64, awaiting bool) (*pending, string) {
	v := c.V
	hRec := sp.Height
	if !witnessW(sp.Tx) {
		// SPEC-GAP: SPEC-04 §6 item 2 says a Profile-W violation refuses CHAIN_TX_CONSTRUCTION;
		// vectors (d14-b10-profile-w-p2wpkh-len2-non-sighash-all-burns-recovery) burn recovery.
		return nil, ""
	}
	f, _ := slnkFrame(sp.Tx)
	if f == nil || f.Action != 0x0c {
		return nil, ""
	}
	commit := hex.EncodeToString(f.Commitment)
	var cand map[string]any
	for _, m := range cands {
		if idOf(m) == commit {
			cand = m
		}
	}
	contVout := int64(-1)
	nOuts := 0
	keys := make([]string, 0)
	for k := range chain.Mp(sp.Tx, "outputs") {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for _, k := range keys {
		om, _ := chain.Mp(sp.Tx, "outputs")[k].(map[string]any)
		if chain.S(om, "script_pubkey_hex") == hex.EncodeToString(wantSpk) {
			nOuts++
			contVout = atoi(k)
		}
	}
	if cand == nil {
		if nOuts != 1 {
			return nil, ""
		}
		np := &pending{kind: "rec", from: cur, start: hRec, d: delay, commit: commit, nrv: contVout, txid: sp.Txid}
		np.cancelH = c.cancelHeight(cur, commit, hRec, hRec+delay)
		return np, ""
	}
	if code := c.wireOK(cand, "seallink-name-binding/1"); code != "" {
		return nil, ""
	}
	ps, _ := chain.I(cur, "seq")
	cs, _ := chain.I(cand, "seq")
	nrv, hasNrv := chain.I(cand, "next_recovery_vout")
	sup := chain.S(cand, "supersedes_binding_id")
	supOK := sup == idOf(cur) && cs == ps+1
	if p != nil && (p.kind == "unk" || p.kind == "stalled") && sup == p.commit && cs == ps+2 {
		supOK = true
	}
	ok := chain.S(cand, "binding_mode") == "recovery" && supOK && chain.S(cand, "origin_id") == c.OID && hasNrv && SamePolicy(cand["next_recovery_policy"], want)
	if ok {
		spk, okk := v.OutputScript(sp.Txid, nrv)
		ok = okk && hex.EncodeToString(spk) == hex.EncodeToString(wantSpk)
	}
	if !ok {
		return nil, ""
	}
	if _, code := c.lineageFirst(cand, -1, hRec, "ORIGIN_STATUS_INCOMPLETE"); code != "" {
		if code == "ORIGIN_BINDING_INVALID" {
			return nil, ""
		}
		return nil, code
	}
	np := &pending{kind: "rec", cand: cand, from: cur, start: hRec, d: delay, commit: idOf(cand), nrv: nrv, txid: sp.Txid}
	np.cancelH = c.cancelHeight(cur, idOf(cand), hRec, hRec+delay)
	return np, ""
}

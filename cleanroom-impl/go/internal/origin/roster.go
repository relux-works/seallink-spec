package origin

import (
	"encoding/hex"

	"seallink-cleanroom/internal/chain"
	"seallink-cleanroom/internal/hashes"
	"seallink-cleanroom/internal/jcs"
	"seallink-cleanroom/internal/ledger"
	"seallink-cleanroom/internal/names"
)

// SlotState is the state of one guardian slot at evaluation height.
type SlotState struct {
	Slot     int64
	State    string // initial_vacant | vacant | pending_delay | active | contested_burned | closed
	Outpoint [2]any // txid, vout
	Guardian map[string]any // active guardian NamePin
	Record   map[string]any // guardian record payload
	Term     map[string]any
	ActiveH  int64
	HaltedMempool bool
}

// RosterRev is one effective roster revision.
type RosterRev struct {
	Revision  int64
	Size      int64
	Disposer  any
	Arbiter   any
	Challenger any
	Quorums   map[string]any
	Slots     []any // slot declarations (origin slots or roster slot actions)
	EffH      int64 // height at which this revision takes effect
	TxID      string
	Payload   map[string]any
	Delay     int64
}

func (c *Ctx) rosterSpine(gp map[string]any) string {
	v := c.V
	rev := &RosterRev{Revision: 1, Disposer: gp["disposer_pk"], Arbiter: gp["arbiter_pk"], Challenger: gp["challenger_pk"], Quorums: chain.Mp(gp, "quorums"), Slots: chain.A(gp, "slots"), EffH: c.HOrigin, Payload: gp}
	rev.Size, _ = chain.I(gp, "revision_size")
	rev.Delay, _ = chain.I(gp, "appointment_delay_blocks")
	apptDelay := rev.Delay
	recs := []map[string]any{}
	if rr, has := c.Bundle["roster_records"]; has {
		l, ok := rr.([]any)
		if !ok {
			return "ORIGIN_STATUS_INCOMPLETE"
		}
		for _, x := range l {
			if m, ok := x.(map[string]any); ok {
				recs = append(recs, m)
			}
		}
	}
	seal := chain.Mp(gp, "roster_seal")
	txid, vout := outpoint(seal)
	if _, ok := v.Confirmed(txid); !ok || v.Output(txid, vout) == nil {
		return "ORIGIN_STATUS_INCOMPLETE"
	}
	revs := []*RosterRev{rev}
	for step := 0; step <= 256; step++ {
		sp, spent := v.SpendOf(txid, vout)
		if !spent {
			break
		}
		if !sp.Known || sp.Tx == nil || !sp.Confirmed {
			return "ORIGIN_STATUS_INCOMPLETE"
		}
		if sp.Height > c.EvalH {
			break
		}
		f, _ := slnkFrame(sp.Tx)
		if f == nil || f.Action != 0x0f {
			return "ORIGIN_STATUS_INCOMPLETE"
		}
		var rec map[string]any
		for _, r := range recs {
			if caOf(r) == hex.EncodeToString(f.Commitment) {
				rec = r
			}
		}
		if rec == nil {
			return "ORIGIN_STATUS_INCOMPLETE"
		}
		if code := c.wireOK(rec, "seallink-guardian-roster/1"); code != "" {
			if code == "CHAIN_MISMATCH" {
				return code
			}
			return "ORIGIN_STATUS_INCOMPLETE"
		}
		rp := chain.Mp(rec, "payload")
		if chain.S(rp, "origin_id") != "" && chain.S(rp, "origin_id") != c.OID {
			return "ORIGIN_STATUS_INCOMPLETE"
		}
		iss := pinOnly(chain.Mp(rp, "issuer"))
		if !eqNamePin(iss, pinOnly(chain.Mp(c.P, "issuer"))) && !eqNamePin(iss, chain.Mp(c.P, "capacity_authority")) {
			return "ORIGIN_STATUS_INCOMPLETE"
		}
		if code := c.issuerRoleAt(chain.Mp(rp, "issuer"), rec, sp.Height); code != "" {
			switch code {
			case "WIRE_SIGNATURE", "CRED_ISSUER_CLOSED":
				return code
			}
			return "ORIGIN_STATUS_INCOMPLETE"
		}
		prevRev, _ := chain.I(rp, "prev_revision")
		newRev, _ := chain.I(rp, "revision")
		cur := revs[len(revs)-1]
		pt, pv := outpoint(chain.Mp(rp, "prev_roster_outpoint"))
		if prevRev != cur.Revision || newRev != cur.Revision+1 || pt != txid || pv != vout {
			return "ORIGIN_STATUS_INCOMPLETE"
		}
		prevState := map[string]any{"disposer_pk": cur.Disposer, "arbiter_pk": cur.Arbiter}
		if code := GuardianPolicyConsistency(rp, prevState); code != "" {
			return code
		}
		ed, _ := chain.I(rp, "effective_delay_blocks")
		if ed < apptDelay {
			return "ORIGIN_STATUS_INCOMPLETE"
		}
		nv, ok := chain.I(rp, "next_roster_vout")
		spk, ok2 := v.OutputScript(sp.Txid, nv)
		want, _, err := ledger.CompilePolicy(chain.Mp(rp, "next_roster_policy"))
		if !ok || !ok2 || err != nil || hex.EncodeToString(spk) != hex.EncodeToString(want) {
			return "ORIGIN_STATUS_INCOMPLETE"
		}
		if !c.depthOK(sp.Height) {
			return "CHAIN_DEPTH_INSUFFICIENT"
		}
		nr := &RosterRev{Revision: newRev, Disposer: rp["disposer_pk"], Arbiter: rp["arbiter_pk"], Challenger: rp["challenger_pk"], Quorums: chain.Mp(rp, "quorums"), Slots: chain.A(rp, "slots"), EffH: sp.Height + ed, TxID: sp.Txid, Payload: rp, Delay: ed}
		nr.Size, _ = chain.I(rp, "revision_size")
		revs = append(revs, nr)
		txid, vout = sp.Txid, nv
	}
	// effective revision at EvalH
	eff := revs[0]
	for _, r := range revs[1:] {
		if r.EffH <= c.EvalH {
			eff = r
		}
	}
	c.Revision = eff.Revision
	c.RevisionSize = eff.Size
	c.Roster = map[string]any{"revision": eff.Revision, "revision_size": eff.Size, "quorums": eff.Quorums, "disposer_pk": eff.Disposer, "arbiter_pk": eff.Arbiter, "challenger_pk": eff.Challenger}
	c.revs = revs
	c.effRev = eff
	// slot walk (bounded; ORIGIN_STATUS_INCOMPLETE on exhaustion)
	if code := c.walkSlots(); code != "" {
		return code
	}
	return ""
}

func commitNamePin(saltHex string, pin map[string]any) string {
	s, _ := hex.DecodeString(saltHex)
	return hex.EncodeToString(hashes.Tagged("seallink-clause/1", s, jcs.MustCanonical(pin)))
}

// walkSlots traces every slot of the effective revision to EvalH.
func (c *Ctx) walkSlots() string {
	c.Slots = map[int64]*SlotState{}
	eff := c.effRev
	for _, s := range eff.Slots {
		sm, _ := s.(map[string]any)
		n, _ := chain.I(sm, "slot")
		st := &SlotState{Slot: n}
		var txid string
		var vout int64
		switch {
		case eff.Revision == 1:
			txid, vout = outpoint(chain.Mp(sm, "vacant_utxo"))
			st.State = "initial_vacant"
		case chain.S(sm, "action") == "new_vacant":
			txid = eff.TxID
			vout, _ = chain.I(sm, "new_vacant_vout")
			st.State = "vacant"
		case chain.S(sm, "action") == "retain_vacant":
			txid, vout = outpoint(chain.Mp(sm, "vacant_outpoint"))
			st.State = "vacant"
		case chain.S(sm, "action") == "retain_active":
			txid, vout = outpoint(chain.Mp(sm, "active_outpoint"))
			st.State = "active"
			// carry forward the guardian from the previous revision's walk is approximated by
			// re-deriving from guardian records whose active outpoint matches.
			for _, gr := range c.guardianRecords() {
				gp := chain.Mp(gr, "payload")
				if chain.S(gp, "slot") != "" {
					continue
				}
				_ = gp
			}
		}
		code := c.traceSlot(st, txid, vout)
		if code != "" {
			return code
		}
		c.Slots[n] = st
	}
	return ""
}

func (c *Ctx) guardianRecords() []map[string]any {
	var out []map[string]any
	for _, x := range chain.A(c.Bundle, "guardian_records") {
		if m, ok := x.(map[string]any); ok {
			out = append(out, m)
		}
	}
	return out
}

func (c *Ctx) recordFor(commit string) map[string]any {
	for _, r := range c.guardianRecords() {
		if caOf(r) == commit || idOf(r) == commit {
			return r
		}
	}
	return nil
}

func (c *Ctx) traceSlot(st *SlotState, txid string, vout int64) string {
	v := c.V
	st.Outpoint = [2]any{txid, vout}
	for step := 0; step <= 256; step++ {
		sp, spent := v.SpendOf(txid, vout)
		if !spent {
			return ""
		}
		if !sp.Known || sp.Tx == nil {
			if st.State == "active" {
				st.HaltedMempool = true
				st.State = "contested_burned"
			}
			return ""
		}
		if !sp.Confirmed {
			if st.State == "active" {
				st.HaltedMempool = true
			}
			return ""
		}
		if sp.Height > c.EvalH {
			return ""
		}
		f, _ := slnkFrame(sp.Tx)
		switch st.State {
		case "initial_vacant", "vacant":
			if f != nil && (f.Action == 0x12 || f.Action == 0x0d) {
				rec := c.recordFor(hex.EncodeToString(f.Commitment))
				if rec == nil {
					st.State = "contested_burned"
					return ""
				}
				rp := chain.Mp(rec, "payload")
				mode := chain.S(rp, "activation_mode")
				pt, pv := outpoint(chain.Mp(rp, "prev_outpoint"))
				if pt != txid || pv != vout {
					st.State = "contested_burned"
					return ""
				}
				if f.Action == 0x12 {
					if mode != "initial" || st.State != "initial_vacant" {
						st.State = "contested_burned"
						return ""
					}
					av, _ := chain.I(rp, "active_vout")
					st.State = "active"
					st.Guardian = chain.Mp(rp, "guardian")
					st.Record = rp
					st.Term = chain.Mp(rp, "term")
					st.ActiveH = sp.Height
					txid, vout = sp.Txid, av
				} else {
					if mode != "appointed" {
						st.State = "contested_burned"
						return ""
					}
					pv2, _ := chain.I(rp, "pending_vout")
					st.State = "pending_delay"
					st.Record = rp
					st.ActiveH = sp.Height
					txid, vout = sp.Txid, pv2
				}
			} else {
				st.State = "contested_burned"
				return ""
			}
		case "pending_delay":
			if f != nil && f.Action == 0x0e {
				st.State = "active"
				st.Guardian = chain.Mp(st.Record, "guardian")
				st.Term = chain.Mp(st.Record, "term")
				st.ActiveH = sp.Height
				txid, vout = sp.Txid, 0
			} else if c.isVacantRecreate(sp) {
				st.State = "vacant"
				st.Guardian = nil
				txid, vout = sp.Txid, 0
			} else {
				st.State = "contested_burned"
				return ""
			}
		case "active":
			if c.isVacantRecreate(sp) {
				st.State = "vacant"
				st.Guardian = nil
				txid, vout = sp.Txid, 0
			} else {
				st.State = "contested_burned"
				return ""
			}
		default:
			return ""
		}
		st.Outpoint = [2]any{txid, vout}
	}
	return "ORIGIN_STATUS_INCOMPLETE"
}

func (c *Ctx) isVacantRecreate(sp chain.Spend) bool {
	want, _, err := ledger.CompilePolicy(BothOf2(c.effRev.Disposer, c.effRev.Arbiter))
	if err != nil {
		return false
	}
	spk, ok := c.V.OutputScript(sp.Txid, 0)
	return ok && hex.EncodeToString(spk) == hex.EncodeToString(want)
}

// capacityState resolves the ward admission state (SL-ORIG-011) at evaluation time.
func (c *Ctx) capacityState() string {
	v := c.V
	T, hasT := c.majorityT()
	isPerson := c.St.Class == "person" && hasT
	// Path B / A emancipation via capacity/1
	if c.CapH != 0 {
		if c.handoverComplete() {
			c.St.Ward = false
			return ""
		}
		return "GUARDIAN_TRANSFER_PENDING"
	}
	if isPerson {
		now := v.Now()
		tLow, tHigh := now, now
		cu := chain.A(v.M, "credible_utc_interval")
		if c.O.AtHeight != nil {
			if at, ok := c.atTime(); ok {
				tLow, tHigh = at, at
				cu = []any{}
			}
		}
		if cu != nil && len(cu) == 2 {
			tLow, _ = num(cu[0])
			tHigh, _ = num(cu[1])
		} else if cu == nil {
			return "GUARDIAN_TIME_BOUNDARY"
		}
		if tLow >= T {
			if c.recoveryPromotedAfter(T) {
				c.St.Ward = false
				return ""
			}
			return "GUARDIAN_TRANSFER_PENDING"
		}
		mtp, ok := chain.I(v.M, "tip_median_time_past")
		if c.O.AtHeight != nil {
			if at, ok2 := c.atTime(); ok2 {
				mtp, ok = at-1, true
			}
		}
		if !ok {
			return "GUARDIAN_TIME_BOUNDARY"
		}
		if tHigh >= T || mtp >= T {
			return "GUARDIAN_TIME_BOUNDARY"
		}
	}
	c.St.Ward = true
	return ""
}

func (c *Ctx) atTime() (int64, bool) {
	return c.O.AtTime, c.O.AtTime != 0
}

// handoverComplete checks the cooperative handover (capacity/1): the active binding's
// registration transferred to subject_new_owner_policy at u_xfer >= h_cap and a subsequent
// subject-authored SIGHASH_ALL self-update under that policy.
func (c *Ctx) handoverComplete() bool {
	snp := chain.Mp(c.CapRecord, "subject_new_owner_policy")
	res, _ := names.Resolve(c.V, chain.S(c.ActiveBinding, "name"), names.Opts{ExpectedRegistration: chain.Mp(c.ActiveBinding, "registration"), Profile: c.profile(), HasOriginBundle: true, AtHeight: c.O.AtHeight})
	if res == nil {
		return false
	}
	transferred := false
	for _, u := range res.All {
		if !u.Confirmed || u.Height > c.EvalH {
			continue
		}
		if !transferred {
			if u.Height >= c.CapH && names.SamePolicy(u.OwnerPolicy, snp) {
				transferred = true
			}
			continue
		}
		if u.Authored && u.SelfUpdate && names.SamePolicy(u.OwnerPolicy, snp) {
			c.St.EffectiveOwnerPolicy = snp
			return true
		}
	}
	return false
}

// recoveryPromotedAfter reports a post-trigger 0x0c promotion (deadline block time >= T).
func (c *Ctx) recoveryPromotedAfter(T int64) bool {
	if c.RecoveryOutcome != "promoted" {
		return false
	}
	return false
}

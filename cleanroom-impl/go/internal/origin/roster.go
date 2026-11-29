package origin

import (
	"encoding/hex"
	"strconv"

	"seallink-cleanroom/internal/authz"

	"seallink-cleanroom/internal/chain"
	"seallink-cleanroom/internal/hashes"
	"seallink-cleanroom/internal/jcs"
	"seallink-cleanroom/internal/ledger"
	"seallink-cleanroom/internal/names"
)

// SlotState is the state of one guardian slot at evaluation height.
type SlotState struct {
	Slot          int64
	State         string         // initial_vacant | vacant | pending_delay | active | contested_burned | closed
	Outpoint      [2]any         // txid, vout
	Guardian      map[string]any // active guardian NamePin
	Record        map[string]any // guardian record payload
	Term          map[string]any
	ActiveH       int64
	HaltedMempool bool
	NotBefore     int64 // new_vacant outputs cannot be appointed before the roster takes effect
}

// RosterRev is one effective roster revision.
type RosterRev struct {
	Revision   int64
	Size       int64
	Disposer   any
	Arbiter    any
	Challenger any
	Quorums    map[string]any
	Slots      []any // slot declarations (origin slots or roster slot actions)
	EffH       int64 // height at which this revision takes effect
	TxID       string
	Payload    map[string]any
	Delay      int64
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

// walkSlots traces every slot revision by revision (SL-ORIG-015 item 4): revision R is traced
// strictly below the next revision's effective height, then carried into R+1.
func (c *Ctx) walkSlots() string {
	effIdx := 0
	for i, r := range c.revs {
		if r == c.effRev {
			effIdx = i
		}
	}
	var prev map[int64]*SlotState
	for ri := 0; ri <= effIdx; ri++ {
		rev := c.revs[ri]
		until := c.EvalH
		if ri < effIdx {
			until = c.revs[ri+1].EffH - 1
		}
		c.traceRev = rev
		cur := map[int64]*SlotState{}
		for _, sd := range rev.Slots {
			sm, _ := sd.(map[string]any)
			n, _ := chain.I(sm, "slot")
			st := &SlotState{Slot: n}
			var txid string
			var vout int64
			switch {
			case ri == 0:
				txid, vout = outpoint(chain.Mp(sm, "vacant_utxo"))
				st.State = "initial_vacant"
			case chain.S(sm, "action") == "new_vacant":
				txid = rev.TxID
				vout, _ = chain.I(sm, "new_vacant_vout")
				st.State = "vacant"
				st.NotBefore = rev.EffH
			case chain.S(sm, "action") == "retain_vacant":
				txid, vout = outpoint(chain.Mp(sm, "vacant_outpoint"))
				st.State = "contested_burned"
				for _, ps := range prev {
					if (ps.State == "vacant" || ps.State == "initial_vacant") && ps.Outpoint[0] == txid && ps.Outpoint[1] == vout {
						st.State = "vacant"
					}
				}
			case chain.S(sm, "action") == "retain_active":
				txid, vout = outpoint(chain.Mp(sm, "active_outpoint"))
				st.State = "contested_burned"
				for _, ps := range prev {
					if ps.State == "active" && ps.Outpoint[0] == txid && ps.Outpoint[1] == vout {
						cp := *ps
						cp.Slot = n
						st = &cp
					}
				}
			}
			if st.State == "contested_burned" {
				cur[n] = st
				continue
			}
			if code := c.traceSlot(st, txid, vout, until); code != "" {
				return code
			}
			cur[n] = st
		}
		prev = cur
	}
	c.Slots = prev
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

// validRecord verifies a guardian record envelope at its anchor height (issuer authority,
// link.cred signature, origin/revision/slot binding) and the incoming guardian's assent.
func (c *Ctx) validRecord(rec map[string]any, slot int64, h int64, blockTime int64, hasBT bool) bool {
	if c.wireOK(rec, "seallink-guardian/1") != "" {
		return false
	}
	rp := chain.Mp(rec, "payload")
	if chain.S(rp, "origin_id") != c.OID {
		return false
	}
	if s, _ := chain.I(rp, "slot"); s != slot {
		return false
	}
	iss := pinOnly(chain.Mp(rp, "issuer"))
	if !eqNamePin(iss, pinOnly(chain.Mp(c.P, "issuer"))) && !eqNamePin(iss, chain.Mp(c.P, "capacity_authority")) {
		return false
	}
	if c.issuerRoleAt(chain.Mp(rp, "issuer"), rec, h) != "" {
		return false
	}
	// calendar term ceiling against opened majority
	if T, ok := c.majorityT(); ok {
		if t := chain.Mp(rp, "term"); chain.S(t, "mode") == "calendar" {
			if na, _ := chain.I(t, "not_after_unix"); na > T {
				return false
			}
		}
	}
	// incoming guardian assent (target_type seallink-guardian/1)
	g := chain.Mp(rp, "guardian")
	rid := idOf(rec)
	for _, x := range chain.A(c.Bundle, "guardian_assents") {
		a, _ := x.(map[string]any)
		ap := chain.Mp(a, "payload")
		if chain.S(ap, "target_type") != "seallink-guardian/1" || chain.S(ap, "target_id") != rid || chain.S(ap, "party_name") != chain.S(g, "name") {
			continue
		}
		if c.wireOK(a, "seallink-assent/1") != "" {
			continue
		}
		ia, _ := chain.I(ap, "issued_at")
		ea, _ := chain.I(ap, "expires_at")
		if !(ea > ia && ea-ia <= 259200) {
			continue
		}
		if hasBT && !(ia <= blockTime && blockTime < ea && blockTime-ia <= 259200) {
			continue
		}
		hh := h
		if _, code := authz.VerifyIssuerRole(c.V, g, a, "grant", &hh, authz.IssuerOpts{MaxHistorySteps: c.O.MaxHistorySteps, Profile: c.profile(), VerifyEnvelope: true}); code != "" {
			continue
		}
		return true
	}
	return false
}

func (c *Ctx) disclosureOK(slot int64, g map[string]any) bool {
	var decl map[string]any
	for _, s := range chain.A(chain.Mp(c.P, "guardian_policy"), "slots") {
		sm, _ := s.(map[string]any)
		if n, _ := chain.I(sm, "slot"); n == slot {
			decl = sm
		}
	}
	d := chain.Mp(chain.Mp(c.Bundle, "initial_guardian_disclosures"), strconv.FormatInt(slot, 10))
	if decl == nil || d == nil {
		return false
	}
	pin := chain.Mp(d, "name_pin")
	if pin == nil {
		pin = pinOnly(g)
	}
	if commitNamePin(chain.S(d, "salt_hex"), pin) != chain.S(decl, "initial_guardian_commitment") {
		return false
	}
	return eqNamePin(pin, pinOnly(g))
}

func spendBlockTime(sp chain.Spend, v *chain.View) (int64, bool) {
	if t, ok := chain.I(sp.Tx, "block_time"); ok {
		return t, true
	}
	if t, ok := chain.I(chain.Mp(v.M, "block_times"), strconv.FormatInt(sp.Height, 10)); ok {
		return t, true
	}
	return 0, false
}

// csvActivationOK checks the Stage 2 0x0e CSV guardian branch spend (SPEC-04 §3.4 item 3).
func (c *Ctx) csvActivationOK(sp chain.Spend, pending map[string]any) bool {
	ins := chain.A(sp.Tx, "inputs")
	if sp.InputIdx < 0 || sp.InputIdx >= len(ins) {
		return false
	}
	im, _ := ins[sp.InputIdx].(map[string]any)
	wit := chain.Witness(sp.Tx, sp.InputIdx)
	if len(wit) != 4 {
		return false
	}
	_, ws, err := ledger.CompilePolicy(pending)
	if err != nil || wit[3] != hex.EncodeToString(ws) {
		return false
	}
	if castBool(wit[2]) || castBool(wit[1]) {
		return false
	}
	seq, ok := chain.I(im, "sequence")
	if !ok || seq&(1<<31) != 0 || seq&(1<<22) != 0 {
		return false
	}
	d, _ := chain.I(pending, "delay_blocks")
	return seq&0xffff >= d
}

func castBool(h string) bool {
	b, err := hex.DecodeString(h)
	if err != nil {
		return true
	}
	for i, x := range b {
		if x != 0 {
			return !(i == len(b)-1 && x == 0x80)
		}
	}
	return false
}

func (c *Ctx) traceSlot(st *SlotState, txid string, vout int64, until int64) string {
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
			}
			return ""
		}
		if !sp.Confirmed {
			if st.State == "active" {
				st.HaltedMempool = true
			}
			return ""
		}
		if sp.Height > until {
			return ""
		}
		f, _ := slnkFrame(sp.Tx)
		bt, hasBT := spendBlockTime(sp, v)
		switch st.State {
		case "initial_vacant", "vacant":
			if f == nil || (f.Action != 0x12 && f.Action != 0x0d) {
				st.State = "contested_burned"
				return ""
			}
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
			if !c.depthOK(sp.Height) {
				st.State = "unconfirmed_activation"
				return ""
			}
			if f.Action == 0x12 {
				if mode != "initial" || st.State != "initial_vacant" || !c.validRecord(rec, st.Slot, sp.Height, bt, hasBT) || !c.disclosureOK(st.Slot, chain.Mp(rp, "guardian")) {
					st.State = "contested_burned"
					return ""
				}
				av, _ := chain.I(rp, "active_vout")
				spk, ok := v.OutputScript(sp.Txid, av)
				want, _, err := ledger.CompilePolicy(chain.Mp(rp, "active_policy"))
				if !ok || err != nil || hex.EncodeToString(spk) != hex.EncodeToString(want) {
					st.State = "contested_burned"
					return ""
				}
				st.State = "active"
				st.Guardian = chain.Mp(rp, "guardian")
				st.Record = rp
				st.Term = chain.Mp(rp, "term")
				st.ActiveH = sp.Height
				txid, vout = sp.Txid, av
			} else {
				if mode != "appointed" || (st.NotBefore != 0 && sp.Height < st.NotBefore) || !c.validRecord(rec, st.Slot, sp.Height, bt, hasBT) {
					st.State = "contested_burned"
					return ""
				}
				pv2, _ := chain.I(rp, "pending_vout")
				spk, ok := v.OutputScript(sp.Txid, pv2)
				want, _, err := ledger.CompilePolicy(chain.Mp(rp, "pending_policy"))
				if !ok || err != nil || hex.EncodeToString(spk) != hex.EncodeToString(want) {
					st.State = "contested_burned"
					return ""
				}
				st.State = "pending_delay"
				st.Record = rp
				st.ActiveH = sp.Height
				txid, vout = sp.Txid, pv2
			}
		case "pending_delay":
			pp := chain.Mp(st.Record, "pending_policy")
			d, _ := chain.I(pp, "delay_blocks")
			if f != nil && f.Action == 0x0e && sp.Height >= st.ActiveH+d && c.csvActivationOK(sp, pp) {
				if !c.depthOK(sp.Height) {
					st.State = "unconfirmed_activation"
					return ""
				}
				spk, ok := v.OutputScript(sp.Txid, 0)
				want, _, err := ledger.CompilePolicy(chain.Mp(st.Record, "active_policy"))
				if !ok || err != nil || hex.EncodeToString(spk) != hex.EncodeToString(want) {
					st.State = "contested_burned"
					return ""
				}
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
				st.NotBefore = 0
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
	rev := c.traceRev
	if rev == nil {
		rev = c.effRev
	}
	want, _, err := ledger.CompilePolicy(BothOf2(rev.Disposer, rev.Arbiter))
	if err != nil {
		return false
	}
	spk, ok := c.V.OutputScript(sp.Txid, 0)
	return ok && hex.EncodeToString(spk) == hex.EncodeToString(want)
}

type promotion struct {
	binding map[string]any
	hRec    int64
	hPromo  int64
}

// triggered reports whether an emancipation trigger (capacity anchor or calendar majority)
// holds at height h / block time bt.
func (c *Ctx) postTrigger(h int64, bt int64, hasBT bool) bool {
	if c.CapH != 0 && h >= c.CapH {
		return true
	}
	if T, ok := c.majorityT(); ok && hasBT && bt >= T {
		return true
	}
	return false
}

// preTriggerKeys collects x-coordinates of every pre-trigger custody key (SL-ORIG-011).
func (c *Ctx) preTriggerKeys() map[string]bool {
	out := map[string]bool{}
	add := func(p any) {
		for _, k := range names.OwnerKeys(p) {
			out[k] = true
		}
	}
	add(chain.Mp(chain.Mp(c.P, "claims"), "intended_owner_policy"))
	bindings := []map[string]any{chain.Mp(c.Bundle, "name_binding")}
	for _, p := range c.promotions {
		bt, hasBT := c.blockTimeAt(p.hPromo)
		if !c.postTrigger(p.hPromo, bt, hasBT) {
			add(p.binding["owner_policy"])
			bindings = append(bindings, p.binding)
		}
	}
	for _, b := range bindings {
		res, _ := names.Resolve(c.V, chain.S(b, "name"), names.Opts{ExpectedRegistration: chain.Mp(b, "registration"), Profile: c.profile(), HasOriginBundle: true})
		if res == nil {
			continue
		}
		for _, u := range res.All {
			if !u.Confirmed {
				continue
			}
			if !c.postTrigger(u.Height, u.BlockTime, u.HasBlockTime) {
				add(u.OwnerPolicy)
			}
		}
	}
	return out
}

func (c *Ctx) blockTimeAt(h int64) (int64, bool) {
	return chain.I(chain.Mp(c.V.M, "block_times"), strconv.FormatInt(h, 10))
}

// emancipationHeight returns the height of the subject-authored SIGHASH_ALL self-update that
// completes State-4 emancipation of binding b (cooperative handover or post-trigger 0x0c).
func (c *Ctx) emancipationHeight(b map[string]any) (int64, bool) {
	if b == nil {
		return 0, false
	}
	var promo *promotion
	for i := range c.promotions {
		if idOf(c.promotions[i].binding) == idOf(b) {
			promo = &c.promotions[i]
		}
	}
	res, _ := names.Resolve(c.V, chain.S(b, "name"), names.Opts{ExpectedRegistration: chain.Mp(b, "registration"), Profile: c.profile(), HasOriginBundle: true})
	if res == nil {
		return 0, false
	}
	pre := c.preTriggerKeys()
	disjoint := func(p any) bool {
		for _, k := range names.OwnerKeys(p) {
			if pre[k] {
				return false
			}
		}
		return true
	}
	// Path 2: governed 0x0c recovery promoted post-trigger, then subject self-update
	if promo != nil {
		bt, hasBT := c.blockTimeAt(promo.hPromo)
		if c.postTrigger(promo.hPromo, bt, hasBT) {
			for _, u := range res.All {
				if u.Confirmed && u.Height <= c.EvalH && u.Op == "NAME_UPDATE" && u.Authored && u.SelfUpdate && disjoint(u.OwnerPolicy) {
					return u.Height, true
				}
			}
		}
	}
	// Path 1: capacity/1 handover to subject_new_owner_policy, then subject self-update
	if c.CapH != 0 {
		snp := chain.Mp(c.CapRecord, "subject_new_owner_policy")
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
			if u.Authored && u.SelfUpdate && names.SamePolicy(u.OwnerPolicy, snp) && disjoint(snp) {
				return u.Height, true
			}
		}
	}
	return 0, false
}

// capacityState resolves the ward admission state (SL-ORIG-011) at evaluation time.
func (c *Ctx) capacityState() string {
	v := c.V
	T, hasT := c.majorityT()
	isPerson := c.St.Class == "person" && hasT
	inState3 := c.CapH != 0
	var tLow, tHigh int64
	if isPerson {
		now := v.Now()
		tLow, tHigh = now, now
		cu := chain.A(v.M, "credible_utc_interval")
		if at, ok := c.atTime(); ok {
			tLow, tHigh = at, at
		} else if len(cu) == 2 {
			tLow, _ = num(cu[0])
			tHigh, _ = num(cu[1])
		} else {
			return "GUARDIAN_TIME_BOUNDARY"
		}
		if tLow >= T {
			inState3 = true
		}
	}
	if inState3 {
		if c.emancipatedBy(c.EvalH) {
			c.St.Ward = false
			c.St.EffectiveOwnerPolicy, _ = c.ActiveBinding["owner_policy"].(map[string]any)
			if res, _ := names.Resolve(v, chain.S(c.ActiveBinding, "name"), names.Opts{ExpectedRegistration: chain.Mp(c.ActiveBinding, "registration"), Profile: c.profile(), HasOriginBundle: true, AtHeight: c.O.AtHeight}); res != nil && res.Current != nil {
				c.St.EffectiveOwnerPolicy = res.Current.OwnerPolicy
			}
			return ""
		}
		return "GUARDIAN_TRANSFER_PENDING"
	}
	if isPerson {
		mtp, ok := chain.I(v.M, "tip_median_time_past")
		if at, ok2 := c.atTime(); ok2 {
			mtp, ok = at-1, true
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

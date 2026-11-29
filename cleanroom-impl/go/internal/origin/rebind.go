package origin

import (
	"encoding/hex"
	"sort"

	"seallink-cleanroom/internal/chain"
	"seallink-cleanroom/internal/ledger"
	"seallink-cleanroom/internal/names"
)

const nameTxVersion = 0x7100

type rebindFrame struct {
	u      *names.Update
	commit string
}

func (c *Ctx) bindingRes(b map[string]any) (*names.Resolution, string) {
	return names.Resolve(c.V, chain.S(b, "name"), names.Opts{ExpectedRegistration: chain.Mp(b, "registration"), Profile: c.profile(), HasOriginBundle: true})
}

// frames13 collects owner-authored confirmed 0x13 frames on binding b at heights in [from, EvalH].
func (c *Ctx) frames13(res *names.Resolution, from int64) ([]rebindFrame, string) {
	var out []rebindFrame
	if res == nil {
		return nil, ""
	}
	for _, u := range res.All {
		if !u.Confirmed || u.Height < from || u.Height > c.EvalH {
			continue
		}
		if !u.Authored {
			continue // non-SIGHASH_ALL / non-owner frames are inert
		}
		if u.FrameErr != "" {
			return nil, "CHAIN_FRAME_INVALID"
		}
		for _, f := range u.Frames {
			if f.F != nil && f.F.Action == 0x13 {
				out = append(out, rebindFrame{u: u, commit: hex.EncodeToString(f.F.Commitment)})
			}
		}
	}
	sort.SliceStable(out, func(i, j int) bool { return out[i].u.Height < out[j].u.Height })
	return out, ""
}

func (c *Ctx) nrMode() (string, int64) {
	nr := chain.Mp(c.P, "name_recovery")
	d, _ := chain.I(nr, "delay_blocks")
	return chain.S(nr, "mode"), d
}

// cancel10 reports an owner-authored 0x10 committing commit on b within [lo, hi).
func (c *Ctx) cancel10(b map[string]any, commit string, lo, hi int64) bool {
	res, _ := c.bindingRes(b)
	if res == nil {
		return false
	}
	for _, u := range res.All {
		if !u.Confirmed || !u.Authored || u.Height < lo || u.Height >= hi || u.Height > c.EvalH {
			continue
		}
		for _, f := range u.Frames {
			if f.Err == "" && f.F != nil && f.F.Action == 0x10 && hex.EncodeToString(f.F.Commitment) == commit {
				return true
			}
		}
	}
	return false
}

func txVersion(v *chain.View, u *names.Update) int64 {
	if n, ok := chain.I(u.M, "version"); ok {
		return n
	}
	if n, ok := chain.I(v.Tx(u.Txid), "version"); ok {
		return n
	}
	return nameTxVersion
}

// rebind runs the SL-ORIG-017 voluntary rebinding automaton over the active binding chain.
func (c *Ctx) rebind() string {
	mode, nrDelay := c.nrMode()
	maxDelay := c.profile().VoluntaryRebindMaxDelay
	if maxDelay == 0 {
		maxDelay = 35000
	}
	minD := int64(144)
	if mode == "dual_party_delayed" && nrDelay > minD {
		minD = nrDelay
	}
	steps := int64(0)
	budget := c.O.MaxAutomatonSteps
	if budget <= 0 {
		budget = 1024
	}
	b := c.ActiveBinding
	from := int64(0)
	for iter := 0; iter < 64; iter++ {
		res, _ := c.bindingRes(b)
		fs, code := c.frames13(res, from)
		if code != "" {
			return code
		}
		if len(fs) == 0 {
			return ""
		}
		f := fs[0]
		steps++
		if steps > budget {
			return "ORIGIN_STATUS_INCOMPLETE"
		}
		h13 := f.u.Height
		// precondition: autonomous (State 4) at h13
		if chain.Mp(c.P, "guardian_policy") != nil {
			if eh, ok := c.emancipationHeight(b); !ok || eh > h13 {
				from = h13 + 1
				continue
			}
		}
		// 0x0c recovery superseding b intercepts the 0x13 (Phase 3/4)
		for _, p := range c.promotions {
			if chain.S(p.binding, "supersedes_binding_id") == idOf(b) && p.hRec >= h13 {
				if p.hRec == h13 {
					c.RebindOutcome = "rejected"
				} else {
					c.RebindOutcome = "intercepted_by_0x0c"
				}
				return ""
			}
		}
		var cand map[string]any
		for _, x := range chain.A(c.Bundle, "voluntary_rebind_bindings") {
			m, _ := x.(map[string]any)
			if m != nil && idOf(m) == f.commit {
				cand = m
			}
		}
		if cand == nil {
			// unknown preimage window
			if minD > maxDelay {
				c.RebindOutcome = "rejected"
				from = h13 + 1
				continue
			}
			if c.cancel10(b, f.commit, h13, h13+minD) {
				c.RebindOutcome = "cancelled_restored"
				from = h13 + 1
				continue
			}
			for _, p := range c.promotions {
				if p.hRec < h13+minD {
					sup := chain.S(p.binding, "supersedes_binding_id")
					if sup == idOf(b) || sup == f.commit {
						return ""
					}
				}
			}
			return "ORIGIN_STATUS_INCOMPLETE"
		}
		ok, incomplete := c.validRebind(b, cand, f, h13, minD, maxDelay)
		if incomplete {
			return "ORIGIN_STATUS_INCOMPLETE"
		}
		if !ok {
			c.RebindOutcome = "rejected"
			from = h13 + 1
			continue
		}
		D, _ := chain.I(cand, "delay_blocks")
		// delay window: 0x10 cancels on B1 or B2
		cid := idOf(cand)
		if c.cancel10(b, cid, h13, h13+D) || c.cancel10(cand, cid, h13, h13+D) {
			c.RebindOutcome = "cancelled_restored"
			c.aborted = append(c.aborted, cid)
			from = h13 + 1
			continue
		}
		if c.EvalH < h13+D {
			c.aborted = append(c.aborted, cid)
			return "RECOVERY_FORBIDDEN"
		}
		// B1 history corruption inside the cancel window
		if lin, _ := names.Lineage(c.V, chain.S(b, "name"), chain.Mp(b, "registration")); lin != nil {
			if feh, ok := chain.I(lin, "first_error_height"); ok && feh < h13+D {
				return "ORIGIN_STATUS_INCOMPLETE"
			}
		}
		// maturity: B2 invariance over [h_offer, h13 + D]
		b2res, _ := c.bindingRes(cand)
		lin2, _ := names.Lineage(c.V, chain.S(cand, "name"), chain.Mp(cand, "registration"))
		if lin2 == nil || b2res == nil {
			return "ORIGIN_STATUS_INCOMPLETE"
		}
		if t, _ := chain.B(lin2, "history_truncated"); t {
			return "ORIGIN_STATUS_INCOMPLETE"
		}
		invalid := false
		for _, u := range b2res.All {
			if !u.Confirmed || u.Height <= h13 || u.Height > h13+D {
				continue
			}
			if !names.SamePolicy(u.OwnerPolicy, cand["owner_policy"]) || linkOriginOf(u.Value) != "" && u.Height < h13+D {
				invalid = true
			}
		}
		if invalid {
			c.RebindOutcome = "aborted_b2_invalid"
			from = h13 + 1
			continue
		}
		// awaiting_activation -> Step 3 activation writing link.origin at h_act >= h13 + D
		var act *names.Update
		for _, u := range b2res.All {
			if u.Confirmed && u.Height >= h13+D && u.Height <= c.EvalH && u.Authored && u.SelfUpdate && linkOriginOf(u.Value) == c.OID {
				act = u
				break
			}
		}
		c.superseded = append(c.superseded, idOf(b))
		if act == nil {
			c.ActiveBinding = cand
			c.ActiveBindingID = cid
			return "ORIGIN_BINDING_INVALID"
		}
		// activated: B2 must stay live and writer-verified through EvalH
		last := b2res.All[0]
		prevH := int64(-1)
		for _, u := range b2res.All {
			if !u.Confirmed || u.Height > c.EvalH {
				continue
			}
			if prevH >= 0 && u.Height >= prevH+c.profile().NameExpiry {
				c.ActiveBinding, c.ActiveBindingID = cand, cid
				return "ORIGIN_BINDING_INVALID"
			}
			prevH = u.Height
			last = u
		}
		if c.EvalH >= last.Height+c.profile().NameExpiry || !last.WriterVerified {
			c.ActiveBinding, c.ActiveBindingID = cand, cid
			return "ORIGIN_BINDING_INVALID"
		}
		c.RebindOutcome = "promoted"
		c.ActiveBinding = cand
		c.ActiveBindingID = cid
		c.St.EffectiveOwnerPolicy = last.OwnerPolicy
		b = cand
		from = act.Height
	}
	return "ORIGIN_STATUS_INCOMPLETE"
}

func linkOriginOf(v map[string]any) string {
	l, _ := v["link"].(map[string]any)
	s, _ := l["origin"].(string)
	return s
}

// validRebind checks the preimage, T_rebind and T_offer preconditions at h13. Returns
// (valid, incomplete).
func (c *Ctx) validRebind(b, cand map[string]any, f rebindFrame, h13, minD, maxDelay int64) (bool, bool) {
	if c.wireOK(cand, "seallink-name-binding/1") != "" {
		return false, false
	}
	ps, _ := chain.I(b, "seq")
	cs, _ := chain.I(cand, "seq")
	D, _ := chain.I(cand, "delay_blocks")
	if chain.S(cand, "binding_mode") != "voluntary" || cs != ps+1 || chain.S(cand, "origin_id") != c.OID || chain.S(cand, "supersedes_binding_id") != idOf(b) {
		return false, false
	}
	if D < minD || D > maxDelay {
		return false, false
	}
	// T_rebind: name tx version, B1 value exactly "{}", owner policy preserved, spends consent
	u := f.u
	if txVersion(c.V, u) != nameTxVersion || u.Script == nil || string(u.Script.Value) != "{}" || !u.SelfUpdate {
		return false, false
	}
	co := chain.Mp(cand, "consent_outpoint")
	ct, cv := outpoint(co)
	if tx := c.V.Tx(u.Txid); tx != nil && chain.A(tx, "inputs") != nil && !spendsOutpoint(tx, ct, cv) {
		return false, false
	}
	// B2 lineage
	lin, _ := names.Lineage(c.V, chain.S(cand, "name"), chain.Mp(cand, "registration"))
	if lin == nil {
		return false, true
	}
	if t, _ := chain.B(lin, "history_truncated"); t {
		return false, true
	}
	b2, _ := c.bindingRes(cand)
	if b2 == nil || len(b2.All) == 0 {
		return false, true
	}
	if b2.All[0].Height >= h13 {
		return false, false
	}
	// T_offer: confirmed owner-authored update of B2 at h_offer < h13 creating the consent UTXO
	var offer *names.Update
	offerIdx := -1
	for i, x := range b2.All {
		if x.Txid == ct {
			offer, offerIdx = x, i
		}
	}
	if offer == nil || !offer.Confirmed || offer.Height >= h13 || !offer.Authored || !offer.SelfUpdate || txVersion(c.V, offer) != nameTxVersion {
		return false, false
	}
	want, _, err := ledger.CompilePolicy(chain.Mp(cand, "owner_policy"))
	spk, ok := c.V.OutputScript(ct, cv)
	if err != nil || !ok || hex.EncodeToString(spk) != hex.EncodeToString(want) {
		return false, false
	}
	prevH := int64(-1)
	for i, x := range b2.All {
		if !x.Confirmed {
			continue
		}
		if prevH >= 0 && x.Height >= prevH+c.profile().NameExpiry {
			return false, false
		}
		prevH = x.Height
		if x.Height > h13 {
			continue
		}
		if i >= offerIdx && !names.SamePolicy(x.OwnerPolicy, cand["owner_policy"]) {
			return false, false
		}
		if linkOriginOf(x.Value) != "" {
			return false, false
		}
	}
	if h13 >= prevH+c.profile().NameExpiry {
		return false, false
	}
	return true, false
}

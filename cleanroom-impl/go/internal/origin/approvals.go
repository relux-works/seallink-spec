package origin

import (
	"strconv"

	"seallink-cleanroom/internal/authz"
	"seallink-cleanroom/internal/chain"
	"seallink-cleanroom/internal/names"
	"seallink-cleanroom/internal/registry"
	"seallink-cleanroom/internal/wire"
)

// DeriveGrantClass derives the GuardianEventClass of a grant payload (SPEC-04 §3.1 item 2).
func DeriveGrantClass(p map[string]any) string {
	best := 0
	set := func(c string) {
		if r := ClassRank(c); r > best {
			best = r
		}
	}
	_, hasDelegate := p["delegate"]
	_, hasContract := p["contract_id"]
	if rv := chain.Mp(p, "revocation"); chain.S(rv, "kind") == "single_use" {
		set("effect_grant")
	}
	for _, x := range chain.A(p, "capabilities") {
		cm, _ := x.(map[string]any)
		if len(chain.A(cm, "quotas")) > 0 {
			set("effect_grant")
		}
		a, ok := registry.Get().Actions[chain.S(cm, "action")]
		if !ok {
			if hasDelegate {
				set("custody_change")
			} else {
				set("contract_assent")
			}
			continue
		}
		set(chain.S(a, "guardian_event_class"))
	}
	if hasContract {
		set("contract_assent")
	}
	if hasDelegate {
		set("custody_change")
	}
	return classes[best]
}

// ApprovalOpts configures guardian approval verification.
type ApprovalOpts struct {
	EventClass   string // derived class
	AnchorHeight *int64 // historical evaluation (h_anchor) else live tip
	RecentHeight *int64 // live grant recent_block height for link.grant continuity
}

// VerifyApprovals enforces the SL-ORIG-006 refusal precedence for a ward envelope.
func (c *Ctx) VerifyApprovals(env map[string]any, o ApprovalOpts) string {
	p := chain.Mp(env, "payload")
	gc := chain.Mp(p, "guardian_context")
	ga, hasGA := env["guardian_approvals"].([]any)
	if gc == nil || !hasGA {
		return "WARD_AUTONOMOUS_FORBIDDEN"
	}
	if _, hasSigs := env["signatures"]; hasSigs {
		return "WARD_AUTONOMOUS_FORBIDDEN"
	}
	if chain.S(gc, "origin_id") != c.OID || chain.S(gc, "ward_name") != chain.S(c.ActiveBinding, "name") {
		return "ORIGIN_UNVERIFIED"
	}
	rev, _ := chain.I(gc, "revision")
	if rev != c.Revision {
		return "GUARDIAN_QUORUM_UNMET"
	}
	for _, e := range ga {
		em, _ := e.(map[string]any)
		if r, _ := chain.I(em, "revision"); r != rev {
			return "GUARDIAN_QUORUM_UNMET"
		}
	}
	evalH := c.V.TipHeight()
	if o.AnchorHeight != nil {
		evalH = *o.AnchorHeight
	}
	now := c.V.Now()
	T, hasT := c.majorityT()
	// Pass 1: slot states
	type appr struct {
		em   map[string]any
		slot int64
		st   *SlotState
		res  *names.Resolution
	}
	var list []appr
	seenG := map[string]bool{}
	seenK := map[string]bool{}
	for _, e := range ga {
		em, _ := e.(map[string]any)
		slot, _ := chain.I(em, "slot")
		st := c.Slots[slot]
		if st == nil || st.State != "active" || st.HaltedMempool {
			return "GUARDIAN_INACTIVE"
		}
		if c.O.Journal != nil {
			if _, closed := c.O.Journal.Closed("guardian_slot", c.OID); closed {
				// slot-scoped closures carry origin_id + slot; check slot match below
				for _, cl := range c.O.Journal.Closures {
					if cl.Subject != nil && chain.S(cl.Subject, "subject_kind") == "guardian_slot" && chain.S(cl.Subject, "origin_id") == c.OID {
						if s, _ := chain.I(cl.Subject, "slot"); s == slot {
							return "GUARDIAN_INACTIVE"
						}
					}
				}
			}
		}
		gname := chain.S(st.Guardian, "name")
		if gname != chain.S(em, "guardian_name") {
			return "GUARDIAN_INACTIVE"
		}
		if st.Term != nil && chain.S(st.Term, "mode") == "calendar" {
			if na, ok := chain.I(st.Term, "not_after_unix"); ok && now >= na {
				return "GUARDIAN_INACTIVE"
			}
			if ch, ok := chain.I(st.Term, "ceiling_height"); ok && evalH >= ch {
				return "GUARDIAN_INACTIVE"
			}
			if hasT {
				if na, ok := chain.I(st.Term, "not_after_unix"); ok && na > T {
					return "GUARDIAN_INACTIVE"
				}
			}
		}
		op := names.Opts{ExpectedRegistration: chain.Mp(st.Guardian, "registration"), ExpectedOwnerPolicy: chain.Mp(st.Guardian, "owner_policy"), MaxHistorySteps: c.O.MaxHistorySteps, RequireWriter: true, Profile: c.profile()}
		if o.AnchorHeight != nil {
			h := *o.AnchorHeight
			op.AtHeight = &h
		}
		res, code := names.Resolve(c.V, gname, op)
		if code != "" {
			return "GUARDIAN_INACTIVE"
		}
		if o.RecentHeight != nil && o.AnchorHeight == nil {
			if cc := res.Continuity("grant", *o.RecentHeight); cc != "" {
				return "GUARDIAN_INACTIVE"
			}
		}
		if rp := names.Role(res.Value, "grant"); !rp.Present || rp.Bad {
			return "GUARDIAN_INACTIVE"
		}
		gv, _ := chain.I(chain.Mp(st.Guardian, "registration"), "vout")
		key := chain.S(chain.Mp(st.Guardian, "registration"), "txid") + ":" + strconv.FormatInt(gv, 10)
		if seenG[key] {
			return "GUARDIAN_INACTIVE"
		}
		seenG[key] = true
		for _, s := range chain.A(chain.Mp(em, "signatures"), "sigs") {
			sm, _ := s.(map[string]any)
			pk := chain.S(sm, "pk")
			if seenK[pk] {
				return "GUARDIAN_INACTIVE"
			}
			seenK[pk] = true
		}
		list = append(list, appr{em, slot, st, res})
	}
	// Pass 2: policies, 0x0b, signatures
	digest := wire.Digest(p)
	for _, a := range list {
		sigs := chain.Mp(a.em, "signatures")
		pol, code := a.res.RolePolicy("grant", chain.Mp(sigs, "policy"), nil)
		if code != "" || !names.SamePolicy(pol, chain.Mp(sigs, "policy")) {
			return "WIRE_SIGNATURE"
		}
		live, _ := names.Resolve(c.V, a.res.Name, names.Opts{ExpectedRegistration: chain.Mp(a.st.Guardian, "registration"), MaxHistorySteps: c.O.MaxHistorySteps, Profile: c.profile()})
		if live != nil {
			bs := authz.Breaks(live, c.V.Genesis(), authz.CandidatePolicies(live, pol))
			if hc, ok := authz.MinHC(bs, "grant", names.PolicyHash(pol)); ok && evalH >= hc {
				return "CRED_ISSUER_CLOSED"
			}
		}
		if c.O.Journal != nil {
			for _, cl := range c.O.Journal.Closures {
				sj := cl.Subject
				if cl.Cause != "CRED_ISSUER_CLOSED" || sj == nil || chain.S(sj, "subject_kind") != "role" || chain.S(sj, "role") != "grant" || chain.S(sj, "name") != a.res.Name {
					continue
				}
				if chain.S(sj, "policy_sha256") != names.PolicyHash(pol) {
					continue
				}
				if co, ok := chain.I(sj, "cutoff_height"); !ok || evalH >= co {
					return "CRED_ISSUER_CLOSED"
				}
			}
		}
		ad := wire.ApprovalDigest(digest, uint32(a.slot), chain.S(a.em, "guardian_name"))
		if !wire.VerifySignatureSet(sigs, ad, nil, "up") {
			return "WIRE_SIGNATURE"
		}
	}
	// Pass 3: event class & count
	if chain.S(gc, "event_class") != o.EventClass {
		return "GUARDIAN_QUORUM_UNMET"
	}
	q := chain.Mp(chain.Mp(c.Roster, "quorums"), o.EventClass)
	if int64(len(list)) < Required(q, c.RevisionSize) {
		return "GUARDIAN_QUORUM_UNMET"
	}
	return ""
}

// SlotKey helps journals key slot closures.
func SlotKey(oid string, slot int64) string { return oid + ":" + strconv.FormatInt(slot, 10) }

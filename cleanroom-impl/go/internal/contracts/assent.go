package contracts

import (
	"encoding/hex"
	"strconv"

	"seallink-cleanroom/internal/authz"
	"seallink-cleanroom/internal/chain"
	"seallink-cleanroom/internal/ledger"
	"seallink-cleanroom/internal/merkle"
	"seallink-cleanroom/internal/names"
	"seallink-cleanroom/internal/origin"
	"seallink-cleanroom/internal/wire"
)

// MaxAssentTTL is the 72-hour assent freshness bound (SPEC-05 §2.2 item 1).
const MaxAssentTTL = 259200

// AssentOpts carries the contract anchoring context of verify_assent.
type AssentOpts struct {
	// AnchorHeight is the confirmed contract anchor height h_anchor (0x07, or the 0x01 grant
	// anchor of an unanchored contract grant). nil = live, unanchored verification at tip.
	AnchorHeight *int64
	// AnchorTime is the confirmed anchor block_time used as the freshness reference.
	// nil: live verification uses the decision clock `now`; anchored verification derives the
	// block_time from ContractAnchorTxid (CHAIN_FRAME_INVALID when unavailable).
	AnchorTime *int64
	// ContractAnchorTxid is the confirmed 0x07 contract anchor transaction (optional).
	ContractAnchorTxid string
	// AssentAnchorTxid / AssentBatchProof: confirmed 0x01 / 0x02 anchor committing
	// content_addr(assent) for ward parties of anchored contracts (SPEC-05 §2.2 item 3).
	AssentAnchorTxid string
	AssentBatchProof map[string]any
}

// AssentResult reports the outcome of one verify_assent.
type AssentResult struct {
	Code    string
	PartyID string
	Party   map[string]any
	Ward    bool
}

func (o AssentOpts) live() bool { return o.AnchorHeight == nil }

func (e *Env) evalHeight(o AssentOpts) int64 {
	if o.AnchorHeight != nil {
		return *o.AnchorHeight
	}
	return e.V.TipHeight()
}

// anchorTime resolves the freshness reference time (SPEC-05 §2.2 item 1).
func (e *Env) anchorTime(o AssentOpts) (int64, string) {
	if o.AnchorTime != nil {
		return *o.AnchorTime, ""
	}
	if o.AnchorHeight == nil {
		return e.V.Now(), ""
	}
	if tx := e.V.Tx(o.ContractAnchorTxid); tx != nil {
		if bt, ok := chain.I(tx, "block_time"); ok {
			return bt, ""
		}
	}
	if bt, ok := chain.I(chain.Mp(e.V.M, "block_times"), strconv.FormatInt(*o.AnchorHeight, 10)); ok {
		return bt, ""
	}
	return 0, "CHAIN_FRAME_INVALID"
}

// Fresh implements `issued_at <= T < expires_at && expires_at - issued_at <= 259200 &&
// T - issued_at <= 259200`.
func Fresh(p map[string]any, T int64) bool {
	iat, ok1 := chain.I(p, "issued_at")
	exp, ok2 := chain.I(p, "expires_at")
	if !ok1 || !ok2 {
		return false
	}
	return iat <= T && T < exp && exp-iat <= MaxAssentTTL && T-iat <= MaxAssentTTL
}

// findParty returns contract.parties[party_id].
func findParty(contract map[string]any, id string) map[string]any {
	for _, x := range chain.A(contract, "parties") {
		pm, _ := x.(map[string]any)
		if chain.S(pm, "party_id") == id {
			return pm
		}
	}
	return nil
}

// verifyContractWire runs SPEC-01 §7 on the contract and the chain pin.
func (e *Env) verifyContractWire(contract map[string]any) string {
	if contract == nil {
		return "CONTRACT_NOT_PRESENTED"
	}
	r := wire.VerifyObject(contract, e.wireOpts("seallink-contract/1"))
	if r.Code != "" {
		return r.Code
	}
	if !chainMatches(e.V, contract) {
		return "CHAIN_MISMATCH"
	}
	return ""
}

// VerifyAssent implements verify_assent (SPEC-05 §2.2, SPEC-04 §3.3, RUNNERS.md §3.2).
func VerifyAssent(e *Env, contract, assent map[string]any, o AssentOpts) AssentResult {
	if e.V == nil {
		return AssentResult{Code: "CHAIN_UNHEALTHY"}
	}
	if code := e.verifyContractWire(contract); code != "" {
		return AssentResult{Code: code}
	}
	return e.verifyAssentAgainst(contract, ContractID(contract), assent, o)
}

func (e *Env) verifyAssentAgainst(contract map[string]any, cid string, assent map[string]any, o AssentOpts) AssentResult {
	v := e.V
	// 1. wire pipeline (incl. Step 7b module gate for target_type seallink-migration/1)
	r := wire.VerifyObject(assent, e.wireOpts("seallink-assent/1"))
	if r.Code != "" {
		return AssentResult{Code: r.Code}
	}
	p := r.Payload
	// 2. chain pin
	if !chainMatches(v, p) {
		return AssentResult{Code: "CHAIN_MISMATCH"}
	}
	res := AssentResult{PartyID: chain.S(p, "party_id")}
	// 3. target binding
	if chain.S(p, "target_type") != "seallink-contract/1" || chain.S(p, "target_id") != cid {
		res.Code = "CONTRACT_ASSENT_INVALID"
		return res
	}
	// 4. party binding (party_id, party_role == party.role)
	party := findParty(contract, res.PartyID)
	if party == nil || chain.S(party, "role") != chain.S(p, "party_role") {
		res.Code = "CONTRACT_ASSENT_INVALID"
		return res
	}
	res.Party = party
	// 5. freshness at anchor time
	T, code := e.anchorTime(o)
	if code != "" {
		res.Code = code
		return res
	}
	if !Fresh(p, T) {
		res.Code = "CONTRACT_ASSENT_INVALID"
		return res
	}
	var atTime int64
	if !o.live() {
		atTime = T
	}
	// 6. party kind
	if _, isWard := party["ward_origin_id"]; isWard {
		res.Ward = true
		res.Code = e.verifyWardAssent(contract, cid, party, assent, p, o, atTime)
		return res
	}
	res.Code = e.verifyAutonomousAssent(party, assent, p, o, atTime)
	return res
}

// ---- autonomous party ----

func (e *Env) verifyAutonomousAssent(party, assent, p map[string]any, o AssentOpts, atTime int64) string {
	sp := chain.Mp(party, "signing_policy")
	if _, ga := assent["guardian_approvals"]; ga || sp == nil {
		return "CONTRACT_ASSENT_INVALID"
	}
	sigs := chain.Mp(assent, "signatures")
	if np := chain.Mp(party, "name_pin"); np != nil {
		if pn, has := p["party_name"]; has && pn != np["name"] {
			return "CONTRACT_ASSENT_INVALID"
		}
		if code := e.verifyNamedParty(np, sp, o, atTime); code != "" {
			return code
		}
	}
	// SL-WIRE-013 authoritative policy binding: signatures.policy == party.signing_policy.
	// A self-consistent assent signed under another policy is not this party's assent
	// (CONTRACT_ASSENT_INVALID; see SPEC-GAPS-notes.md G-1).
	if !names.SamePolicy(chain.Mp(sigs, "policy"), sp) {
		return "CONTRACT_ASSENT_INVALID"
	}
	return ""
}

// verifyNamedParty verifies an autonomous party's name_pin at h_anchor (or tip), its
// link.grant == signing_policy, the 0x0b grant cutoff, and history-based origin detection
// (SPEC-05 §2.1 item 1 "Autonomous name_pin & ward detection").
func (e *Env) verifyNamedParty(np, sp map[string]any, o AssentOpts, atTime int64) string {
	v := e.V
	name := chain.S(np, "name")
	_, hasBundle := e.bundleForName()
	op := names.Opts{ExpectedRegistration: chain.Mp(np, "registration"), ExpectedOwnerPolicy: chain.Mp(np, "owner_policy"),
		AtHeight: o.AnchorHeight, MaxHistorySteps: e.MaxHistorySteps, RequireWriter: e.RequireWriter, RequireHistory: true,
		Profile: e.profile(), HasOriginBundle: hasBundle}
	res, code := names.Resolve(v, name, op)
	if code != "" {
		return code
	}
	// history-based origin detection first: a ward listed as an autonomous party refuses
	// WARD_AUTONOMOUS_FORBIDDEN regardless of its link.grant (SPEC-05 §2.1 item 1, H-32).
	if code := e.partyOriginGate(res, np, o.AnchorHeight, atTime); code != "" {
		return code
	}
	if !grantPolicyMatches(res, sp, o.live()) {
		return "CONTRACT_ASSENT_INVALID"
	}
	return e.grantBreak(name, chain.Mp(np, "registration"), sp, e.evalHeight(o))
}

func (e *Env) bundleForName() (map[string]any, bool) {
	if e.Bundle != nil {
		return e.Bundle, true
	}
	return nil, len(e.BundlesByOID) > 0
}

// grantPolicyMatches checks link.grant (at the resolution height) == policy, plus the live
// mempool role-rotation check (SL-IDEN-004) for unanchored verification.
func grantPolicyMatches(res *names.Resolution, pol map[string]any, live bool) bool {
	pin := names.Role(res.Value, "grant")
	if !pin.Present || pin.Bad {
		return false
	}
	if pin.Key != "" {
		if !names.SamePolicy(names.SingleKeyPolicy(pin.Key), pol) {
			return false
		}
	} else if names.PolicyHash(pol) != pin.PinHash {
		return false
	}
	if live && res.MempoolRoleCheck("grant") != "" {
		return false
	}
	return true
}

// grantBreak checks retroactive 0x0b CredentialBreak (role = "grant") over the live history
// of (name, registration): evalH >= h_c refuses CRED_ISSUER_CLOSED; also persisted role
// closures (cause, name, registration, role, policy_sha256) with cutoff_height.
func (e *Env) grantBreak(name string, reg, pol map[string]any, evalH int64) string {
	live, _ := names.Resolve(e.V, name, names.Opts{ExpectedRegistration: reg, MaxHistorySteps: e.MaxHistorySteps, Profile: e.profile(), HasOriginBundle: true})
	ph := names.PolicyHash(pol)
	if live != nil {
		bs := authz.Breaks(live, e.V.Genesis(), authz.CandidatePolicies(live, pol))
		if hc, ok := authz.MinHC(bs, "grant", ph); ok && evalH >= hc {
			return "CRED_ISSUER_CLOSED"
		}
	}
	if e.roleClosed(name, reg, "grant", ph, evalH) {
		return "CRED_ISSUER_CLOSED"
	}
	return ""
}

// roleClosed reports a persisted CRED_ISSUER_CLOSED role closure keyed by
// (name, registration, role, policy_sha256) whose cutoff_height <= evalH.
func (e *Env) roleClosed(name string, reg map[string]any, role, policyHash string, evalH int64) bool {
	if e.Journal == nil {
		return false
	}
	rt, rv := outpoint(reg)
	for _, c := range e.Journal.Closures {
		s := c.Subject
		if s == nil || chain.S(s, "subject_kind") != "role" || c.Cause != "CRED_ISSUER_CLOSED" {
			continue
		}
		st, sv := outpoint(chain.Mp(s, "registration"))
		if chain.S(s, "name") != name || st != rt || sv != rv || chain.S(s, "role") != role || chain.S(s, "policy_sha256") != policyHash {
			continue
		}
		cut, ok := chain.I(s, "cutoff_height")
		if !ok || evalH >= cut {
			return true
		}
	}
	return false
}

// partyOriginGate performs history-/binding-based origin detection (SL-ORIG-003) for an
// autonomous party's resolved name with forbid_ward = true.
func (e *Env) partyOriginGate(res *names.Resolution, np map[string]any, at *int64, atTime int64) string {
	oid := origin.DetectOrigin(e.V, res)
	if oid == "" {
		return ""
	}
	bundle := e.bundleFor(oid)
	if bundle == nil {
		return "ORIGIN_UNVERIFIED"
	}
	ctx, code := origin.Run(e.V, bundle, e.gateOpts(bundle, at, atTime))
	if code != "" {
		return code
	}
	if ctx.OID != oid {
		return "ORIGIN_UNVERIFIED"
	}
	if ctx.St.Ward {
		return "WARD_AUTONOMOUS_FORBIDDEN"
	}
	if !namePinEqual(np, effectivePin(ctx)) {
		return "ORIGIN_BINDING_INVALID"
	}
	return ""
}

// effectivePin is the origin's effective NamePin (active binding; effective owner policy
// after a completed cooperative handover).
func effectivePin(ctx *origin.Ctx) map[string]any {
	b := ctx.ActiveBinding
	op := ctx.St.EffectiveOwnerPolicy
	if op == nil {
		op, _ = b["owner_policy"].(map[string]any)
	}
	return map[string]any{"name": b["name"], "registration": b["registration"], "owner_policy": op}
}

// ---- ward party ----

func (e *Env) verifyWardAssent(contract map[string]any, cid string, party, assent, p map[string]any, o AssentOpts, atTime int64) string {
	ctx, code := e.wardContext(party, o.AnchorHeight, atTime)
	if code != "" {
		return code
	}
	if !ctx.St.Ward {
		// emancipated / autonomous origin: a ward-mode party carries no static signing_policy
		if _, ga := assent["guardian_approvals"]; ga {
			return "GUARDIAN_QUORUM_UNMET"
		}
		return "CONTRACT_ASSENT_INVALID"
	}
	if code := bindWardParty(ctx, party); code != "" {
		return code
	}
	if code := e.verifyWardApprovals(ctx, assent, "contract_assent", o.AnchorHeight); code != "" {
		return code
	}
	if pn, has := p["party_name"]; has && pn != ctx.ActiveBinding["name"] {
		return "CONTRACT_ASSENT_INVALID"
	}
	if !o.live() && !e.wardAssentAnchored(contract, cid, assent, o) {
		return "CONTRACT_ASSENT_INVALID"
	}
	return ""
}

// wardContext verifies the ward party's own origin bundle (keyed by ward_origin_id) at
// h_anchor (or tip).
func (e *Env) wardContext(party map[string]any, at *int64, atTime int64) (*origin.Ctx, string) {
	oid := chain.S(party, "ward_origin_id")
	bundle := e.bundleFor(oid)
	if bundle == nil {
		return nil, "ORIGIN_UNVERIFIED"
	}
	ctx, code := origin.Run(e.V, bundle, e.gateOpts(bundle, at, atTime))
	if code != "" {
		return ctx, code
	}
	if ctx.OID != oid {
		return ctx, "ORIGIN_UNVERIFIED"
	}
	return ctx, ""
}

// bindWardParty binds party.name_pin to the origin's effective binding (ORIGIN_BINDING_INVALID).
func bindWardParty(ctx *origin.Ctx, party map[string]any) string {
	if !namePinEqual(chain.Mp(party, "name_pin"), effectivePin(ctx)) {
		return "ORIGIN_BINDING_INVALID"
	}
	return ""
}

// verifyWardApprovals runs the SL-ORIG-006 precedence and the persisted guardian role
// closure check (CRED_ISSUER_CLOSED) for every approving guardian.
func (e *Env) verifyWardApprovals(ctx *origin.Ctx, env map[string]any, class string, at *int64) string {
	if code := ctx.VerifyApprovals(env, origin.ApprovalOpts{EventClass: class, AnchorHeight: at}); code != "" {
		return code
	}
	evalH := e.V.TipHeight()
	if at != nil {
		evalH = *at
	}
	for _, x := range chain.A(env, "guardian_approvals") {
		em, _ := x.(map[string]any)
		slot, _ := chain.I(em, "slot")
		st := ctx.Slots[slot]
		if st == nil {
			continue
		}
		pol := chain.Mp(chain.Mp(em, "signatures"), "policy")
		if e.roleClosed(chain.S(st.Guardian, "name"), chain.Mp(st.Guardian, "registration"), "grant", names.PolicyHash(pol), evalH) {
			return "CRED_ISSUER_CLOSED"
		}
	}
	return ""
}

// wardAssentAnchored implements SPEC-05 §2.2 item 3: (a) contract.assent_output spent by the
// confirmed 0x07 contract anchor tx, or (b) a confirmed 0x01/0x02 anchor committing
// content_addr(assent) at h_assent <= h_anchor.
func (e *Env) wardAssentAnchored(contract map[string]any, cid string, assent map[string]any, o AssentOpts) bool {
	v := e.V
	h := *o.AnchorHeight
	if ao := chain.Mp(contract, "assent_output"); ao != nil && o.ContractAnchorTxid != "" {
		if ah, ok := v.Confirmed(o.ContractAnchorTxid); ok && ah <= h {
			tx := v.Tx(o.ContractAnchorTxid)
			f, _ := slnkFrame(tx)
			at, av := outpoint(ao)
			if f != nil && f.Action == 0x07 && hexOf(f.Commitment) == cid && spendsOutpoint(tx, at, av) && e.sealScriptMatches(ao) {
				return true
			}
		}
	}
	if o.AssentAnchorTxid != "" {
		ah, ok := v.Confirmed(o.AssentAnchorTxid)
		if !ok || ah > h {
			return false
		}
		f, _ := slnkFrame(v.Tx(o.AssentAnchorTxid))
		if f == nil {
			return false
		}
		ca := wire.ContentAddr(assent)
		switch f.Action {
		case 0x01:
			return bytesEq(f.Commitment, ca)
		case 0x02:
			mp, err := merkle.ParseMerkleProof(o.AssentBatchProof)
			if err != nil || !bytesEq(mp.LeafDigest, ca) {
				return false
			}
			root, err := merkle.VerifyBatchProof(mp)
			return err == nil && bytesEq(root, f.Commitment)
		}
	}
	return false
}

// sealScriptMatches checks the seal creation output exists with the compiled ScriptPolicy.
func (e *Env) sealScriptMatches(seal map[string]any) bool {
	txid, vout := outpoint(seal)
	got, ok := e.V.OutputScript(txid, vout)
	if !ok {
		return false
	}
	want, _, err := ledger.CompilePolicy(chain.Mp(seal, "script_policy"))
	return err == nil && hex.EncodeToString(got) == hex.EncodeToString(want)
}

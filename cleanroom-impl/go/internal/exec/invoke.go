// Package exec implements the effect-executor invocation admission pipeline
// (SPEC-06 §4 Steps 1-12, SL-GRNT-012) and two-phase settlement (SPEC-06 §2.2).
package exec

import (
	"encoding/hex"
	"encoding/json"
	"strconv"

	"seallink-cleanroom/internal/authz"
	"seallink-cleanroom/internal/chain"
	"seallink-cleanroom/internal/journal"
	"seallink-cleanroom/internal/names"
	"seallink-cleanroom/internal/origin"
	"seallink-cleanroom/internal/registry"
	"seallink-cleanroom/internal/schema"
	"seallink-cleanroom/internal/wire"
)

// Opts is the local executor/verifier configuration.
type Opts struct {
	Modules             map[string]bool
	AllowedFido2Origins []string
	OperatorMinDepth    int64
	AllowWindowOnly     bool
	RequireBracket      bool
	TrustedPins         []any
	MaxHistorySteps     int64
	MaxAutomatonSteps   int64
	PinnedNetwork       string
	PinnedGenesis       string
}

// Request is one verify_invocation call.
type Request struct {
	V           *chain.View
	J           *journal.Journal
	O           Opts
	Cfg         map[string]any // executor_cfg
	Bundle      map[string]any
	Inv         map[string]any
	ActualMeta  map[string]any
	HasMeta     bool
	RawMessage  []byte
	HasRaw      bool
	UseTxid     string
	WriteRace   string // "" | "fenced" | "lost" | "value_error"
	DecisionNow *int64
	// ContractCheck optionally overrides the package-level Step 8 contract hook for this
	// request (federation / bearer-session per-use checks use narrower Step 8 rules).
	ContractCheck func(v *chain.View, r *Request, grant map[string]any, grantEnv map[string]any) string
}

// Result of admission.
type Result struct {
	Verdict     string // ADMIT | REFUSE | UNCERTAIN
	Code        string
	InvID       string
	Reservation map[string]any
	Cached      map[string]any
	Leaf, Root  map[string]any // grant payloads
	LeafEnv     map[string]any
	RootID      string
	LeafID      string
	Detail      string
}

func refuse(c string) Result { return Result{Verdict: "REFUSE", Code: c} }

type state struct {
	r              *Request
	v              *chain.View
	invP           map[string]any
	invID          string
	action         string
	actReg         map[string]any
	now            int64
	grants         []map[string]any // envelopes along proof_path
	payloads       []map[string]any
	ids            []string
	root           map[string]any
	leaf           map[string]any
	rootRes        *names.Resolution
	originSt       *origin.Status
	originCtx      *origin.Ctx
	ward           bool
	cap            map[string]any // matched capability
	tmplCap        map[string]any
	group          map[string]any
	ordinalRange   map[string]any
	anchorH        []int64
	contract       map[string]any
	framework      map[string]any
	recipientEntry map[string]any
	idMismatch     bool
	useTxid        string
}

func pnum(m map[string]any, k string) int64 { i, _ := chain.I(m, k); return i }

func (s *state) profile() chain.Profile {
	if p, ok := chain.Profiles[s.v.Network()]; ok {
		return p
	}
	return chain.Profiles["main"]
}

func (s *state) depth(p map[string]any) int64 {
	d := pnum(p, "min_depth")
	if d < 1 {
		d = 1
	}
	if s.r.O.OperatorMinDepth > d {
		d = s.r.O.OperatorMinDepth
	}
	return d
}

// Verify runs the full SPEC-06 §4 admission and appends the Phase-1 reservation.
func Verify(r *Request) Result {
	s := &state{r: r, v: r.V}
	res := s.run()
	res.InvID = s.invID
	if len(s.payloads) > 0 {
		res.Leaf = s.leaf
		res.Root = s.root
		res.LeafID = s.ids[len(s.ids)-1]
		res.RootID = s.ids[0]
		res.LeafEnv = s.grants[len(s.grants)-1]
	}
	return res
}

func (s *state) run() Result {
	r := s.r
	// Step 1: invocation wire
	w := wire.VerifyObject(r.Inv, &wire.Options{Modules: r.O.Modules, AllowedFido2Origins: r.O.AllowedFido2Origins, ExpectedType: "seallink-invocation/1"})
	if w.Code != "" {
		return refuse(w.Code)
	}
	s.invP = w.Payload
	s.invID = hex.EncodeToString(wire.ObjectID(r.Inv))
	s.action = chain.S(s.invP, "action")
	s.actReg = registry.Get().Actions[s.action]
	if prof := chain.Mp(chain.Mp(r.Cfg, "action_profiles"), s.action); s.actReg == nil && prof != nil {
		s.actReg = prof
	}
	if s.actReg != nil {
		if as := chain.S(s.actReg, "args_schema"); as != "" && !schema.Valid(as, s.invP["arguments"]) {
			return refuse("WIRE_MEMBER")
		}
	}
	// Step 2
	if s.v == nil {
		return refuse("CHAIN_UNHEALTHY")
	}
	s.now = s.v.Now()
	iat, exp := pnum(s.invP, "iat"), pnum(s.invP, "exp")
	if !(iat <= s.now && s.now < exp) {
		return refuse("INVOKE_TIME_INVALID")
	}
	ex := chain.Mp(s.invP, "executor")
	if chain.S(ex, "name") != chain.S(r.Cfg, "name") || chain.S(ex, "key") != chain.S(r.Cfg, "key") {
		return refuse("GRANT_EXECUTOR_MISMATCH")
	}
	// Step 3a: presented bundle wire
	if c := s.loadGrants(); c != "" {
		return refuse(c)
	}
	// Step 3b: early recipient authentication (key / group)
	rec := chain.Mp(s.leaf, "recipient")
	mode := chain.S(rec, "mode")
	if mode == "key" || mode == "group" {
		if c := s.checkKeyRecipient(rec); c != "" {
			return refuse(c)
		}
		if out, done := s.replayCheck(); done {
			return out
		}
	}
	// Step 4: consistent chain observation
	rc := 1
	if s.actReg != nil {
		if n, ok := chain.I(s.actReg, "risk_class"); ok {
			rc = int(n)
		}
	}
	if c := s.v.CheckObservation(chain.ObsConfig{PinnedNetwork: r.O.PinnedNetwork, PinnedGenesis: r.O.PinnedGenesis, RequireBracket: r.O.RequireBracket, RiskClass: rc}); c != "" {
		return refuse(c)
	}
	if c := s.chainIDs(); c != "" {
		return refuse(c)
	}
	if s.idMismatch {
		return refuse("WIRE_MEMBER")
	}
	// Step 5: journal continuity
	if r.J != nil {
		if (r.J.Network != "" && r.J.Network != s.v.Network()) || (r.J.Genesis != "" && r.J.Genesis != s.v.Genesis()) {
			return refuse("CHAIN_MISMATCH")
		}
		if c := r.J.CheckContinuity(); c != "" {
			return refuse(c)
		}
	}
	// Step 6: durable closures
	if c := s.closures(); c != "" {
		return refuse(c)
	}
	// Step 7: issuer identity, origin and guardianship
	if c := s.issuer(); c != "" {
		return refuse(c)
	}
	// Step 8: contract and framework
	if c := s.contracts(); c != "" {
		return refuse(c)
	}
	// Step 9: re-delegation
	if len(s.payloads) == 2 {
		if c := s.delegation(); c != "" {
			return refuse(c)
		}
	}
	// Step 10: window, revocation seal, executor binding
	if c := s.windowSealExecutor(); c != "" {
		return refuse(c)
	}
	// Step 11
	if mode == "name" {
		if c := s.namedRecipient(rec); c != "" {
			return refuse(c)
		}
		if out, done := s.replayCheck(); done {
			return out
		}
	}
	if c := s.actionTargetConstraints(); c != "" {
		return refuse(c)
	}
	// Step 12
	return s.recheckAndReserve()
}

func (s *state) loadGrants() string {
	r := s.r
	byID := map[string]map[string]any{}
	var ordered []map[string]any
	for _, g := range chain.A(r.Bundle, "grants") {
		gm, ok := g.(map[string]any)
		if !ok {
			continue
		}
		byID[hex.EncodeToString(wire.ObjectID(gm))] = gm
		ordered = append(ordered, gm)
	}
	pp := chain.A(s.invP, "proof_path")
	if len(pp) == 0 || len(pp) > 2 {
		return "GRANT_NOT_DELEGABLE"
	}
	for i, e := range pp {
		em, _ := e.(map[string]any)
		id := chain.S(em, "grant_id")
		g, ok := byID[id]
		if !ok {
			// SPEC-GAP: presentation-bundle matching is undocumented; fall back to positional
			// matching so chain-pin mismatches surface at Step 4b (d7-grant-chain-mismatch-refuse).
			if i < len(ordered) {
				g = ordered[i]
				s.idMismatch = true
			} else {
				return "WIRE_MEMBER"
			}
		}
		w := wire.VerifyObject(g, &wire.Options{Modules: r.O.Modules, AllowedFido2Origins: r.O.AllowedFido2Origins, ExpectedType: "seallink-grant/1"})
		if w.Code != "" {
			return w.Code
		}
		s.grants = append(s.grants, g)
		s.payloads = append(s.payloads, w.Payload)
		s.ids = append(s.ids, id)
	}
	for _, k := range []string{"contract", "framework_contract"} {
		if c, ok := r.Bundle[k].(map[string]any); ok {
			if w := wire.VerifyObject(c, &wire.Options{Modules: r.O.Modules, ExpectedType: "seallink-contract/1"}); w.Code != "" {
				return w.Code
			}
		}
	}
	s.root = s.payloads[0]
	s.leaf = s.payloads[len(s.payloads)-1]
	if _, ok := s.root["issuer"]; !ok {
		return "GRANT_NOT_DELEGABLE"
	}
	if len(s.payloads) == 2 {
		par := chain.Mp(s.leaf, "parent")
		if par == nil || chain.S(par, "grant_id") != s.ids[0] {
			return "GRANT_NOT_DELEGABLE"
		}
		if _, ok := s.root["delegate"]; !ok {
			return "GRANT_NOT_DELEGABLE"
		}
	}
	return ""
}

// expectedRecipientPolicy derives the DeviceThresholdPolicy expected for key/group recipients.
func expectedRecipientPolicy(rec map[string]any) (map[string]any, string) {
	switch chain.S(rec, "mode") {
	case "key":
		pol := map[string]any{"m": json.Number("1"), "pks": []any{rec["key"]}}
		if a, ok := rec["alg"]; ok {
			pol["alg"] = a
		}
		if rp, ok := rec["rp_id"]; ok {
			pol["rp_id"] = rp
		}
		return pol, chain.S(rec, "presence")
	case "group":
		return chain.Mp(rec, "threshold"), chain.S(rec, "presence")
	}
	return nil, ""
}

func (s *state) checkKeyRecipient(rec map[string]any) string {
	pol, presence := expectedRecipientPolicy(rec)
	sigs := chain.Mp(s.r.Inv, "signatures")
	if sigs == nil || !names.SamePolicy(chain.Mp(sigs, "policy"), pol) {
		return "WIRE_SIGNATURE"
	}
	if presence == "" {
		presence = "up"
	}
	if !wire.VerifySignatureSet(sigs, wire.Digest(s.invP), &wire.Options{AllowedFido2Origins: s.r.O.AllowedFido2Origins}, presence) {
		return "WIRE_SIGNATURE"
	}
	return ""
}

// replayCheck implements Step 3c (and its Step 11a twin for named recipients).
func (s *state) replayCheck() (Result, bool) {
	j := s.r.J
	if j == nil {
		return Result{}, false
	}
	if st, ok := j.Settlements[s.invID]; ok {
		if chain.S(st, "outcome") == "uncertain" {
			return Result{Verdict: "UNCERTAIN"}, true
		}
		if rc, ok := j.Receipts[chain.S(st, "receipt_sha256")]; ok {
			return Result{Verdict: "ADMIT", Cached: rc}, true
		}
		return refuse("INVOKE_REPLAY"), true
	}
	if _, ok := j.Reservations[s.invID]; ok {
		return Result{Verdict: "UNCERTAIN"}, true
	}
	if prev, ok := j.Nonces[chain.S(s.invP, "nonce")]; ok && prev != s.invID {
		return refuse("INVOKE_REPLAY"), true
	}
	return Result{}, false
}

func (s *state) chainIDs() string {
	check := func(p map[string]any) bool {
		if p == nil {
			return true
		}
		return chain.S(p, "genesis") == s.v.Genesis() && chain.S(p, "network") == s.v.Network()
	}
	if !check(s.invP) {
		return "CHAIN_MISMATCH"
	}
	for _, p := range s.payloads {
		if !check(p) {
			return "CHAIN_MISMATCH"
		}
	}
	for _, k := range []string{"contract", "framework_contract"} {
		if c, ok := s.r.Bundle[k].(map[string]any); ok && !check(c) {
			return "CHAIN_MISMATCH"
		}
	}
	return ""
}

func (s *state) closures() string {
	j := s.r.J
	if j == nil {
		return ""
	}
	// 6a closed grant or ancestor
	for _, id := range s.ids {
		if cause, ok := j.Closed("grant", id); ok {
			if cause == "SINGLE_USE_CONSUMED" {
				if prev, ok := j.SingleUse[id]; !ok || prev != s.invID {
					return "INVOKE_REPLAY"
				}
				continue
			}
			if cause == "GRANT_ROW_STOPPED" {
				continue
			}
			return "GRANT_CLOSED"
		}
	}
	// 6b stopped row
	if len(s.payloads) == 2 {
		par := chain.Mp(s.leaf, "parent")
		if j.RowStopped(s.ids[0], pnum(par, "ordinal")) {
			return "GRANT_ROW_STOPPED"
		}
	}
	// 6c issuer role closures
	iss := chain.Mp(s.root, "issuer")
	var roleCause string
	for _, c := range j.Closures {
		if c.Subject == nil || chain.S(c.Subject, "subject_kind") != "role" {
			continue
		}
		if chain.S(c.Subject, "name") != chain.S(iss, "name") || chain.S(c.Subject, "role") != "grant" {
			continue
		}
		rp := chain.Mp(iss, "role_policy")
		if rp != nil && chain.S(c.Subject, "policy_sha256") != names.PolicyHash(rp) {
			continue
		}
		if c.Cause == "CRED_ISSUER_CLOSED" {
			if ch, ok := chain.I(c.Subject, "cutoff_height"); ok && s.v.TipHeight() < ch {
				continue
			}
		}
		if c.Cause == "NAME_ROLE_CHANGED" {
			if rb, ok := chain.I(c.Subject, "retired_before_height"); ok {
				rh := s.recentHeight(s.root)
				if rh >= rb {
					continue
				}
			}
		}
		if c.Cause == "CRED_ISSUER_CLOSED" || roleCause == "" {
			roleCause = c.Cause
		}
	}
	if roleCause != "" {
		return roleCause
	}
	// 6d contracts, credentials, origin, slots, seals
	if cid := chain.S(s.root, "contract_id"); cid != "" {
		if _, ok := j.Closed("contract", cid); ok {
			return "SEAL_SPENT"
		}
	}
	if fc, ok := s.r.Bundle["framework_contract"].(map[string]any); ok {
		if _, ok := j.Closed("contract", hex.EncodeToString(wire.ObjectID(fc))); ok {
			return "SEAL_SPENT"
		}
	}
	if c, ok := s.r.Bundle["contract"].(map[string]any); ok {
		if fid := chain.S(c, "framework_id"); fid != "" {
			if _, ok := j.Closed("contract", fid); ok {
				return "SEAL_SPENT"
			}
		}
	}
	for _, p := range s.payloads {
		seal := chain.Mp(chain.Mp(p, "revocation"), "seal")
		if seal != nil {
			t, v := chain.S(seal, "txid"), pnum(seal, "vout")
			if j.SealClosed(t, v) {
				return "SEAL_SPENT"
			}
		}
	}
	return ""
}

func (s *state) recentHeight(p map[string]any) int64 {
	h, _ := chain.I(chain.Mp(s.v.M, "blocks"), chain.S(p, "recent_block"))
	return h
}

func (s *state) issuer() string {
	iss := chain.Mp(s.root, "issuer")
	name := chain.S(iss, "name")
	res, code := names.Resolve(s.v, name, names.Opts{ExpectedRegistration: chain.Mp(iss, "registration"), MaxHistorySteps: s.r.O.MaxHistorySteps, RequireWriter: true, Profile: s.profile(), HasOriginBundle: s.r.Bundle["origin_bundle"] != nil || s.r.Bundle["origin_bundles_by_oid"] != nil})
	if code != "" {
		return code
	}
	s.rootRes = res
	if !names.SamePolicy(iss["owner_policy"], res.OwnerPolicy) {
		return "NAME_OWNER_MISMATCH"
	}
	// origin detection & ward status
	oid := origin.DetectOrigin(s.v, res)
	_, hasGC := s.root["guardian_context"]
	if oid == "" && hasGC {
		// autonomous issuer presenting a (foreign) ward quorum: its authoritative signer is
		// link.grant, which guardian_approvals[] can never satisfy.
		return "WIRE_SIGNATURE"
	}
	if oid != "" || hasGC {
		bundle, _ := s.r.Bundle["origin_bundle"].(map[string]any)
		if bundle == nil && oid != "" {
			bundle, _ = chain.Mp(s.r.Bundle, "origin_bundles_by_oid")[oid].(map[string]any)
		}
		if bundle == nil {
			if oid == "" {
				return "WIRE_SIGNATURE"
			}
			return "ORIGIN_UNVERIFIED"
		}
		ctx, code := origin.Run(s.v, bundle, origin.GateOpts{TrustedPins: s.r.O.TrustedPins, Journal: s.r.J, OperatorMinDepth: s.r.O.OperatorMinDepth, MaxAutomatonSteps: s.r.O.MaxAutomatonSteps, MaxHistorySteps: s.r.O.MaxHistorySteps})
		if code != "" {
			return code
		}
		if oid != "" && ctx.OID != oid {
			return "ORIGIN_UNVERIFIED"
		}
		ab := ctx.ActiveBinding
		if chain.S(ab, "name") != name || !names.SamePolicy(chain.Mp(ab, "registration"), chain.Mp(iss, "registration")) {
			return "ORIGIN_BINDING_INVALID"
		}
		s.originCtx = ctx
		s.originSt = ctx.St
		s.ward = ctx.St.Ward
		if s.ward {
			rh := s.recentHeight(s.root)
			return ctx.VerifyApprovals(s.grants[0], origin.ApprovalOpts{EventClass: origin.DeriveGrantClass(s.root), RecentHeight: &rh})
		}
		if hasGC {
			return "WIRE_SIGNATURE"
		}
	}
	// autonomous: link.grant continuity, 0x0b, role policy binding
	var rhp *int64
	if rh, ok := chain.I(chain.Mp(s.v.M, "blocks"), chain.S(s.root, "recent_block")); ok {
		rhp = &rh
	}
	if rp := chain.Mp(iss, "role_policy"); rp != nil {
		bs := authz.Breaks(res, s.v.Genesis(), authz.CandidatePolicies(res, rp))
		if hc, ok := authz.MinHC(bs, "grant", names.PolicyHash(rp)); ok && s.v.TipHeight() >= hc {
			if s.r.J != nil {
				subj := map[string]any{"subject_kind": "role", "name": res.Name, "registration": res.Registration, "role": "grant", "policy_sha256": names.PolicyHash(rp), "cutoff_height": jnum(hc)}
				s.r.J.AddClosure(subj, "CRED_ISSUER_CLOSED", s.now, map[string]any{"observed_height": jnum(s.v.TipHeight())})
			}
			return "CRED_ISSUER_CLOSED"
		}
	} // authenticate root_grant against the historical link.grant (at recent_block) BEFORE any
	// durable role closure (SPEC-06 §4 Step 7a).
	if rhp != nil {
		hp, hu := res.RoleAt("grant", *rhp)
		if hu != nil && hp.Present && !hp.Bad {
			var hist map[string]any
			if hp.Key != "" {
				hist = names.SingleKeyPolicy(hp.Key)
			} else if rp := chain.Mp(iss, "role_policy"); rp != nil && names.PolicyHash(rp) == hp.PinHash {
				hist = rp
			}
			if hist == nil || !names.SamePolicy(chain.Mp(chain.Mp(s.grants[0], "signatures"), "policy"), hist) {
				return "WIRE_SIGNATURE"
			}
		}
	}

	code = ""
	if rhp != nil {
		code = res.Continuity("grant", *rhp)
	}
	if code == "" {
		code = res.MempoolRoleCheck("grant")
	}
	var pol map[string]any
	if code == "" {
		pol, code = res.RolePolicy("grant", chain.Mp(iss, "role_policy"), nil)
	}
	if code == "NAME_ROLE_CHANGED" {
		s.writeRoleClosure(res, chain.Mp(iss, "role_policy"))
	}
	if code != "" {
		return code
	}
	sigs := chain.Mp(s.grants[0], "signatures")
	if !names.SamePolicy(chain.Mp(sigs, "policy"), pol) {
		return "WIRE_SIGNATURE"
	}
	return ""
}

func (s *state) writeRoleClosure(res *names.Resolution, pol map[string]any) {
	if s.r.J == nil || pol == nil {
		return
	}
	retired := s.v.TipHeight() + 1
	rh := s.recentHeight(s.root)
	for _, u := range res.Updates {
		if u.Height > rh {
			retired = u.Height
			break
		}
	}
	subj := map[string]any{"subject_kind": "role", "name": res.Name, "registration": res.Registration, "role": "grant", "policy_sha256": names.PolicyHash(pol), "retired_before_height": json.Number(strconv.FormatInt(retired, 10))}
	s.r.J.AddClosure(subj, "NAME_ROLE_CHANGED", s.now, nil)
}

package sessions

import (
	"encoding/hex"
	"math/big"
	"strings"
	"sync"

	"seallink-cleanroom/internal/chain"
	"seallink-cleanroom/internal/constraints"
	"seallink-cleanroom/internal/exec"
	"seallink-cleanroom/internal/schema"
	"seallink-cleanroom/internal/wire"
)

// UseInput is one unsigned in-session request (SPEC-06 §5 item 2).
type UseInput struct {
	Token     any
	Slot      string
	Action    any
	Target    any
	Args      any
	GrantEnv  map[string]any // current backing (leaf) grant envelope
	ParentEnv map[string]any // depth-2 parent grant envelope
	// ContractEnv / FrameworkEnv / Disclosed are the live contract presentation.
	ContractEnv  map[string]any
	FrameworkEnv map[string]any
	Disclosed    map[string]any
}

// UseResult is the outcome of verify_bearer_session.
type UseResult struct {
	Code   string
	Entry  map[string]any // appended session-use entry
	Debits []any
	Detail string // diagnostic only (raw code of the failing phase)
}

func refuse(c string) UseResult { return UseResult{Code: c, Detail: site()} }

// chainPhase maps a refusal of the live §4 backing-grant re-verification (issuer link.grant,
// role closures, 0x0b, origin / ward status, durable closures, delegation incl. stop coin,
// height / calendar windows, issuance anchor, live seals) to SESSION_INVALID: the bearer
// session is no longer backed. Journal continuity codes and the profile / contract
// configuration codes the spec names explicitly keep their identity.
func chainPhase(code string) string {
	switch code {
	case "JOURNAL_LOST", "JOURNAL_FENCED", "CONTRACT_CONFIG_MISMATCH", "CONTRACT_TERMS_MISMATCH":
		return code
	}
	return "SESSION_INVALID"
}

// Use implements verify_bearer_session: format gate, chain freshness for the action's risk
// class, constant-time token lookup, session state / expiry / slot binding, mandatory live
// §4 re-verification of the current grant_env (+ parent_grant_env, contract_env), executor
// binding, argument schema, capability match + where predicates, required_quotas, and the
// atomic `session-use` debit of the matched capability's session quotas.
func Use(req *exec.Request, in *UseInput) UseResult {
	if !enabled(req) {
		return refuse("ACTION_UNSUPPORTED")
	}
	token, _ := in.Token.(string)
	if !TokenOK(token) {
		return refuse("SESSION_INVALID")
	}
	action, _ := in.Action.(string)
	target, _ := in.Target.(string)
	args, argsOK := in.Args.(map[string]any)
	if action == "" || target == "" || !argsOK {
		return refuse("SESSION_INVALID")
	}
	v, j := req.V, req.J
	if v == nil {
		return refuse("CHAIN_UNHEALTHY")
	}
	reg := actionReg(req.Cfg, action)
	if c := v.CheckObservation(chain.ObsConfig{PinnedNetwork: req.O.PinnedNetwork, PinnedGenesis: req.O.PinnedGenesis, RequireBracket: req.O.RequireBracket, RiskClass: riskClass(reg)}); c != "" {
		return refuse(c)
	}
	if j == nil {
		return refuse("JOURNAL_LOST")
	}
	if c := j.CheckContinuity(); c != "" {
		return refuse(c)
	}
	now := v.Now()
	s := Load(j).ByToken(token)
	if s == nil || s.Closed || now >= s.Exp || s.Slot != in.Slot {
		return refuse("SESSION_INVALID")
	}
	// live grant_env (+ parent_grant_env for depth-2 backing grants)
	if in.GrantEnv == nil || hex.EncodeToString(wire.ObjectID(in.GrantEnv)) != s.GrantID {
		return refuse("SESSION_INVALID")
	}
	leafP := chain.Mp(in.GrantEnv, "payload")
	grants := []any{in.GrantEnv}
	pp := s.ProofPath
	if par := chain.Mp(leafP, "parent"); par != nil {
		if in.ParentEnv == nil {
			return refuse("SESSION_INVALID")
		}
		pid := hex.EncodeToString(wire.ObjectID(in.ParentEnv))
		if chain.S(par, "grant_id") != pid {
			return refuse("SESSION_INVALID")
		}
		grants = []any{in.ParentEnv, in.GrantEnv}
		if pp == nil {
			pp = []any{map[string]any{"grant_id": pid}, map[string]any{"grant_id": s.GrantID}}
		}
	} else if pp == nil {
		pp = []any{map[string]any{"grant_id": s.GrantID}}
	}
	if len(pp) != len(grants) {
		return refuse("SESSION_INVALID")
	}
	for i, g := range grants {
		em, _ := pp[i].(map[string]any)
		if chain.S(em, "grant_id") != hex.EncodeToString(wire.ObjectID(g.(map[string]any))) {
			return refuse("SESSION_INVALID")
		}
	}
	rootP := chain.Mp(grants[0].(map[string]any), "payload")
	// root issuer link.grant is re-resolved at the persisted root_recent_height
	if s.HasRRH {
		if h, ok := chain.I(chain.Mp(v.M, "blocks"), chain.S(rootP, "recent_block")); !ok || h != s.RRH {
			return refuse("SESSION_INVALID")
		}
	}
	cid := chain.S(leafP, "contract_id")
	if cid == "" {
		cid = chain.S(rootP, "contract_id")
	}
	if cid != "" && in.ContractEnv == nil {
		return refuse("SESSION_INVALID")
	}
	bundle := map[string]any{"grants": grants}
	for _, k := range []string{"manifests", "origin_bundle", "origin_bundles_by_oid"} {
		if x, ok := req.Bundle[k]; ok && x != nil {
			bundle[k] = x
		}
	}
	if in.ContractEnv != nil {
		bundle["contract"] = in.ContractEnv
	}
	if in.FrameworkEnv != nil {
		bundle["framework_contract"] = in.FrameworkEnv
	}
	if in.Disclosed != nil {
		bundle["disclosed_clauses"] = in.Disclosed
	}
	r := *req
	r.Bundle = bundle
	br := &exec.BackingRequest{V: &r, ProofPath: pp, Action: action, Target: target, Arguments: args}
	// Step 8 on use is exactly the SPEC-06 §5 item 2 live contract recheck (contract_env,
	// live contract_seal, windows, disclosed machine clauses, runtime config, framework): party
	// assents are not part of the unsigned in-session presentation.
	hook := func(_ *chain.View, rq *exec.Request, grant map[string]any, _ map[string]any) string {
		return contractCheck(rq, cid, grant, in.ContractEnv, in.FrameworkEnv, in.Disclosed, false)
	}
	var b *exec.Backing
	var code string
	withContractHook(hook, func() { b, code = exec.VerifyBacking(br) })
	execCode, c11 := "", ""
	if code != "" {
		if b != nil {
			c11 = code // §4 Steps 11b-11e (action, text ban, target authority, constraints)
		} else {
			cb := *br
			cb.SkipExecutorBinding = true
			var bb *exec.Backing
			var c2 string
			withContractHook(hook, func() { bb, c2 = exec.VerifyBacking(&cb) })
			if c2 != "" && bb == nil {
				return UseResult{Code: chainPhase(c2), Detail: "backing: " + c2}
			}
			execCode = code // executor / executor_ref / provider binding (Step 10c)
		}
	}
	if execCode != "" {
		return refuse(execCode)
	}
	if as := chain.S(reg, "args_schema"); as != "" && !schema.Valid(as, args) {
		return refuse("WIRE_MEMBER")
	}
	if c11 != "" {
		return refuse(c11)
	}
	cap := b.Cap
	if !requiredQuotasPresent(reg, target, chain.A(cap, "quotas"), s.Quotas) {
		return refuse("QUOTA_EXCEEDED")
	}
	lines, code := debitLines(&r, b, s, cap, action, args, now)
	if code != "" {
		return refuse(code)
	}
	body := map[string]any{"session_id": s.ID, "grant_id": s.GrantID, "action": action, "recorded_at": num(now), "debits": lines}
	e, code := j.Append("session-use", body)
	if code != "" {
		return refuse(code)
	}
	return UseResult{Entry: e, Debits: lines}
}

// hookMu serializes the per-call exec.ContractCheck override (runners are sequential; the
// override is restored before returning).
var hookMu sync.Mutex

func withContractHook(h func(*chain.View, *exec.Request, map[string]any, map[string]any) string, f func()) {
	hookMu.Lock()
	prev := exec.ContractCheck
	exec.ContractCheck = h
	defer func() { exec.ContractCheck = prev; hookMu.Unlock() }()
	f()
}

// debitLines plans the atomic session-use debits: ONLY the session.quotas entries belonging
// to the matched capability, per quota in `session -> own -> [row]` order; seconds-window
// clock regression first (QUOTA_CLOCK_REGRESSION), then every account ceiling (QUOTA_EXCEEDED).
func debitLines(req *exec.Request, b *exec.Backing, s *Session, cap map[string]any, action string, args map[string]any, now int64) ([]any, string) {
	v, j := req.V, req.J
	tip := v.TipHeight()
	leafID := b.IDs[len(b.IDs)-1]
	child := len(b.IDs) == 2
	capQ := map[string]map[string]any{}
	for _, q := range chain.A(cap, "quotas") {
		qm, _ := q.(map[string]any)
		if _, dup := capQ[quotaQK(qm)]; !dup {
			capQ[quotaQK(qm)] = qm
		}
	}
	// row ceilings come from the parent template capability the matched capability narrows
	// (within the delegate group holding parent.ordinal); fallback: the own ceiling.
	rowMax := map[string]*big.Int{}
	if child {
		if gm := groupOf(chain.Mp(b.Root, "delegate"), pnum(chain.Mp(b.Leaf, "parent"), "ordinal")); gm != nil {
			for _, c := range chain.A(chain.Mp(gm, "template"), "capabilities") {
				tm, _ := c.(map[string]any)
				if !constraints.CapabilityNarrows(cap, tm) {
					continue
				}
				for _, q := range chain.A(tm, "quotas") {
					qm, _ := q.(map[string]any)
					if _, ok := rowMax[quotaQK(qm)]; !ok {
						rowMax[quotaQK(qm)] = u64(qm["max"])
					}
				}
				break
			}
		}
	}
	type plan struct {
		line map[string]any
		amt  *big.Int
		max  *big.Int
		used int64
	}
	var plans []plan
	var lines []any
	ord := pnum(chain.Mp(b.Leaf, "parent"), "ordinal")
	for _, q := range s.Quotas {
		sq, _ := q.(map[string]any)
		qk := quotaQK(sq)
		cq, ok := capQ[qk]
		if !ok {
			continue // belongs to another capability
		}
		w := chain.S(sq, "window")
		if strings.HasPrefix(w, "seconds:") {
			if wm, ok := Watermark(j, qk); ok && now < wm {
				return nil, "QUOTA_CLOCK_REGRESSION"
			}
		}
		amt, ok := reserveAmount(chain.S(sq, "kind"), chain.S(sq, "unit"), action, args)
		if !ok || amt == nil {
			return nil, "QUOTA_EXCEEDED"
		}
		mk := func(acct, gid string, anchor int64) map[string]any {
			l := map[string]any{"account": acct, "grant_id": gid, "quota_kind": sq["kind"], "resource": sq["resource"], "unit": sq["unit"], "window": w,
				"bucket_id": bucketID(w, anchor, tip, now), "amount": amt.String()}
			return l
		}
		sl := mk("session", leafID, pnum(b.Leaf, "not_before_height"))
		plans = append(plans, plan{sl, amt, u64(sq["max"]), SessionUsed(j, s.ID, qk, chain.S(sl, "bucket_id"))})
		ol := mk("own", leafID, pnum(b.Leaf, "not_before_height"))
		plans = append(plans, plan{ol, amt, u64(cq["max"]), AccountUsed(j, ol)})
		lines = append(lines, sl, ol)
		if child {
			rl := mk("row", b.IDs[0], pnum(b.Root, "not_before_height"))
			rl["row_ordinal"] = num(ord)
			m := rowMax[qk]
			if m == nil {
				m = u64(cq["max"])
			}
			plans = append(plans, plan{rl, amt, m, AccountUsed(j, rl)})
			lines = append(lines, rl)
		}
	}
	for _, pl := range plans {
		if pl.max == nil || new(big.Int).Add(big.NewInt(pl.used), pl.amt).Cmp(pl.max) > 0 {
			return nil, "QUOTA_EXCEEDED"
		}
	}
	if lines == nil {
		lines = []any{}
	}
	return lines, ""
}

// groupOf returns the delegate group whose coin ranges hold the 1-based ordinal.
func groupOf(del map[string]any, ordinal int64) map[string]any {
	cur := int64(0)
	for _, g := range chain.A(del, "groups") {
		gm, _ := g.(map[string]any)
		for _, r := range chain.A(gm, "ranges") {
			rm, _ := r.(map[string]any)
			cnt := pnum(rm, "count")
			if ordinal > cur && ordinal <= cur+cnt {
				return gm
			}
			cur += cnt
		}
	}
	return nil
}

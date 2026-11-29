package exec

import (
	"encoding/hex"
	"encoding/json"
	"math/big"
	"strconv"
	"strings"

	"seallink-cleanroom/internal/chain"
	"seallink-cleanroom/internal/constraints"
	"seallink-cleanroom/internal/ledger"
	"seallink-cleanroom/internal/names"
	"seallink-cleanroom/internal/registry"
	"seallink-cleanroom/internal/wire"
)

func jnum(i int64) json.Number { return json.Number(strconv.FormatInt(i, 10)) }

func regActions() map[string]map[string]any { return registry.Get().Actions }

func quotaKey(q map[string]any) string {
	return chain.S(q, "kind") + "|" + chain.S(q, "resource") + "|" + chain.S(q, "unit") + "|" + chain.S(q, "window")
}

func u64(v any) *big.Int {
	n, ok := constraints.Uint64Str(v)
	if !ok {
		return nil
	}
	return n
}

// locateRow finds the group and range holding 1-based ordinal across delegate.groups.
func locateRow(del map[string]any, ordinal int64) (map[string]any, map[string]any, int64) {
	cur := int64(0)
	for _, g := range chain.A(del, "groups") {
		gm, _ := g.(map[string]any)
		for _, r := range chain.A(gm, "ranges") {
			rm, _ := r.(map[string]any)
			cnt := pnum(rm, "count")
			if ordinal > cur && ordinal <= cur+cnt {
				return gm, rm, ordinal - cur - 1
			}
			cur += cnt
		}
	}
	return nil, nil, 0
}

func (s *state) rowCoin() [2]any {
	del := chain.Mp(s.root, "delegate")
	ord := pnum(chain.Mp(s.leaf, "parent"), "ordinal")
	_, rm, off := locateRow(del, ord)
	if rm == nil {
		return [2]any{"", int64(-1)}
	}
	return [2]any{chain.S(rm, "txid"), pnum(rm, "first") + off}
}

func (s *state) delegation() string {
	root, child := s.root, s.leaf
	del := chain.Mp(root, "delegate")
	if del == nil {
		return "GRANT_NOT_DELEGABLE"
	}
	if _, ok := child["delegate"]; ok {
		return "GRANT_NOT_DELEGABLE"
	}
	if c := s.parentChecks(); c != "" {
		return c
	}
	ord := pnum(chain.Mp(child, "parent"), "ordinal")
	gm, rm, off := locateRow(del, ord)
	if gm == nil {
		return "GRANT_ROW_INVALID"
	}
	s.group = gm
	s.ordinalRange = rm
	// row coin pre-confirmed <= parent.recent_block and matching P2WPKH
	rowTx := chain.S(rm, "txid")
	rh, ok := s.v.Confirmed(rowTx)
	if !ok {
		return "GRANT_ROW_INVALID"
	}
	if rh > s.recentHeight(root) {
		return "GRANT_ROW_INVALID"
	}
	spk, ok := s.v.OutputScript(rowTx, pnum(rm, "first")+off)
	want, _, err := ledger.CompilePolicy(chain.Mp(rm, "script_policy"))
	if !ok || err != nil || hex.EncodeToString(spk) != hex.EncodeToString(want) {
		return "GRANT_ROW_INVALID"
	}
	tmpl := chain.Mp(gm, "template")
	// stop coin live
	if st := chain.S(rm, "stop_txid"); st != "" {
		stop := map[string]any{"txid": st, "vout": jnum(pnum(rm, "stop_first") + off), "script_policy": rm["stop_script_policy"]}
		r := s.v.EvaluateSeal(stop, s.r.O.OperatorMinDepth)
		switch r.Code {
		case "":
		case "SEAL_SPENT":
			if s.r.J != nil {
				s.r.J.AddClosure(map[string]any{"subject_kind": "row", "grant_id": s.ids[0], "ordinal": jnum(ord)}, "GRANT_ROW_STOPPED", s.now, nil)
			}
			return "GRANT_ROW_STOPPED"
		default:
			return "SEAL_UNAVAILABLE"
		}
	}
	// optional notary act
	if chain.S(tmpl, "notary_mode") == "required_act" {
		if c := s.notaryRequired(tmpl, del, ord); c != "" {
			return c
		}
	}
	// child signatures.policy == parent.delegate.key
	sigs := chain.Mp(s.grants[1], "signatures")
	want2 := map[string]any{"m": jnum(1), "pks": []any{del["key"]}}
	if !names.SamePolicy(chain.Mp(sigs, "policy"), want2) {
		return "WIRE_SIGNATURE"
	}
	// mechanical child narrowing
	if chain.S(child, "genesis") != chain.S(root, "genesis") || chain.S(child, "contract_id") != chain.S(root, "contract_id") {
		return "GRANT_CHILD_WIDER"
	}
	if !names.SamePolicy(child["executor"], tmpl["executor"]) {
		return "GRANT_CHILD_WIDER"
	}
	rv := chain.Mp(child, "revocation")
	if chain.S(rv, "mode") != "seal" {
		return "GRANT_CHILD_WIDER"
	}
	sp := chain.Mp(chain.Mp(rv, "seal"), "script_policy")
	csk := chain.S(del, "child_seal_key")
	switch chain.S(sp, "kind") {
	case "key":
		if chain.S(sp, "pk") != csk {
			return "GRANT_CHILD_WIDER"
		}
	case "branch":
		if chain.S(chain.Mp(sp, "keys"), "issuer") != csk {
			return "GRANT_CHILD_WIDER"
		}
	default:
		return "GRANT_CHILD_WIDER"
	}
	if pnum(child, "not_before_height") < pnum(root, "not_before_height") || pnum(child, "not_after_height") > pnum(root, "not_after_height") {
		return "GRANT_CHILD_WIDER"
	}
	if s.depthOf(child) < s.depthOf(root) {
		return "GRANT_CHILD_WIDER"
	}
	if pu, ok := chain.I(root, "not_after_unix"); ok {
		cu, ok2 := chain.I(child, "not_after_unix")
		if !ok2 || cu > pu {
			return "GRANT_CHILD_WIDER"
		}
	}
	for _, c := range chain.A(child, "capabilities") {
		cm, _ := c.(map[string]any)
		ok := false
		for _, t := range chain.A(tmpl, "capabilities") {
			tm, _ := t.(map[string]any)
			if constraints.CapabilityNarrows(cm, tm) {
				ok = true
				s.tmplCap = tm
				break
			}
		}
		if !ok {
			return "GRANT_CHILD_WIDER"
		}
	}
	return s.recipientRule(chain.Mp(tmpl, "recipient_rule"), chain.Mp(child, "recipient"))
}

func (s *state) depthOf(p map[string]any) int64 {
	d := pnum(p, "min_depth")
	if d < 1 {
		d = 1
	}
	return d
}

func presRank(p string) int {
	switch p {
	case "up":
		return 2
	case "uv":
		return 3
	}
	return 0
}

func (s *state) recipientRule(rule, rec map[string]any) string {
	switch chain.S(rule, "mode") {
	case "exact_key":
		if chain.S(rec, "mode") != "key" || chain.S(rec, "key") != chain.S(rule, "key") || chain.S(rec, "alg") != chain.S(rule, "alg") || chain.S(rec, "rp_id") != chain.S(rule, "rp_id") {
			return "GRANT_CHILD_WIDER"
		}
		if presRank(chain.S(rec, "presence")) < presRank(chain.S(rule, "presence")) {
			return "GRANT_CHILD_WIDER"
		}
	case "exact_name":
		if chain.S(rec, "mode") != "name" || chain.S(rec, "name") != chain.S(rule, "name") || !names.SamePolicy(rec["registration"], rule["registration"]) || !names.SamePolicy(rec["owner_policy"], rule["owner_policy"]) {
			return "GRANT_CHILD_WIDER"
		}
		if presRank(chain.S(rec, "min_presence")) < presRank(chain.S(rule, "min_presence")) {
			return "GRANT_CHILD_WIDER"
		}
	case "member_class":
		if chain.S(rec, "mode") != "name" {
			return "GRANT_CHILD_WIDER"
		}
		if presRank(chain.S(rec, "min_presence")) < presRank(chain.S(rule, "min_presence")) {
			return "GRANT_CHILD_WIDER"
		}
		if MemberCheck == nil || !MemberCheck(s, rule, rec) {
			return "GRANT_CHILD_WIDER"
		}
	default:
		return "GRANT_CHILD_WIDER"
	}
	return ""
}

// MemberCheck verifies member_class membership via MemberEntryProof (set by identity package).
var MemberCheck func(s *state, rule, rec map[string]any) bool

// NotaryCheck verifies a child-within-parent notary act (set by logs package).
var NotaryCheck func(v *chain.View, act any, anchorTxid string, expect map[string]any, notaries []any, notaryName string) string

func (s *state) notaryRequired(tmpl, del map[string]any, ord int64) string {
	act, ok := s.r.Bundle["notary_act"]
	if !ok {
		return "NOTARY_REQUIRED"
	}
	am, ok := act.(map[string]any)
	if !ok {
		return "NOTARY_REQUIRED"
	}
	if w := wire.VerifyObject(am, &wire.Options{ExpectedType: "seallink-notary/1"}); w.Code != "" {
		return "NOTARY_REQUIRED"
	}
	p := chain.Mp(am, "payload")
	d := chain.Mp(p, "details")
	if chain.S(p, "act_kind") != "child-within-parent" || chain.S(d, "parent_grant_id") != s.ids[0] || chain.S(d, "child_grant_id") != s.ids[1] || pnum(d, "ordinal") != ord {
		return "NOTARY_REQUIRED"
	}
	np := chain.Mp(p, "notary")
	member := false
	for _, n := range chain.A(del, "notaries") {
		nm, _ := n.(map[string]any)
		if eqPin(nm, map[string]any{"name": np["name"], "registration": np["registration"], "owner_policy": np["owner_policy"]}) {
			member = true
		}
	}
	if !member {
		return "NOTARY_REQUIRED"
	}
	if nn := chain.S(tmpl, "notary_name"); nn != "" && nn != chain.S(np, "name") {
		return "NOTARY_REQUIRED"
	}
	if NotaryCheck != nil {
		return NotaryCheck(s.v, am, chain.S(s.r.Bundle, "notary_anchor_txid"), d, chain.A(del, "notaries"), chain.S(tmpl, "notary_name"))
	}
	return ""
}

// ---- Step 12 ----

func bucketID(window string, anchorH, tip, now int64) string {
	switch {
	case window == "term":
		return "term"
	case strings.HasPrefix(window, "blocks:"):
		n, _ := strconv.ParseInt(strings.TrimPrefix(window, "blocks:"), 10, 64)
		if n <= 0 {
			return "term"
		}
		return "blk:" + strconv.FormatInt(anchorH+((tip-anchorH)/n)*n, 10)
	case strings.HasPrefix(window, "seconds:"):
		n, _ := strconv.ParseInt(strings.TrimPrefix(window, "seconds:"), 10, 64)
		if n <= 0 {
			return "term"
		}
		return "sec:" + strconv.FormatInt((now/n)*n, 10)
	}
	return "term"
}

// debit computes the profile-defined maximum debit for a quota kind (registry/constraints.json).
func debit(kind, unit, action string, args map[string]any) (*big.Int, bool) {
	get := func(k string) (*big.Int, bool) {
		v, ok := args[k]
		if !ok {
			return nil, false
		}
		n := u64(v)
		return n, n != nil
	}
	switch kind {
	case "seallink/count":
		if action == "agent/session" && unit == "starts" {
			if op := chain.S(args, "op"); op == "checkpoint" || op == "halt" {
				return big.NewInt(0), true
			}
		}
		return big.NewInt(1), true
	case "seallink/bytes":
		for _, k := range []string{"size_bytes", "max_output_bytes", "max_bytes"} {
			if _, has := args[k]; has {
				return get(k)
			}
		}
		return big.NewInt(1), true
	case "seallink/duration":
		for _, k := range []string{"max_duration_sec", "max_wall_sec"} {
			if _, has := args[k]; has {
				return get(k)
			}
		}
		return big.NewInt(1), true
	case "seallink/coins":
		return get("amount")
	case "seallink/cost":
		return get("max_cost")
	case "seallink/tokens":
		return get("max_tokens")
	}
	return nil, false
}

func (s *state) recheckAndReserve() Result {
	r := s.r
	// closed-bracket pre-effect recheck (unified decision clock)
	dnow := s.now
	if rt := chain.Mp(s.v.M, "rebracket_tip"); rt != nil {
		if c := s.v.CheckRebracket(chain.ObsConfig{PinnedNetwork: r.O.PinnedNetwork, PinnedGenesis: r.O.PinnedGenesis, RequireBracket: r.O.RequireBracket, RiskClass: s.riskClass()}); c != "" {
			return refuse(c)
		}
		if n, ok := chain.I(rt, "now"); ok {
			dnow = n
		}
	}
	if dnow >= pnum(s.invP, "exp") {
		return refuse("INVOKE_TIME_INVALID")
	}
	for _, p := range s.payloads {
		if nau, ok := chain.I(p, "not_after_unix"); ok && dnow >= nau {
			return refuse("GRANT_WINDOW_CLOSED")
		}
	}
	for _, k := range []string{"contract", "framework_contract"} {
		if c, ok := r.Bundle[k].(map[string]any); ok {
			if nau, ok := chain.I(chain.Mp(c, "window"), "not_after_unix"); ok && dnow >= nau {
				return refuse("GRANT_WINDOW_CLOSED")
			}
		}
	}
	// required profile quotas present with exact resource == target
	target := chain.S(s.invP, "target")
	for _, rq := range chain.A(s.actReg, "required_quotas") {
		rqm, _ := rq.(map[string]any)
		found := false
		for _, q := range chain.A(s.cap, "quotas") {
			qm, _ := q.(map[string]any)
			res := chain.S(rqm, "resource")
			if res == "{target}" {
				res = target
			}
			if chain.S(qm, "kind") == chain.S(rqm, "kind") && chain.S(qm, "unit") == chain.S(rqm, "unit") && chain.S(qm, "resource") == res {
				found = true
			}
		}
		if !found {
			return refuse("QUOTA_EXCEEDED")
		}
	}
	args := chain.Mp(s.invP, "arguments")
	var lines []any
	tip := s.v.TipHeight()
	child := len(s.payloads) == 2
	for _, q := range chain.A(s.cap, "quotas") {
		qm, _ := q.(map[string]any)
		amt, ok := debit(chain.S(qm, "kind"), chain.S(qm, "unit"), s.action, args)
		if !ok {
			return refuse("QUOTA_EXCEEDED")
		}
		max := u64(qm["max"])
		w := chain.S(qm, "window")
		own := map[string]any{"account": "own", "grant_id": s.ids[len(s.ids)-1], "quota_kind": qm["kind"], "resource": qm["resource"], "unit": qm["unit"], "window": w,
			"bucket_id": bucketID(w, pnum(s.leaf, "not_before_height"), tip, dnow), "amount": amt.String()}
		if c := s.checkLine(own, amt, max); c != "" {
			return refuse(c)
		}
		lines = append(lines, own)
		if child {
			var rowMax *big.Int
			for _, t := range chain.A(s.tmplCap, "quotas") {
				tm, _ := t.(map[string]any)
				if quotaKey(tm) == quotaKey(qm) {
					rowMax = u64(tm["max"])
				}
			}
			if rowMax == nil {
				rowMax = max
			}
			row := map[string]any{"account": "row", "grant_id": s.ids[0], "row_ordinal": jnum(pnum(chain.Mp(s.leaf, "parent"), "ordinal")), "quota_kind": qm["kind"], "resource": qm["resource"], "unit": qm["unit"], "window": w,
				"bucket_id": bucketID(w, pnum(s.root, "not_before_height"), tip, dnow), "amount": amt.String()}
			if c := s.checkLine(row, amt, rowMax); c != "" {
				return refuse(c)
			}
			lines = append(lines, row)
		}
		if strings.HasPrefix(w, "seconds:") && r.J != nil {
			if wm, ok := r.J.QuotaWM[quotaKey(qm)]; ok && dnow < wm {
				return refuse("QUOTA_CLOCK_REGRESSION")
			}
		}
	}
	if lines == nil {
		lines = []any{}
	}
	body := map[string]any{"invocation_id": s.invID, "grant_id": s.ids[len(s.ids)-1], "action": s.action, "nonce": s.invP["nonce"], "expires_at": s.invP["exp"], "recorded_at": jnum(dnow), "reservations": lines}
	if chain.S(chain.Mp(s.leaf, "revocation"), "kind") == "single_use" {
		body["single_use"] = true
		body["use_txid"] = s.useTxid
	}
	if r.J != nil {
		switch r.WriteRace {
		case "fence", "fenced":
			r.J.Witness.WriteToken++
		case "drift", "lost":
			r.J.Witness.Pos += 2
		case "value_err", "value_error":
			return refuse("WIRE_SIZE")
		}
		if _, code := r.J.Append("reservation", body); code != "" {
			return refuse(code)
		}
	}
	return Result{Verdict: "ADMIT", Reservation: body}
}

func (s *state) riskClass() int {
	if n, ok := chain.I(s.actReg, "risk_class"); ok {
		return int(n)
	}
	return 1
}

func (s *state) checkLine(line map[string]any, amt, max *big.Int) string {
	if max == nil {
		return "QUOTA_EXCEEDED"
	}
	used := big.NewInt(0)
	if s.r.J != nil {
		key := lineKey(line)
		if b, ok := s.r.J.Quotas[key]; ok {
			used = big.NewInt(b.Used)
		} else if b, ok := s.r.J.Quotas[legacyKey(line)]; ok {
			used = big.NewInt(b.Used)
		}
	}
	if new(big.Int).Add(used, amt).Cmp(max) > 0 {
		return "QUOTA_EXCEEDED"
	}
	return ""
}

func lineKey(m map[string]any) string {
	acct := chain.S(m, "account")
	scope := acct + ":" + chain.S(m, "grant_id")
	if acct == "row" {
		scope += ":" + strconv.FormatInt(pnum(m, "row_ordinal"), 10)
	}
	return scope + "|" + chain.S(m, "quota_kind") + "|" + chain.S(m, "resource") + "|" + chain.S(m, "unit") + "|" + chain.S(m, "window") + "|" + chain.S(m, "bucket_id")
}

// legacyKey matches the journal dict `quotas_used` (scope, quota_key, bucket_id) serialization.
func legacyKey(m map[string]any) string {
	acct := chain.S(m, "account")
	scope := acct + ":" + chain.S(m, "grant_id")
	if acct == "row" {
		scope += ":" + strconv.FormatInt(pnum(m, "row_ordinal"), 10)
	}
	qk := chain.S(m, "quota_kind") + "|" + chain.S(m, "resource") + "|" + chain.S(m, "unit") + "|" + chain.S(m, "window")
	return scope + "|" + qk + "|" + chain.S(m, "bucket_id")
}

// R85Totals returns sum over groups of rows(g) * cap(g, q) per quota key (SPEC-06 §3 item 3).
func R85Totals(root map[string]any) map[string]int64 {
	out := map[string]int64{}
	del := chain.Mp(root, "delegate")
	for _, g := range chain.A(del, "groups") {
		gm, _ := g.(map[string]any)
		rows := int64(0)
		for _, r := range chain.A(gm, "ranges") {
			rows += pnum(r.(map[string]any), "count")
		}
		for _, c := range chain.A(chain.Mp(gm, "template"), "capabilities") {
			cm, _ := c.(map[string]any)
			for _, q := range chain.A(cm, "quotas") {
				qm, _ := q.(map[string]any)
				if m := u64(qm["max"]); m != nil {
					out[quotaKey(qm)] += rows * m.Int64()
				}
			}
		}
	}
	return out
}

// CheckDelegateParent applies the parent-only R8.5 / R8.6 delegation checks.
func CheckDelegateParent(root map[string]any) string {
	s := &state{root: root, leaf: map[string]any{"parent": map[string]any{"grant_id": "", "ordinal": jnum(1)}}}
	s.payloads = []map[string]any{root}
	return s.parentChecks()
}

// parentChecks runs the whole-parent R8.5 aggregate budget and R8.6 disjointness checks.
func (s *state) parentChecks() string {
	root := s.root
	del := chain.Mp(root, "delegate")
	// R8.5 whole-parent aggregate budget
	pools := map[string]*big.Int{}
	for _, p := range chain.A(del, "pools") {
		pm, _ := p.(map[string]any)
		pools[quotaKey(pm)] = u64(pm["max"])
	}
	rootCaps := map[string]*big.Int{}
	for _, c := range chain.A(root, "capabilities") {
		cm, _ := c.(map[string]any)
		for _, q := range chain.A(cm, "quotas") {
			qm, _ := q.(map[string]any)
			k := quotaKey(qm)
			if rootCaps[k] == nil {
				rootCaps[k] = new(big.Int)
			}
			rootCaps[k].Add(rootCaps[k], u64(qm["max"]))
		}
	}
	sums := map[string]*big.Int{}
	for _, g := range chain.A(del, "groups") {
		gm, _ := g.(map[string]any)
		rows := int64(0)
		for _, r := range chain.A(gm, "ranges") {
			rows += pnum(r.(map[string]any), "count")
		}
		caps := map[string]*big.Int{}
		for _, c := range chain.A(chain.Mp(gm, "template"), "capabilities") {
			cm, _ := c.(map[string]any)
			for _, q := range chain.A(cm, "quotas") {
				qm, _ := q.(map[string]any)
				k := quotaKey(qm)
				if caps[k] == nil {
					caps[k] = new(big.Int)
				}
				caps[k].Add(caps[k], u64(qm["max"]))
			}
		}
		for k, c := range caps {
			if sums[k] == nil {
				sums[k] = new(big.Int)
			}
			sums[k].Add(sums[k], new(big.Int).Mul(big.NewInt(rows), c))
		}
	}
	for k, sum := range sums {
		pm, ok := pools[k]
		if !ok || pm == nil {
			return "GRANT_CHILD_WIDER"
		}
		if rc, ok := rootCaps[k]; ok && pm.Cmp(rc) > 0 {
			return "GRANT_CHILD_WIDER"
		}
		if sum.Cmp(pm) > 0 {
			return "GRANT_CHILD_WIDER"
		}
	}
	// R8.6 pairwise disjoint coin ranges + parent seal & linkage
	seen := map[string]bool{}
	add := func(t string, v int64) bool {
		k := t + ":" + strconv.FormatInt(v, 10)
		if seen[k] {
			return false
		}
		seen[k] = true
		return true
	}
	ps := chain.Mp(chain.Mp(root, "revocation"), "seal")
	if ps != nil {
		add(chain.S(ps, "txid"), pnum(ps, "vout"))
		add(chain.S(ps, "txid"), pnum(ps, "vout")+1)
	}
	for _, g := range chain.A(del, "groups") {
		gm, _ := g.(map[string]any)
		for _, r := range chain.A(gm, "ranges") {
			rm, _ := r.(map[string]any)
			f, n := pnum(rm, "first"), pnum(rm, "count")
			if f+n > 1<<32 {
				return "GRANT_ROW_INVALID"
			}
			for i := int64(0); i < n; i++ {
				if !add(chain.S(rm, "txid"), f+i) {
					return "GRANT_ROW_INVALID"
				}
			}
			if st := chain.S(rm, "stop_txid"); st != "" {
				sf := pnum(rm, "stop_first")
				for i := int64(0); i < n; i++ {
					if !add(st, sf+i) {
						return "GRANT_ROW_INVALID"
					}
				}
			}
		}
	}
	return ""
}

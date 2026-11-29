package origin

import (
	"encoding/hex"

	"seallink-cleanroom/internal/chain"
	"seallink-cleanroom/internal/ledger"
	"seallink-cleanroom/internal/names"
	"seallink-cleanroom/internal/slcrypto"
)

// lineageFirst verifies the target registration lineage of a binding:
// complete history, updates[0] FIRSTUPDATE at (registration), h_fu bound, trailing script ==
// compile(owner_policy), and updates[0] committing link.origin == origin_id.
func (c *Ctx) lineageFirst(nb map[string]any, minExclusive int64, maxInclusive int64, missing string) (int64, string) {
	lin, code := names.Lineage(c.V, chain.S(nb, "name"), chain.Mp(nb, "registration"))
	if code != "" || lin == nil {
		return 0, missing
	}
	if t, _ := chain.B(lin, "history_truncated"); t {
		return 0, "ORIGIN_STATUS_INCOMPLETE"
	}
	ups := chain.A(lin, "updates")
	if len(ups) == 0 {
		return 0, missing
	}
	u0, _ := ups[0].(map[string]any)
	rt, rv := outpoint(chain.Mp(nb, "registration"))
	ut := chain.S(u0, "txid")
	uv, _ := chain.I(u0, "vout")
	hfu, ok := chain.I(u0, "confirmed_height")
	if chain.S(u0, "op") != "NAME_FIRSTUPDATE" || ut != rt || uv != rv || !ok {
		return 0, "ORIGIN_BINDING_INVALID"
	}
	if hfu <= minExclusive || hfu > maxInclusive {
		return 0, "ORIGIN_BINDING_INVALID"
	}
	spk, err := hex.DecodeString(chain.S(u0, "output_script_hex"))
	if err != nil {
		return 0, "ORIGIN_BINDING_INVALID"
	}
	ns, err := ledger.ParseNameOutput(spk)
	if err != nil {
		return 0, "ORIGIN_BINDING_INVALID"
	}
	want, _, err := ledger.CompilePolicy(chain.Mp(nb, "owner_policy"))
	if err != nil || hex.EncodeToString(want) != hex.EncodeToString(ns.Trailing) {
		return 0, "ORIGIN_BINDING_INVALID"
	}
	val, vc := names.ParseValue(ns.Value)
	if vc != "" {
		return 0, "ORIGIN_BINDING_INVALID"
	}
	l, _ := val["link"].(map[string]any)
	if chain.S(l, "origin") != c.OID {
		return 0, "ORIGIN_BINDING_INVALID"
	}
	return hfu, ""
}

func (c *Ctx) bindings() string {
	v := c.V
	nb, ok := c.Bundle["name_binding"].(map[string]any)
	if !ok {
		return "ORIGIN_BINDING_INVALID"
	}
	if code := c.wireOK(nb, "seallink-name-binding/1"); code != "" {
		if code == "CHAIN_MISMATCH" {
			return code
		}
		return "ORIGIN_BINDING_INVALID"
	}
	claims := chain.Mp(c.P, "claims")
	if chain.S(nb, "binding_mode") != "initial" {
		return "ORIGIN_BINDING_INVALID"
	}
	if s, _ := chain.I(nb, "seq"); s != 1 {
		return "ORIGIN_BINDING_INVALID"
	}
	if chain.S(nb, "origin_id") != c.OID || chain.S(nb, "name") != chain.S(claims, "intended_name") || !names.SamePolicy(nb["owner_policy"], claims["intended_owner_policy"]) {
		return "ORIGIN_BINDING_INVALID"
	}
	btx := chain.S(c.Bundle, "name_binding_txid")
	bh, ok := v.Confirmed(btx)
	if !ok {
		return "ORIGIN_BINDING_INVALID"
	}
	bs := chain.Mp(c.P, "binding_seal")
	st, sv := outpoint(bs)
	if !spendsOutpoint(v.Tx(btx), st, sv) {
		return "ORIGIN_BINDING_INVALID"
	}
	f, _ := slnkFrame(v.Tx(btx))
	if f == nil || f.Action != 0x0c || hex.EncodeToString(f.Commitment) != idOf(nb) {
		return "ORIGIN_BINDING_INVALID"
	}
	if !c.depthOK(bh) {
		return "CHAIN_DEPTH_INSUFFICIENT"
	}
	if bh <= c.HOrigin || bh > c.EvalH {
		return "ORIGIN_BINDING_INVALID"
	}
	if _, code := c.lineageFirst(nb, c.HOrigin, bh, "ORIGIN_BINDING_INVALID"); code != "" {
		return code
	}
	// reverse uniqueness (SL-ORIG-003 item 4): a registration already bound to another origin
	rt, rv := outpoint(chain.Mp(nb, "registration"))
	if oid := chain.S(chain.Mp(v.M, "registered_bindings"), rt+":"+itoa64(rv)); oid != "" && oid != c.OID {
		return "ORIGIN_BINDING_INVALID"
	}
	c.ActiveBinding = nb
	c.ActiveBindingID = idOf(nb)
	return c.recovery()
}

// recovery walks the dual-party recovery seal (SPEC-04 §6, recovery seal state table).
func (c *Ctx) recovery() string {
	v := c.V
	nr := chain.Mp(c.P, "name_recovery")
	rbRaw, hasRB := c.Bundle["recovery_bindings"]
	var cands []map[string]any
	if hasRB {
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
	if chain.S(nr, "mode") != "dual_party_delayed" {
		if len(cands) > 0 {
			return "RECOVERY_FORBIDDEN"
		}
		return ""
	}
	rs := chain.Mp(nr, "recovery_seal")
	txid, vout := outpoint(rs)
	if _, ok := v.Confirmed(txid); !ok || v.Output(txid, vout) == nil {
		return "ORIGIN_STATUS_INCOMPLETE"
	}
	delay, _ := chain.I(nr, "delay_blocks")
	want := BothOf2(nr["disposer_pk"], nr["arbiter_pk"])
	wantSpk, _, _ := ledger.CompilePolicy(want)
	cur := c.ActiveBinding
	for step := 0; step <= 256; step++ {
		c.RecoverySeal = map[string]any{"txid": txid, "vout": vout}
		sp, spent := v.SpendOf(txid, vout)
		if !spent {
			return ""
		}
		if !sp.Known || sp.Tx == nil {
			return "ORIGIN_STATUS_INCOMPLETE"
		}
		if !sp.Confirmed {
			return "ORIGIN_STATUS_INCOMPLETE"
		}
		if sp.Height > c.EvalH {
			return ""
		}
		hRec := sp.Height
		f, _ := slnkFrame(sp.Tx)
		// SPEC-GAP: SPEC-04 §6 item 2 says a Profile-W violation refuses CHAIN_TX_CONSTRUCTION;
		// vectors (d14-b10-profile-w-p2wpkh-len2-non-sighash-all-burns-recovery) burn recovery.
		if !witnessW(sp.Tx) {
			c.RecoveryBurned = true
			c.RecoveryOutcome = "burned"
			return ""
		}
		if f == nil || f.Action != 0x0c {
			c.RecoveryBurned = true
			c.RecoveryOutcome = "burned"
			return ""
		}
		commit := hex.EncodeToString(f.Commitment)
		var cand map[string]any
		for _, m := range cands {
			if idOf(m) == commit {
				cand = m
			}
		}
		// continuation output: unique both_of_2(disposer, arbiter) output
		contVout := int64(-1)
		nOuts := 0
		for k, o := range chain.Mp(sp.Tx, "outputs") {
			om, _ := o.(map[string]any)
			if chain.S(om, "script_pubkey_hex") == hex.EncodeToString(wantSpk) {
				nOuts++
				contVout = atoi(k)
			}
		}
		if cand == nil {
			if nOuts != 1 {
				c.RecoveryBurned = true
				c.RecoveryOutcome = "burned"
				return ""
			}
			// withheld preimage: rescued only by a 0x10 cancel committing the raw frame hash
			if hc := c.cancelOn(cur, commit, hRec, delay); hc {
				c.RecoveryOutcome = "cancelled_restored"
				txid, vout = sp.Txid, contVout
				continue
			}
			return "ORIGIN_STATUS_INCOMPLETE"
		}
		// verify the presented candidate
		if code := c.wireOK(cand, "seallink-name-binding/1"); code != "" {
			c.RecoveryBurned = true
			c.RecoveryOutcome = "burned"
			return ""
		}
		ps, _ := chain.I(cur, "seq")
		cs, _ := chain.I(cand, "seq")
		nrv, hasNrv := chain.I(cand, "next_recovery_vout")
		ok := chain.S(cand, "binding_mode") == "recovery" && cs == ps+1 && chain.S(cand, "origin_id") == c.OID &&
			chain.S(cand, "supersedes_binding_id") == idOf(cur) && hasNrv && SamePolicy(cand["next_recovery_policy"], want)
		if ok {
			spk, okk := v.OutputScript(sp.Txid, nrv)
			ok = okk && hex.EncodeToString(spk) == hex.EncodeToString(wantSpk)
		}
		if !ok {
			c.RecoveryBurned = true
			c.RecoveryOutcome = "burned"
			return ""
		}
		if _, code := c.lineageFirst(cand, -1, hRec, "ORIGIN_STATUS_INCOMPLETE"); code != "" {
			if code == "ORIGIN_BINDING_INVALID" {
				// candidate registration violating the target-lineage preconditions (e.g.
				// FIRSTUPDATE after h_rec) is a provably invalid 0x0c preimage: burns recovery.
				c.RecoveryBurned = true
				c.RecoveryOutcome = "burned"
				return ""
			}
			return code
		}
		if c.cancelOn(cur, idOf(cand), hRec, delay) {
			c.aborted = append(c.aborted, idOf(cand))
			c.RecoveryOutcome = "cancelled_restored"
			txid, vout = sp.Txid, nrv
			continue
		}
		if c.EvalH < hRec+delay {
			c.aborted = append(c.aborted, idOf(cand))
			c.RecoveryOutcome = "pending"
			return "RECOVERY_FORBIDDEN"
		}
		c.RecoveryOutcome = "promoted"
		c.promotions = append(c.promotions, promotion{binding: cand, hRec: hRec, hPromo: hRec + delay})
		c.superseded = append(c.superseded, idOf(cur))
		cur = cand
		c.ActiveBinding = cand
		c.ActiveBindingID = idOf(cand)
		txid, vout = sp.Txid, nrv
	}
	return "ORIGIN_STATUS_INCOMPLETE"
}

func atoi(s string) int64 {
	var n int64
	for _, ch := range s {
		if ch < '0' || ch > '9' {
			return -1
		}
		n = n*10 + int64(ch-'0')
	}
	return n
}

// cancelOn scans the confirmed history of binding b's registration for an owner-authored
// 0x10 committing commit within [hRec, hRec+delay) (and <= eval height), not locked out.
func (c *Ctx) cancelOn(b map[string]any, commit string, hRec, delay int64) bool {
	res, code := names.Resolve(c.V, chain.S(b, "name"), names.Opts{ExpectedRegistration: chain.Mp(b, "registration"), Profile: c.profile(), HasOriginBundle: true})
	if res == nil || code == "NAME_HISTORY_UNAVAILABLE" {
		return false
	}
	for _, u := range res.All {
		if !u.Authored || !u.Confirmed {
			continue
		}
		for _, f := range u.Frames {
			if f.Err != "" || f.F == nil || f.F.Action != 0x10 {
				continue
			}
			if hex.EncodeToString(f.F.Commitment) != commit {
				continue
			}
			if u.Height < hRec || u.Height >= hRec+delay || u.Height > c.EvalH {
				continue
			}
			if c.lockedOut(u) {
				continue
			}
			return true
		}
	}
	return false
}

// lockedOut reports State-3 lockout at the cancel's own (height, block_time), unless the
// origin had already completed authenticated State-4 emancipation strictly before h_cancel.
func (c *Ctx) lockedOut(u *names.Update) bool {
	locked := false
	if T, ok := c.majorityT(); ok {
		if !u.HasBlockTime || u.BlockTime >= T {
			locked = true
		}
	}
	if c.CapH != 0 && u.Height >= c.CapH {
		locked = true
	}
	if locked {
		if h, ok := c.emancipationHeight(c.ActiveBinding); ok && h < u.Height {
			return false
		}
	}
	return locked
}

// witnessW checks Witness Profile W on an input set: non-empty witness, empty scriptSig and
// strict DER + SIGHASH_ALL signature items (SPEC-02 §5.1).
func witnessW(tx map[string]any) bool {
	for _, in := range chain.A(tx, "inputs") {
		im, _ := in.(map[string]any)
		if chain.S(im, "script_sig_hex") != "" {
			return false
		}
		wit := chain.A(im, "witness")
		if len(wit) == 0 {
			return false
		}
		items := make([]string, 0, len(wit))
		for _, w := range wit {
			ws, _ := w.(string)
			items = append(items, ws)
		}
		cands := items[:len(items)-1]
		if len(items) == 2 {
			if b, _ := hex.DecodeString(items[1]); len(b) == 33 {
				cands = items[:1]
			}
		}
		for _, it := range cands {
			b, _ := hex.DecodeString(it)
			if len(b) <= 1 {
				continue
			}
			_, _, ht, ok := slcrypto.ParseStrictDERWithHashType(b)
			if !ok || ht != 0x01 {
				return false
			}
		}
	}
	return true
}

func itoa64(i int64) string {
	if i == 0 {
		return "0"
	}
	neg := i < 0
	if neg {
		i = -i
	}
	var b []byte
	for i > 0 {
		b = append([]byte{byte('0' + i%10)}, b...)
		i /= 10
	}
	if neg {
		b = append([]byte{'-'}, b...)
	}
	return string(b)
}

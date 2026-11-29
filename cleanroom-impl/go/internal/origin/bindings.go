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
	ups := chain.A(lin, "updates")
	if t, _ := chain.B(lin, "history_truncated"); t {
		// first_error_height isolation (SL-ORIG-017 item 4): a lineage whose corruption
		// starts after updates[0] remains usable for heights < first_error_height; later
		// heights are rejected by the automaton / final active-binding check.
		feh, hasFeh := chain.I(lin, "first_error_height")
		u0h := int64(-1)
		if len(ups) > 0 {
			u0, _ := ups[0].(map[string]any)
			u0h, _ = chain.I(u0, "confirmed_height")
		}
		if !hasFeh || u0h < 0 || u0h >= feh {
			return 0, "ORIGIN_STATUS_INCOMPLETE"
		}
	}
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
	return ""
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
	if locked && c.emancipatedBy(u.Height-1) {
		return false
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

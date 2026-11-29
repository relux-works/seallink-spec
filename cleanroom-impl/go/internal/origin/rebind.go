package origin

import (
	"encoding/hex"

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

func (c *Ctx) nrMode() (string, int64) {
	nr := chain.Mp(c.P, "name_recovery")
	d, _ := chain.I(nr, "delay_blocks")
	return chain.S(nr, "mode"), d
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
		if !x.Confirmed || x.Height > h13 {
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

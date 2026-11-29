// Package chain implements the ChainView snapshot model (SPEC-02 §2.2, SL-LDGR-015),
// consistent observation & freshness (SPEC-02 §4), and UTXO seal state machines (SPEC-02 §6).
package chain

import (
	"encoding/hex"
	"encoding/json"
	"strconv"
)

// Profile is a registered LedgerBindingProfile (SPEC-02 §1.2, §2.1).
type Profile struct {
	Network                 string
	Genesis                 string // "" = verifier-configured (regtest)
	NameExpiry              int64
	VoluntaryRebindMaxDelay int64
	Recency                 int64
	IsRegtest               bool
	Tier2                   bool
}

// MainGenesis is the Namecoin mainnet genesis hash.
const MainGenesis = "000000000062b72c5e2ceb45fbc8587e807c155b0da735e6483dfba2f0a9c770"

// Profiles holds the registered LedgerBindingProfiles.
var Profiles = map[string]Profile{
	"main":    {Network: "main", Genesis: MainGenesis, NameExpiry: 36000, VoluntaryRebindMaxDelay: 35000, Recency: 432, Tier2: true},
	"regtest": {Network: "regtest", NameExpiry: 30, VoluntaryRebindMaxDelay: 35000, Recency: 432, IsRegtest: true, Tier2: true},
}

// Fixed verifier configuration constants (RUNNERS.md §2).
const (
	Lag          = 1
	FutureBoundS = 600
	RecencyK     = 432
)

// View wraps one ChainView snapshot.
type View struct {
	M map[string]any
}

// New wraps a decoded ChainView (nil when absent / malformed).
func New(v any) *View {
	m, ok := v.(map[string]any)
	if !ok {
		return nil
	}
	return &View{M: m}
}

// I returns an integer field.
func I(m map[string]any, k string) (int64, bool) {
	if m == nil {
		return 0, false
	}
	n, ok := m[k].(json.Number)
	if !ok {
		return 0, false
	}
	i, err := n.Int64()
	return i, err == nil
}

// S returns a string field.
func S(m map[string]any, k string) string {
	if m == nil {
		return ""
	}
	s, _ := m[k].(string)
	return s
}

// Mp returns an object field.
func Mp(m map[string]any, k string) map[string]any {
	if m == nil {
		return nil
	}
	x, _ := m[k].(map[string]any)
	return x
}

// A returns an array field.
func A(m map[string]any, k string) []any {
	if m == nil {
		return nil
	}
	x, _ := m[k].([]any)
	return x
}

// B returns a bool field (and presence).
func B(m map[string]any, k string) (bool, bool) {
	if m == nil {
		return false, false
	}
	b, ok := m[k].(bool)
	return b, ok
}

func (v *View) Network() string   { return S(v.M, "network") }
func (v *View) Genesis() string   { return S(v.M, "genesis") }
func (v *View) TipHeight() int64  { h, _ := I(v.M, "tip_height"); return h }
func (v *View) TipHash() string   { return S(v.M, "tip_hash") }
func (v *View) Now() int64        { n, _ := I(v.M, "now"); return n }
func (v *View) HeaderTime() int64 { n, _ := I(v.M, "tip_header_time"); return n }

// Tx returns the tx record by txid.
func (v *View) Tx(txid string) map[string]any { return Mp(Mp(v.M, "txs"), txid) }

// Confirmed reports whether tx is confirmed on the active chain and returns its height.
// A tx with block_hash must have blocks[block_hash] == confirmed_height.
func (v *View) Confirmed(txid string) (int64, bool) {
	tx := v.Tx(txid)
	if tx == nil {
		return 0, false
	}
	h, ok := I(tx, "confirmed_height")
	if !ok {
		return 0, false
	}
	if bh := S(tx, "block_hash"); bh != "" {
		bhh, ok := I(Mp(v.M, "blocks"), bh)
		if !ok || bhh != h {
			return 0, false
		}
	}
	if h > v.TipHeight() {
		return 0, false
	}
	return h, true
}

// Depth returns tip - h + 1.
func (v *View) Depth(h int64) int64 { return v.TipHeight() - h + 1 }

// Output returns outputs[vout] of tx.
func (v *View) Output(txid string, vout int64) map[string]any {
	return Mp(Mp(v.Tx(txid), "outputs"), strconv.FormatInt(vout, 10))
}

// OutputScript returns the decoded scriptPubKey bytes of an output.
func (v *View) OutputScript(txid string, vout int64) ([]byte, bool) {
	o := v.Output(txid, vout)
	if o == nil {
		return nil, false
	}
	b, err := hex.DecodeString(S(o, "script_pubkey_hex"))
	return b, err == nil
}

// Spend describes an observed spend of an outpoint.
type Spend struct {
	Txid      string
	Tx        map[string]any
	InputIdx  int
	Confirmed bool
	Height    int64
	Known     bool // spending tx known (false when only absent_from_utxo)
}

// SpendOf finds a spend of (txid, vout) among known txs (confirmed or mempool), or reports
// absent_from_utxo / spent_by_txid hints. ok == false means unspent.
func (v *View) SpendOf(txid string, vout int64) (Spend, bool) {
	var best *Spend
	for id, t := range Mp(v.M, "txs") {
		tx, _ := t.(map[string]any)
		for i, in := range A(tx, "inputs") {
			im, _ := in.(map[string]any)
			pv, _ := I(im, "prev_vout")
			if S(im, "prev_txid") == txid && pv == vout {
				h, conf := v.Confirmed(id)
				sp := Spend{Txid: id, Tx: tx, InputIdx: i, Confirmed: conf, Height: h, Known: true}
				if better(&sp, best) {
					cp := sp
					best = &cp
				}
			}
		}
	}
	o := v.Output(txid, vout)
	// SPEC-GAP (chainview ABI): an outpoint can carry both a listed spending input and a
	// conflicting spent_by_txid. Only one spend can be valid on chain: prefer confirmed, then
	// the lowest confirmation height (a later conflicting spend is an invalid double spend).
	if sb := S(o, "spent_by_txid"); sb != "" && best != nil && sb != best.Txid {
		if t := v.Tx(sb); t != nil {
			h, conf := v.Confirmed(sb)
			sp := Spend{Txid: sb, Tx: t, InputIdx: -1, Confirmed: conf, Height: h, Known: true}
			if better(&sp, best) {
				best = &sp
			}
		}
	}
	if best != nil {
		return *best, true
	}
	if sb := S(o, "spent_by_txid"); sb != "" {
		if t := v.Tx(sb); t != nil {
			h, conf := v.Confirmed(sb)
			idx := -1
			for i, in := range A(t, "inputs") {
				im, _ := in.(map[string]any)
				pv, _ := I(im, "prev_vout")
				if S(im, "prev_txid") == txid && pv == vout {
					idx = i
				}
			}
			return Spend{Txid: sb, Tx: t, InputIdx: idx, Confirmed: conf, Height: h, Known: true}, true
		}
		return Spend{Txid: sb}, true
	}
	if b, _ := B(o, "absent_from_utxo"); b {
		return Spend{}, true
	}
	return Spend{}, false
}

func better(a, b *Spend) bool {
	if b == nil {
		return true
	}
	if a.Confirmed != b.Confirmed {
		return a.Confirmed
	}
	if a.Confirmed && a.Height != b.Height {
		return a.Height < b.Height
	}
	return a.Txid < b.Txid
}

// Witness returns the witness stack (hex strings) of an input.
func Witness(tx map[string]any, idx int) []string {
	ins := A(tx, "inputs")
	if idx < 0 || idx >= len(ins) {
		return nil
	}
	im, _ := ins[idx].(map[string]any)
	var out []string
	for _, w := range A(im, "witness") {
		s, _ := w.(string)
		out = append(out, s)
	}
	return out
}

// OpReturns returns all OP_RETURN scripts of a tx with their values: from `opreturns[]`
// (structured), `opreturn_hex`, and any output whose script starts with 0x6a.
type OpRet struct {
	Script  []byte
	Value   int64
	HasVal  bool
	Vout    int64
	HasVout bool
}

func TxOpReturns(tx map[string]any) []OpRet {
	var out []OpRet
	if ors := A(tx, "opreturns"); ors != nil {
		for _, o := range ors {
			om, _ := o.(map[string]any)
			b, _ := hex.DecodeString(S(om, "script_pubkey_hex"))
			val, hv := I(om, "value_sat")
			vo, hvo := I(om, "vout")
			out = append(out, OpRet{Script: b, Value: val, HasVal: hv, Vout: vo, HasVout: hvo})
		}
		return out
	}
	if s := S(tx, "opreturn_hex"); s != "" {
		b, _ := hex.DecodeString(s)
		out = append(out, OpRet{Script: b, HasVal: true})
		return out
	}
	outs := Mp(tx, "outputs")
	for k, o := range outs {
		om, _ := o.(map[string]any)
		b, err := hex.DecodeString(S(om, "script_pubkey_hex"))
		if err == nil && len(b) > 0 && b[0] == 0x6a {
			val, hv := I(om, "value_sat")
			vo, _ := strconv.ParseInt(k, 10, 64)
			out = append(out, OpRet{Script: b, Value: val, HasVal: hv, Vout: vo, HasVout: true})
		}
	}
	return out
}

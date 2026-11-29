package domain

import (
	"bytes"
	"encoding/asn1"
	"math/big"
	"seallink.audit/go/internal/ledger"
)

// Confirmed returns the adapter transaction only after verifying the active
// chain hash at its height, as required by SPEC-02 §§2.2,4.
func Confirmed(chain M, txid string) (M, bool) {
	e := env{c: chain}
	tx := e.tx(txid)
	return tx, e.confirmed(tx)
}
func frameOf(tx M) (M, string) {
	var outputs []any
	if a, exists := tx["opreturns"]; exists {
		outputs = arr(a)
	} else if a, exists := tx["opreturn_hex"]; exists {
		outputs = []any{M{"script_pubkey_hex": a, "value_sat": 0}}
	} else {
		for _, v := range obj(tx["outputs"]) {
			outputs = append(outputs, v)
		}
	}
	var frame M
	for _, v := range outputs {
		out := obj(v)
		raw := hexBytes(out["script_pubkey_hex"])
		if !bytes.HasPrefix(raw, []byte{0x6a, 0x05, 'S', 'L', 'N', 'K'}) {
			continue
		}
		if frame != nil || n(out["value_sat"], -1) != 0 {
			return nil, "CHAIN_FRAME_INVALID"
		}
		var er error
		frame, er = ledger.Frame(raw)
		if er != nil || frame == nil {
			return nil, "CHAIN_FRAME_INVALID"
		}
	}
	return frame, ""
}

// Anchor requires exactly one authentic matching zero-value frame.
func Anchor(chain M, txid, action, commit string, depth int64) (M, string) {
	tx, ok := Confirmed(chain, txid)
	if !ok {
		return nil, "CRED_ANCHOR_MISSING"
	}
	if n(chain["tip_height"], -1)-n(tx["confirmed_height"], 0)+1 < max(depth, int64(1)) {
		return nil, "CHAIN_DEPTH_INSUFFICIENT"
	}
	f, c := authenticatedFrame(tx)
	if c != "" {
		return nil, c
	}
	if f == nil || f["action"] != action || f["commitment"] != commit {
		return nil, "CHAIN_FRAME_INVALID"
	}
	return tx, ""
}
func strictSig(x any) bool {
	b := hexBytes(x)
	if len(b) < 9 || len(b) > 73 || b[len(b)-1] != 1 {
		return false
	}
	var rs struct{ R, S *big.Int }
	rest, er := asn1.Unmarshal(b[:len(b)-1], &rs)
	if er != nil || len(rest) != 0 || rs.R == nil || rs.S == nil || rs.R.Sign() <= 0 || rs.S.Sign() <= 0 {
		return false
	}
	re, er := asn1.Marshal(rs)
	return er == nil && bytes.Equal(re, b[:len(b)-1])
}
func truth(b []byte) bool {
	for j, v := range b {
		if v != 0 {
			return !(j == len(b)-1 && v == 128)
		}
	}
	return false
}
func (e env) findSpender(seal, out M) (M, M, string) {
	candidates := map[string]M{}
	for k, v := range obj(e.c["txs"]) {
		candidates[k] = obj(v)
	}
	var a, b M
	var id string
	for k, t := range candidates {
		if !(e.confirmed(t) || (t["confirmed_height"] == nil && (t["in_mempool"] == true || t["mempool"] == true))) {
			continue
		}
		for _, i := range arr(t["inputs"]) {
			in := obj(i)
			if in["prev_txid"] == seal["txid"] && n(in["prev_vout"], -1) == n(seal["vout"], -2) {
				if id != "" && id != k {
					return nil, nil, ""
				}
				a, b, id = t, in, k
			}
		}
	}
	return a, b, id
}
func (e env) seal(seal M, use bool) (string, bool) {
	if er := e.observation(false); er != "" {
		return er, false
	}
	p := obj(seal["script_policy"])
	spk, w, er := ledger.Compile(p)
	if er != nil {
		return "CHAIN_SCRIPT_UNSUPPORTED", false
	}
	if use && p["template"] != "single_use_1_of_2" {
		return "CHAIN_SCRIPT_UNSUPPORTED", false
	}
	t := e.tx(seal["txid"])
	h, ok := num(t["confirmed_height"])
	if !ok || h > n(e.c["tip_height"], -1) {
		return "SEAL_UNAVAILABLE", false
	}
	if n(e.c["tip_height"], -1)-h+1 < e.depth() {
		return "CHAIN_DEPTH_INSUFFICIENT", false
	}
	if !e.confirmed(t) {
		return "SEAL_UNAVAILABLE", false
	}
	o := index(t["outputs"], n(seal["vout"], -1))
	if !bytes.Equal(spk, hexBytes(o["script_pubkey_hex"])) {
		return "SEAL_UNAVAILABLE", false
	}
	spent, in, id := e.findSpender(seal, o)
	if id == "" {
		if o["absent_from_utxo"] == true {
			return "SEAL_SPENT", true
		}
		if o["spent_by_txid"] != nil || use {
			return "SEAL_UNAVAILABLE", false
		}
		return "", false
	}
	if !use {
		return "SEAL_SPENT", true
	}
	wit := arr(in["witness"])
	if len(wit) != 3 || !bytes.Equal(hexBytes(wit[2]), w) || !strictSig(wit[0]) || in["script_sig_hex"] != "" || truth(hexBytes(wit[1])) {
		return "SEAL_SPENT", true
	}
	f, c := authenticatedFrame(spent)
	if c != "" || f == nil || f["action"] != "0x11" {
		return "SEAL_SPENT", true
	}
	if id != e.i["use_txid"] || f["commitment"] != e.i["invocation_content_addr"] {
		return "SEAL_SPENT", false
	}
	if !e.confirmed(spent) || n(e.c["tip_height"], 0)-n(spent["confirmed_height"], 0)+1 < e.depth() {
		return "CHAIN_DEPTH_INSUFFICIENT", false
	}
	return "", false
}

// A script-only hint can be decoded to diagnose a malformed frame but cannot
// prove its output had zero value or that it was unique in the transaction.
func authenticatedFrame(tx M) (M, string) {
	actual := make([]any, 0)
	for _, out := range obj(tx["outputs"]) {
		sp := hexBytes(obj(out)["script_pubkey_hex"])
		if bytes.HasPrefix(sp, []byte{0x6a, 5, 'S', 'L', 'N', 'K'}) {
			actual = append(actual, out)
		}
	}
	projected, has := tx["opreturns"]
	if !has && len(actual) == 0 {
		return nil, "CHAIN_FRAME_INVALID"
	}
	var frame M
	var code string
	if has {
		if _, ok := projected.([]any); !ok {
			return nil, "CHAIN_FRAME_INVALID"
		}
		frame, code = frameOf(M{"opreturns": projected})
		if code != "" || frame == nil {
			return nil, "CHAIN_FRAME_INVALID"
		}
	}
	if len(actual) > 0 {
		f, c := frameOf(M{"opreturns": actual})
		if c != "" || f == nil || (frame != nil && !eq(f, frame)) {
			return nil, "CHAIN_FRAME_INVALID"
		}
		frame = f
	}
	if bare := s(tx["opreturn_hex"]); bare != "" {
		b, err := ledger.Frame(hexBytes(bare))
		if err != nil || b == nil || !eq(b, frame) {
			return nil, "CHAIN_FRAME_INVALID"
		}
	}
	return frame, ""
}

// historyFrame binds the adapter's name-history projection to the authenticated
// transaction's complete frame evidence when that transaction is available.
func (e env) historyFrame(u M) (M, string) {
	f, c := frameOf(u)
	if c != "" {
		return nil, c
	}
	tx := e.tx(u["txid"])
	if !e.confirmed(tx) {
		return f, ""
	}
	tf, c := frameOf(tx)
	if c != "" {
		return nil, c
	}
	seen := f != nil || tf != nil
	for _, v := range obj(tx["outputs"]) {
		if bytes.HasPrefix(hexBytes(obj(v)["script_pubkey_hex"]), []byte{0x6a, 5, 'S', 'L', 'N', 'K'}) {
			seen = true
		}
	}
	if !seen {
		return nil, ""
	}
	verified, c := authenticatedFrame(tx)
	if c != "" || f != nil && !eq(verified, f) {
		return nil, "CHAIN_FRAME_INVALID"
	}
	return verified, ""
}

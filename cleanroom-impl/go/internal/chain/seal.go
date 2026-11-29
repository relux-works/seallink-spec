package chain

import (
	"bytes"
	"encoding/hex"

	"seallink-cleanroom/internal/ledger"
)

// SealState is the three-valued seal state of SPEC-02 §6.1 / single-use states of §6.2.
type SealResult struct {
	Code    string // refusal code, "" when admissible
	Closing bool   // a permanent closure must be journaled before returning Code
	Height  int64  // creation tx height
	Spend   *Spend
}

func outpoint(seal map[string]any) (string, int64) {
	vo, _ := I(seal, "vout")
	return S(seal, "txid"), vo
}

// checkCreation verifies creation tx confirmation and compiled script match.
func (v *View) checkCreation(seal map[string]any) (int64, string) {
	pol, _ := seal["script_policy"].(map[string]any)
	spk, _, err := ledger.CompilePolicy(pol)
	if err != nil {
		return 0, "CHAIN_SCRIPT_UNSUPPORTED"
	}
	txid, vout := outpoint(seal)
	h, ok := v.Confirmed(txid)
	if !ok {
		return 0, "SEAL_UNAVAILABLE"
	}
	got, ok := v.OutputScript(txid, vout)
	if !ok {
		return 0, "SEAL_UNAVAILABLE"
	}
	if !bytes.Equal(got, spk) {
		return 0, "CHAIN_SCRIPT_UNSUPPORTED"
	}
	return h, ""
}

// EvaluateSeal implements the standard revocable seal state table (SPEC-02 §6.1).
func (v *View) EvaluateSeal(seal map[string]any, effectiveDepth int64) SealResult {
	if v == nil {
		return SealResult{Code: "CHAIN_UNHEALTHY"}
	}
	if nr, ok := B(v.M, "node_reachable"); !ok || !nr {
		return SealResult{Code: "CHAIN_UNHEALTHY"}
	}
	pol, _ := seal["script_policy"].(map[string]any)
	if _, _, err := ledger.CompilePolicy(pol); err != nil {
		return SealResult{Code: "CHAIN_SCRIPT_UNSUPPORTED"}
	}
	h, code := v.checkCreation(seal)
	if code != "" {
		return SealResult{Code: code}
	}
	txid, vout := outpoint(seal)
	if sp, spent := v.SpendOf(txid, vout); spent {
		return SealResult{Code: "SEAL_SPENT", Closing: true, Height: h, Spend: &sp}
	}
	if v.Depth(h) < effectiveDepth {
		return SealResult{Code: "SEAL_UNAVAILABLE", Height: h}
	}
	return SealResult{Height: h}
}

func castToBool(h string) bool {
	b, err := hex.DecodeString(h)
	if err != nil {
		return true
	}
	for i, c := range b {
		if c != 0 {
			if i == len(b)-1 && c == 0x80 {
				return false
			}
			return true
		}
	}
	return false
}

// EvaluateSingleUseSeal implements SPEC-02 §6.2.
// useTxid may be "" (unknown); invContentAddr is the hex content_addr(invocation).
func (v *View) EvaluateSingleUseSeal(seal map[string]any, useTxid, invContentAddr string, effectiveDepth int64) SealResult {
	if v == nil {
		return SealResult{Code: "CHAIN_UNHEALTHY"}
	}
	if nr, ok := B(v.M, "node_reachable"); !ok || !nr {
		return SealResult{Code: "CHAIN_UNHEALTHY"}
	}
	pol, _ := seal["script_policy"].(map[string]any)
	if _, _, err := ledger.CompilePolicy(pol); err != nil {
		return SealResult{Code: "CHAIN_SCRIPT_UNSUPPORTED"}
	}
	if S(pol, "kind") != "branch" || S(pol, "template") != "single_use_1_of_2" {
		return SealResult{Code: "CHAIN_SCRIPT_UNSUPPORTED"}
	}
	h, code := v.checkCreation(seal)
	if code != "" {
		return SealResult{Code: code}
	}
	txid, vout := outpoint(seal)
	sp, spent := v.SpendOf(txid, vout)
	if !spent {
		return SealResult{Code: "SEAL_UNAVAILABLE", Height: h}
	}
	if !sp.Known || sp.Tx == nil {
		return SealResult{Code: "SEAL_SPENT", Closing: true, Height: h, Spend: &sp}
	}
	wit := Witness(sp.Tx, sp.InputIdx)
	if len(wit) < 2 || castToBool(wit[len(wit)-2]) {
		// issuer revoke branch (or undeterminable branch)
		return SealResult{Code: "SEAL_SPENT", Closing: true, Height: h, Spend: &sp}
	}
	// grantee branch: look for a valid 0x11 frame
	var frame *ledger.Frame
	for _, o := range TxOpReturns(sp.Tx) {
		if !ledger.IsSLNK(o.Script) {
			continue
		}
		f, err := ledger.DecodeOpReturn(o.Script)
		if err == nil && f.Action == 0x11 {
			frame = f
		}
	}
	if frame == nil {
		return SealResult{Code: "SEAL_SPENT", Closing: true, Height: h, Spend: &sp}
	}
	if (useTxid != "" && sp.Txid != useTxid) || hex.EncodeToString(frame.Commitment) != invContentAddr {
		return SealResult{Code: "SEAL_SPENT", Closing: false, Height: h, Spend: &sp}
	}
	if !sp.Confirmed || v.Depth(sp.Height) < effectiveDepth {
		return SealResult{Code: "CHAIN_DEPTH_INSUFFICIENT", Height: h, Spend: &sp}
	}
	return SealResult{Height: h, Spend: &sp}
}

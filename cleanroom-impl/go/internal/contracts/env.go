// Package contracts implements SealLink contract verification (SPEC-05 §1–§3):
// symmetric assent (verify_assent / verify_contract_assents), contract seal termination
// (verify_termination), moderator violation verdicts (verify_verdict), and the SPEC-06 §4
// Step 8 contract/framework bundle checks (VerifyContractBundle).
package contracts

import (
	"bytes"
	"encoding/hex"

	"seallink-cleanroom/internal/chain"
	"seallink-cleanroom/internal/journal"
	"seallink-cleanroom/internal/ledger"
	"seallink-cleanroom/internal/names"
	"seallink-cleanroom/internal/origin"
	"seallink-cleanroom/internal/wire"
)

// Env is the verifier environment shared by all contract entry points.
type Env struct {
	V                   *chain.View
	Modules             map[string]bool // enabled module set (nil = core only)
	TrustedPins         []any           // trusted_origin_issuer_pins (NamePin list)
	Journal             *journal.Journal
	OperatorMinDepth    int64
	MaxHistorySteps     int64
	MaxAutomatonSteps   int64
	RequireWriter       bool
	Bundle              map[string]any // origin_bundle (single-subject shorthand)
	BundlesByOID        map[string]any // origin_bundles_by_oid
	AllowedFido2Origins []string
}

func (e *Env) profile() chain.Profile {
	if e.V != nil {
		if p, ok := chain.Profiles[e.V.Network()]; ok {
			return p
		}
	}
	return chain.Profiles["main"]
}

func (e *Env) wireOpts(typ string) *wire.Options {
	return &wire.Options{Modules: e.Modules, ExpectedType: typ, AllowedFido2Origins: e.AllowedFido2Origins}
}

func (e *Env) minDepth() int64 {
	if e.OperatorMinDepth < 1 {
		return 1
	}
	return e.OperatorMinDepth
}

// bundleFor returns the origin bundle keyed by oid (origin_bundles_by_oid first, then the
// single origin_bundle shorthand).
func (e *Env) bundleFor(oid string) map[string]any {
	if b, ok := e.BundlesByOID[oid].(map[string]any); ok {
		return b
	}
	return e.Bundle
}

func (e *Env) gateOpts(bundle map[string]any, at *int64, atTime int64) origin.GateOpts {
	return origin.GateOpts{TrustedPins: e.TrustedPins, Bundle: bundle, BundlesByOID: e.BundlesByOID, Journal: e.Journal,
		OperatorMinDepth: e.OperatorMinDepth, MaxAutomatonSteps: e.MaxAutomatonSteps, MaxHistorySteps: e.MaxHistorySteps,
		AtHeight: at, AtTime: atTime}
}

// ---- small helpers ----

func hexOf(b []byte) string { return hex.EncodeToString(b) }

// ContractID returns contract_id = SHA256(canonical_JCS(contract)) (SPEC-05 §2.1 item 2).
func ContractID(contract map[string]any) string { return hexOf(wire.ObjectID(contract)) }

// chainMatches reports network/genesis equality between a payload and the active chain.
func chainMatches(v *chain.View, p map[string]any) bool {
	return chain.S(p, "network") == v.Network() && chain.S(p, "genesis") == v.Genesis()
}

func outpoint(m map[string]any) (string, int64) {
	vo, _ := chain.I(m, "vout")
	return chain.S(m, "txid"), vo
}

// slnkFrame returns the unique decoded SLNK frame of tx ("" code) or CHAIN_FRAME_INVALID
// on malformed / duplicated / non-zero-value frames; (nil, "") when tx carries no frame.
func slnkFrame(tx map[string]any) (*ledger.Frame, string) {
	var found *ledger.Frame
	n := 0
	for _, o := range chain.TxOpReturns(tx) {
		if !ledger.IsSLNK(o.Script) {
			continue
		}
		n++
		f, err := ledger.DecodeOpReturn(o.Script)
		if err != nil || (o.HasVal && o.Value != 0) {
			return nil, "CHAIN_FRAME_INVALID"
		}
		found = f
	}
	if n > 1 {
		return nil, "CHAIN_FRAME_INVALID"
	}
	return found, ""
}

// spendsOutpoint reports whether tx has an input spending (txid, vout).
func spendsOutpoint(tx map[string]any, txid string, vout int64) bool {
	for _, in := range chain.A(tx, "inputs") {
		im, _ := in.(map[string]any)
		pv, _ := chain.I(im, "prev_vout")
		if chain.S(im, "prev_txid") == txid && pv == vout {
			return true
		}
	}
	return false
}

// namePinEqual compares two NamePins by (name, registration outpoint, canonical owner_policy).
func namePinEqual(a, b map[string]any) bool {
	if a == nil || b == nil {
		return false
	}
	ta, va := outpoint(chain.Mp(a, "registration"))
	tb, vb := outpoint(chain.Mp(b, "registration"))
	return chain.S(a, "name") == chain.S(b, "name") && ta == tb && va == vb && names.SamePolicy(a["owner_policy"], b["owner_policy"])
}

func bytesEq(a, b []byte) bool { return bytes.Equal(a, b) }

func i64p(v int64) *int64 { return &v }

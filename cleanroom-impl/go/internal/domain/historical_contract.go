package domain

import (
	"bytes"
	"encoding/hex"
	"seallink.audit/go/internal/ledger"
)

// decodeItem distinguishes an empty vector from malformed hexadecimal text.
func decodeItem(x any) ([]byte, bool) {
	v, ok := x.(string)
	if !ok {
		return nil, false
	}
	b, e := hex.DecodeString(v)
	return b, e == nil
}
func terminationClause(stack []any, spec any) bool {
	if _, ok := spec.(string); ok {
		return len(stack) == 1 && strictSig(stack[0])
	}
	m := obj(spec)
	k := n(m["m"], -1)
	if k < 1 || int64(len(stack)) != k+1 || stack[0] != "" {
		return false
	}
	for _, v := range stack[1:] {
		if !strictSig(v) {
			return false
		}
	}
	return true
}
func clauseItems(spec any) int {
	if _, ok := spec.(string); ok {
		return 1
	}
	return 1 + int(n(obj(spec)["m"], -1))
}
func terminationWitness(in, policy M, branch string) bool {
	if s0, ok := in["script_sig_hex"].(string); !ok || s0 != "" {
		return false
	}
	w := arr(in["witness"])
	_, ws, e := ledger.Compile(policy)
	if e != nil {
		return false
	}
	if policy["kind"] == "key" {
		return branch == "issuer_only" && len(w) == 2 && strictSig(w[0]) && w[1] == policy["pk"]
	}
	if len(w) < 2 {
		return false
	}
	script, ok := decodeItem(w[len(w)-1])
	if !ok || !bytes.Equal(script, ws) {
		return false
	}
	w = w[:len(w)-1]
	if policy["kind"] == "multisig" {
		return branch == "issuer_only" && terminationClause(w, policy)
	}
	keys := obj(policy["keys"])
	a, b := keys["a"], keys["b"]
	singlePair := s(a) != "" && s(b) != ""
	switch s(policy["template"]) {
	case "either_of_2":
		if branch != "either_party" {
			return false
		}
		if singlePair {
			return len(w) == 2 && w[0] == "" && strictSig(w[1])
		}
		sel, ok := decodeItem(w[len(w)-1])
		if !ok {
			return false
		}
		spec := b
		if truth(sel) {
			spec = a
		}
		return terminationClause(w[:len(w)-1], spec)
	case "both_of_2":
		if branch != "both_together" {
			return false
		}
		if singlePair {
			return len(w) == 3 && w[0] == "" && strictSig(w[1]) && strictSig(w[2])
		}
		nb := clauseItems(b)
		return nb > 0 && nb <= len(w) && terminationClause(w[:nb], b) && terminationClause(w[nb:], a)
	case "arbiter_or_both":
		sel, ok := decodeItem(w[len(w)-1])
		if !ok {
			return false
		}
		w = w[:len(w)-1]
		if truth(sel) {
			return branch == "both_together" && len(w) == 3 && w[0] == "" && strictSig(w[1]) && strictSig(w[2])
		}
		return branch == "arbiter" && terminationClause(w, keys["arbiter"])
	}
	return false
}

// full-node validation has already checked each ECDSA signature against the
// actual spending transaction. The adapter still has to prove this is the
// active-chain transaction and classify its exact witness and commitment.
func (e env) authenticatedTermination(ct, p, signerParty M) string {
	seal := obj(ct["seal"])
	sp := obj(seal["script_policy"])
	if seal == nil || sp == nil {
		return "CONTRACT_SEAL_MISSING"
	}
	source, ok := Confirmed(e.c, s(seal["txid"]))
	if !ok {
		return "SEAL_UNAVAILABLE"
	}
	srcOut := index(source["outputs"], n(seal["vout"], -1))
	spk, _, er := ledger.Compile(sp)
	if er != nil || !bytes.Equal(spk, hexBytes(srcOut["script_pubkey_hex"])) {
		return "CONTRACT_SEAL_MISSING"
	}
	id := s(e.i["spend_txid"])
	var tx M
	if id != "" {
		tx, ok = Confirmed(e.c, id)
		if !ok {
			return "CHAIN_FRAME_INVALID"
		}
	} else {
		_, _, id = e.findSpender(seal, srcOut)
		if id == "" {
			return incomplete + "detached termination document authenticates a signer but does not establish that the seal was spent"
		}
		tx, ok = Confirmed(e.c, id)
		if !ok {
			return "CHAIN_DEPTH_INSUFFICIENT"
		}
	}
	if t := s(srcOut["spent_by_txid"]); t != "" && t != id {
		return "CHAIN_FRAME_INVALID"
	}
	height := n(tx["confirmed_height"], -1)
	if height < n(source["confirmed_height"], 0) {
		return "CHAIN_FRAME_INVALID"
	}
	if n(e.c["tip_height"], -1)-height+1 < e.depth() {
		return "CHAIN_DEPTH_INSUFFICIENT"
	}
	var input M
	for _, z := range arr(tx["inputs"]) {
		i := obj(z)
		if i["prev_txid"] == seal["txid"] && n(i["prev_vout"], -1) == n(seal["vout"], -2) {
			if input != nil {
				return "CHAIN_FRAME_INVALID"
			}
			input = i
		}
	}
	if input == nil {
		return "CHAIN_FRAME_INVALID"
	}
	if !terminationWitness(input, sp, s(p["termination_branch"])) {
		return "CHAIN_FRAME_INVALID"
	}
	f, c := authenticatedFrame(tx)
	if c != "" || f == nil || f["action"] != "0x08" || f["commitment"] != tagObj(p) {
		return "CHAIN_FRAME_INVALID"
	}
	// A named autonomous party's contractual role was pinned at the 0x07
	// conclusion (or at the tip for a pre-anchor contract). Infer no earlier
	// name authority from a signed document or a bare block height.
	if pin := obj(signerParty["name_pin"]); pin != nil {
		ht := int64(-1)
		for txid, z := range obj(e.c["txs"]) {
			t := obj(z)
			mf, c := authenticatedFrame(t)
			if c != "" || mf == nil || mf["action"] != "0x07" || mf["commitment"] != ca(ct) {
				continue
			}
			if _, ok := Confirmed(e.c, txid); !ok {
				continue
			}
			h := n(t["confirmed_height"], -1)
			if h <= height && (ht < 0 || h < ht) {
				ht = h
			}
		}
		st, c := e.name(s(pin["name"]), obj(pin["registration"]), obj(pin["owner_policy"]), ht)
		if c != "" {
			return c
		}
		if st.missingEvidence {
			return "NAME_HISTORY_UNAVAILABLE"
		}
		role := obj(signerParty["signing_policy"])
		if _, c = e.role(st, "grant", role, -1, ht < 0); c != "" {
			return c
		}
		if c = e.breaks(st, "grant", role, ht); c != "" {
			return c
		}
		ee := e
		ee.i = copyM(e.i)
		if ht >= 0 {
			ee.i["at_height"] = int(ht)
		}
		if c = ee.checkOriginFor(st, true); c != "" {
			return c
		}
	}
	return ""
}

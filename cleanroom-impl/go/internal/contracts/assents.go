package contracts

import "seallink-cleanroom/internal/chain"

// VerifyContractAssents implements verify_contract_assents (SPEC-05 §2.2 item 1): every
// distinct party_id in contract.parties[] MUST be covered 1-to-1 by a valid assent.
// anchors optionally maps party_id -> {"assent_anchor_txid", "assent_batch_proof"}.
func VerifyContractAssents(e *Env, contract map[string]any, assents []any, o AssentOpts, anchors map[string]any) string {
	if e.V == nil {
		return "CHAIN_UNHEALTHY"
	}
	if code := e.verifyContractWire(contract); code != "" {
		return code
	}
	cid := ContractID(contract)
	covered := map[string]bool{}
	for _, x := range assents {
		am, ok := x.(map[string]any)
		if !ok {
			return "CONTRACT_ASSENT_INVALID"
		}
		pid := chain.S(chain.Mp(am, "payload"), "party_id")
		if covered[pid] {
			return "CONTRACT_ASSENT_INVALID"
		}
		covered[pid] = true
		po := o
		if a := chain.Mp(anchors, pid); a != nil {
			po.AssentAnchorTxid = chain.S(a, "assent_anchor_txid")
			po.AssentBatchProof = chain.Mp(a, "assent_batch_proof")
		}
		r := e.verifyAssentAgainst(contract, cid, am, po)
		if r.Code != "" {
			return r.Code
		}
	}
	for _, x := range chain.A(contract, "parties") {
		pm, _ := x.(map[string]any)
		if !covered[chain.S(pm, "party_id")] {
			return "CONTRACT_ASSENT_INVALID"
		}
	}
	return ""
}

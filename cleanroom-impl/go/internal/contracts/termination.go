package contracts

import (
	"seallink-cleanroom/internal/chain"
	"seallink-cleanroom/internal/names"
	"seallink-cleanroom/internal/wire"
)

// TerminationType derives the contract termination type strictly from seal.script_policy
// (SPEC-05 §2.3 item 2); "" when the contract has no (supported) seal.
func TerminationType(contract map[string]any) string {
	sp := chain.Mp(chain.Mp(contract, "seal"), "script_policy")
	switch chain.S(sp, "kind") {
	case "key", "multisig":
		return "issuer_only"
	case "branch":
		switch chain.S(sp, "template") {
		case "either_of_2":
			return "either_party"
		case "both_of_2":
			return "both_together"
		case "arbiter_or_both":
			return "arbiter"
		}
	}
	return ""
}

// ArbiterPolicy returns the explicit BIP-340 arbiter policy authorized for
// termination_branch == "arbiter": contract.arbiter_signing_policy, else
// {"m":1,"pks":[moderation.moderator_key]}; nil when neither is declared. On-chain ECDSA
// seal.script_policy.keys.arbiter is NEVER converted into a BIP-340 policy (SL-ARCH-006).
func ArbiterPolicy(contract map[string]any) map[string]any {
	if p := chain.Mp(contract, "arbiter_signing_policy"); p != nil {
		return p
	}
	if mk := chain.S(chain.Mp(contract, "moderation"), "moderator_key"); mk != "" {
		return names.SingleKeyPolicy(mk)
	}
	return nil
}

// TerminationOpts carries the optional on-chain spend context.
type TerminationOpts struct {
	SpendTxid string // seal-spending tx expected to carry 0x08 committing typed_digest(termination)
}

// VerifyTermination implements verify_termination (SPEC-05 §2.3 item 3, SL-ARCH-006,
// RUNNERS.md §4.4): wire, chain pin, contract_id, strict termination_branch signer separation
// (arbiter vs. party / ward guardian quorum) and the optional 0x08 frame of spend_txid.
func VerifyTermination(e *Env, contract, term map[string]any, o TerminationOpts) string {
	v := e.V
	if v == nil {
		return "CHAIN_UNHEALTHY"
	}
	r := wire.VerifyObject(term, e.wireOpts("seallink-termination/1"))
	if r.Code != "" {
		return r.Code
	}
	p := r.Payload
	if !chainMatches(v, p) {
		return "CHAIN_MISMATCH"
	}
	if contract == nil {
		return "CONTRACT_NOT_PRESENTED"
	}
	if cr := wire.VerifyObject(contract, e.wireOpts("seallink-contract/1")); cr.Code != "" {
		return cr.Code
	}
	if !chainMatches(v, contract) {
		return "CHAIN_MISMATCH"
	}
	if chain.S(p, "contract_id") != ContractID(contract) {
		return "CONTRACT_ID_MISMATCH"
	}
	if code := e.terminationSigner(contract, term, p); code != "" {
		return code
	}
	if o.SpendTxid != "" {
		if code := e.frameCommits(o.SpendTxid, 0x08, wire.Digest(p)); code != "" {
			return code
		}
	}
	return ""
}

func (e *Env) terminationSigner(contract, term, p map[string]any) string {
	sigs := chain.Mp(term, "signatures")
	_, hasGA := term["guardian_approvals"]
	if chain.S(p, "termination_branch") == "arbiter" {
		// strictly the explicit BIP-340 arbiter policy; parties and ward guardian quorums are
		// forbidden on the arbiter branch.
		ap := ArbiterPolicy(contract)
		if hasGA || sigs == nil || ap == nil || !names.SamePolicy(chain.Mp(sigs, "policy"), ap) {
			return "WIRE_SIGNATURE"
		}
		return ""
	}
	if !hasGA {
		pol := chain.Mp(sigs, "policy")
		for _, x := range chain.A(contract, "parties") {
			pm, _ := x.(map[string]any)
			if sp := chain.Mp(pm, "signing_policy"); sp != nil && names.SamePolicy(pol, sp) {
				return ""
			}
		}
		return "WIRE_SIGNATURE"
	}
	// ward party via guardian_context (event_class contract_assent) + guardian_approvals[]
	oid := chain.S(chain.Mp(p, "guardian_context"), "origin_id")
	var party map[string]any
	for _, x := range chain.A(contract, "parties") {
		pm, _ := x.(map[string]any)
		if chain.S(pm, "ward_origin_id") == oid {
			party = pm
			break
		}
	}
	if party == nil {
		return "WIRE_SIGNATURE"
	}
	ctx, code := e.wardContext(party, nil, 0)
	if code != "" {
		return code
	}
	if !ctx.St.Ward {
		return "GUARDIAN_QUORUM_UNMET"
	}
	if code := bindWardParty(ctx, party); code != "" {
		return code
	}
	return e.verifyWardApprovals(ctx, term, "contract_assent", nil)
}

// frameCommits checks that txid is a confirmed transaction carrying exactly one valid SLNK
// frame of the given action committing `commit` (CHAIN_FRAME_INVALID otherwise).
func (e *Env) frameCommits(txid string, action byte, commit []byte) string {
	if _, ok := e.V.Confirmed(txid); !ok {
		return "CHAIN_FRAME_INVALID"
	}
	f, code := slnkFrame(e.V.Tx(txid))
	if code != "" || f == nil || f.Action != action || !bytesEq(f.Commitment, commit) {
		return "CHAIN_FRAME_INVALID"
	}
	return ""
}

package contracts

import (
	"seallink-cleanroom/internal/chain"
	"seallink-cleanroom/internal/names"
	"seallink-cleanroom/internal/wire"
)

// VerdictOpts carries the optional verdict chain / anchor context.
type VerdictOpts struct {
	AnchorTxid  string         // grant-seal revocation spend carrying 0x03 typed_digest(verdict)
	PrevVerdict map[string]any // presented predecessor (ordinal - 1)
}

// VerifyVerdict implements verify_verdict (SPEC-05 §3, SL-CONT-007): a moderator-signed
// seallink-verdict/1 bound to a moderated contract, chained via ordinal / prev_verdict_id,
// optionally anchored by an 0x03 frame.
func VerifyVerdict(e *Env, contract, verdict map[string]any, o VerdictOpts) string {
	v := e.V
	if v == nil {
		return "CHAIN_UNHEALTHY"
	}
	r := wire.VerifyObject(verdict, e.wireOpts("seallink-verdict/1"))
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
	if code := verdictTerms(contract, p); code != "" {
		return code
	}
	if code := verdictSigner(contract, verdict); code != "" {
		return code
	}
	// verdict chain: ordinal 1 has no predecessor; ordinal n >= 2 links id(verdict_{n-1})
	ord, _ := chain.I(p, "ordinal")
	if ord >= 2 {
		pv := o.PrevVerdict
		if pv == nil {
			return "CONTRACT_TERMS_MISMATCH"
		}
		pr := wire.VerifyObject(pv, e.wireOpts("seallink-verdict/1"))
		if pr.Code != "" {
			return pr.Code
		}
		pp := pr.Payload
		if !chainMatches(v, pp) {
			return "CHAIN_MISMATCH"
		}
		po, _ := chain.I(pp, "ordinal")
		if chain.S(p, "prev_verdict_id") != hexOf(wire.ObjectID(pv)) || po != ord-1 ||
			chain.S(pp, "grant_id") != chain.S(p, "grant_id") {
			return "CONTRACT_TERMS_MISMATCH"
		}
		if code := verdictTerms(contract, pp); code != "" {
			return code
		}
		if code := verdictSigner(contract, pv); code != "" {
			return code
		}
	}
	if o.AnchorTxid != "" {
		if code := e.frameCommits(o.AnchorTxid, 0x03, wire.Digest(p)); code != "" {
			return code
		}
	}
	return ""
}

// verdictTerms binds a verdict payload to the moderated contract.
func verdictTerms(contract, p map[string]any) string {
	if chain.S(p, "contract_id") != ContractID(contract) {
		return "CONTRACT_ID_MISMATCH"
	}
	mod := chain.Mp(contract, "moderation")
	if mod == nil || chain.S(p, "rules_sha256") != chain.S(mod, "rules_sha256") {
		return "CONTRACT_TERMS_MISMATCH"
	}
	return ""
}

// verdictSigner requires signatures.policy == {"m":1,"pks":[moderation.moderator_key]}.
func verdictSigner(contract, verdict map[string]any) string {
	mk := chain.S(chain.Mp(contract, "moderation"), "moderator_key")
	if !names.SamePolicy(chain.Mp(chain.Mp(verdict, "signatures"), "policy"), names.SingleKeyPolicy(mk)) {
		return "WIRE_SIGNATURE"
	}
	return ""
}

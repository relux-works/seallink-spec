package runner

import (
	"seallink-cleanroom/internal/chain"
	"seallink-cleanroom/internal/contracts"
	"seallink-cleanroom/internal/exec"
	"seallink-cleanroom/internal/logs"
)

// Wire the SPEC-06 §4 Step 8 contract/framework verifier (internal/contracts) into the
// executor pipeline (internal/exec) without an import cycle.
func init() {
	exec.ContractCheck = func(v *chain.View, r *exec.Request, grant map[string]any, grantEnv map[string]any) string {
		e := &contracts.Env{V: v, Modules: r.O.Modules, TrustedPins: r.O.TrustedPins, Journal: r.J, OperatorMinDepth: r.O.OperatorMinDepth,
			MaxHistorySteps: r.O.MaxHistorySteps, MaxAutomatonSteps: r.O.MaxAutomatonSteps, RequireWriter: true,
			Bundle: chain.Mp(r.Bundle, "origin_bundle"), BundlesByOID: chain.Mp(r.Bundle, "origin_bundles_by_oid"), AllowedFido2Origins: r.O.AllowedFido2Origins}
		b := contracts.ContractBundle{Contract: chain.Mp(r.Bundle, "contract"), Framework: chain.Mp(r.Bundle, "framework_contract"), Assents: chain.A(r.Bundle, "contract_assents"),
			DisclosedClauses: chain.Mp(r.Bundle, "disclosed_clauses"), ContractAnchorTxid: chain.S(r.Bundle, "contract_anchor_txid"), AssentAnchors: chain.Mp(r.Bundle, "assent_anchors")}
		now := v.Now()
		o := contracts.BundleOpts{Now: &now, RuntimeConfigSHA256: chain.S(r.Cfg, "runtime_config_sha256")}
		if r.Inv != nil {
			p := chain.Mp(r.Inv, "payload")
			args := chain.Mp(p, "arguments")
			if chain.S(p, "action") == "agent/session" && chain.S(args, "op") == "start" {
				o.RequireConfig = true
				o.ArgsConfigSHA256 = chain.S(args, "config_sha256")
			}
		}
		return contracts.VerifyContractBundle(e, grant, b, o)
	}
}

func init() {
	// Child-within-parent notary acts required by delegation templates (SPEC-06 §3 item 4,
	// SPEC-05 §5) are verified by the logs package (eternal / revocable / log_tracked).
	exec.NotaryCheck = func(v *chain.View, act any, anchorTxid string, expect map[string]any, notaries []any, notaryName string) string {
		x := &logs.Ctx{V: v, OperatorMinDepth: 1, MaxSteps: 16384, MaxHistorySteps: 4096, RequireWriter: true, Profile: profileOf(v)}
		code := x.VerifyNotary(act, logs.DocOpts{AnchorTxid: anchorTxid, AllowReinstatement: true, ExpectedChild: expect, AllowedNotaries: notaries, HasAllowed: len(notaries) > 0, ExpectedNotaryName: notaryName})
		if code == "CRED_REVOKED_FOR_CAUSE" || code == "SEAL_SPENT" || code == "LOG_COMPROMISED" || code == "LOG_ENTRY_REVOKED" || code == "CRED_ISSUER_CLOSED" {
			return code
		}
		if code != "" {
			return "NOTARY_REQUIRED"
		}
		return ""
	}
}

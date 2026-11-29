package contracts

import (
	"encoding/json"
	"testing"

	"seallink-cleanroom/internal/chain"
	"seallink-cleanroom/internal/journal"
	"seallink-cleanroom/internal/vecutil"
)

// step8Codes are the refusals VerifyContractBundle may own for invocation vectors.
var step8Codes = map[string]bool{"": true, "CONTRACT_NOT_PRESENTED": true, "CONTRACT_ID_MISMATCH": true, "SEAL_SPENT": true,
	"CONTRACT_ASSENT_INVALID": true, "CONTRACT_SEAL_MISSING": true, "SEAL_UNAVAILABLE": true, "CONTRACT_TERMS_MISMATCH": true,
	"GRANT_WINDOW_CLOSED": true, "CONTRACT_CONFIG_MISMATCH": true, "CHAIN_MISMATCH": true, "CHAIN_FRAME_INVALID": true}

// laterStep lists contract-bound vectors whose expected refusal belongs to a pipeline step
// after Step 8 (here: Step 11a sets.auth entry seal).
var laterStep = map[string]bool{"d16-q5-name-recipient-spent-auth-seal-refuse": true}

// TestBundleVectors runs VerifyContractBundle over contract-bound invocation vectors whose
// expected refusal is a Step-8 code (or admit). Diagnostic: other pipeline steps are not
// executed, so only Step-8 expectations are compared.
func TestBundleVectors(t *testing.T) {
	for _, f := range []string{"vectors/security-conformance.json", "vectors/refusal-coverage-matrix.json"} {
		d := vecutil.Load(f).(map[string]any)
		for _, x := range d["cases"].([]any) {
			c := x.(map[string]any)
			if c["runner"] != "invocation" {
				continue
			}
			id, _ := c["id"].(string)
			if id == "" {
				id, _ = c["code"].(string)
			}
			want, _ := c["expected_refusal"].(string)
			if !step8Codes[want] {
				continue
			}
			in := c["inputs"].(map[string]any)
			b, _ := in["bundle"].(map[string]any)
			gs, _ := b["grants"].([]any)
			if len(gs) == 0 {
				continue
			}
			g := chain.Mp(gs[0].(map[string]any), "payload")
			if chain.S(g, "contract_id") == "" {
				continue
			}
			v := chain.New(in["chain"])
			jm, _ := in["journal"].(map[string]any)
			e := &Env{V: v, Modules: map[string]bool{"core": true}, Journal: journal.FromDict(jm), OperatorMinDepth: 1, MaxHistorySteps: 4096, MaxAutomatonSteps: 1024, RequireWriter: true}
			if n, ok := in["operator_min_depth"].(json.Number); ok {
				e.OperatorMinDepth, _ = n.Int64()
			}
			if p, ok := in["trusted_origin_issuer_pins"].([]any); ok {
				e.TrustedPins = p
			}
			e.Bundle, _ = in["origin_bundle"].(map[string]any)
			e.BundlesByOID, _ = in["origin_bundles_by_oid"].(map[string]any)
			assents, _ := b["contract_assents"].([]any)
			cb := ContractBundle{Contract: chain.Mp(b, "contract"), Framework: chain.Mp(b, "framework_contract"), Assents: assents,
				DisclosedClauses: chain.Mp(b, "disclosed_clauses"), ContractAnchorTxid: chain.S(b, "contract_anchor_txid"), AssentAnchors: chain.Mp(b, "assent_anchors")}
			o := BundleOpts{RuntimeConfigSHA256: chain.S(chain.Mp(in, "executor_cfg"), "runtime_config_sha256")}
			args := chain.Mp(chain.Mp(chain.Mp(in, "invocation"), "payload"), "arguments")
			if chain.S(chain.Mp(chain.Mp(in, "invocation"), "payload"), "action") == "agent/session" {
				o.ArgsConfigSHA256 = chain.S(args, "config_sha256")
				o.RequireConfig = chain.S(args, "op") == "start"
			}
			got := VerifyContractBundle(e, g, cb, o)
			if got != want && !laterStep[id] {
				t.Errorf("%s: want %q got %q", id, want, got)
			}
		}
	}
}

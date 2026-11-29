package runner

import (
	"seallink-cleanroom/internal/chain"
	"seallink-cleanroom/internal/contracts"
	"seallink-cleanroom/internal/journal"
)

// contractEnv builds the contracts.Env for one case (RUNNERS.md §2 defaults).
func contractEnv(c *Case) *contracts.Env {
	g := NewCfg(c)
	return &contracts.Env{
		V:                   chain.New(c.Inputs["chain"]),
		Modules:             g.Modules,
		TrustedPins:         g.TrustedOriginPins,
		Journal:             journal.FromDict(inMap(c, "journal")),
		OperatorMinDepth:    g.OperatorMinDepth,
		MaxHistorySteps:     g.MaxHistorySteps,
		MaxAutomatonSteps:   g.MaxAutomatonSteps,
		RequireWriter:       g.RequireWriter,
		Bundle:              inMap(c, "origin_bundle"),
		BundlesByOID:        inMap(c, "origin_bundles_by_oid"),
		AllowedFido2Origins: g.AllowedFido2Origins,
	}
}

func optInt(c *Case, k string) *int64 {
	if _, ok := c.Inputs[k]; !ok {
		return nil
	}
	if c.Inputs[k] == nil {
		return nil
	}
	v := inInt(c, k, 0)
	return &v
}

func assentOpts(c *Case) contracts.AssentOpts {
	return contracts.AssentOpts{
		AnchorHeight:       optInt(c, "anchor_height"),
		AnchorTime:         optInt(c, "anchor_time"),
		ContractAnchorTxid: inStr(c, "contract_anchor_txid", ""),
		AssentAnchorTxid:   inStr(c, "assent_anchor_txid", ""),
		AssentBatchProof:   inMap(c, "assent_batch_proof"),
	}
}

func init() {
	Register("assent", func(c *Case) Outcome {
		e := contractEnv(c)
		r := contracts.VerifyAssent(e, inMap(c, "contract"), inMap(c, "assent"), assentOpts(c))
		return FromCode(r.Code)
	})
	Register("contract_assents", func(c *Case) Outcome {
		e := contractEnv(c)
		code := contracts.VerifyContractAssents(e, inMap(c, "contract"), arrOf(c.Inputs["assents"]), assentOpts(c), inMap(c, "assent_anchors"))
		return FromCode(code)
	})
}

func init() {
	Register("termination", func(c *Case) Outcome {
		e := contractEnv(c)
		return FromCode(contracts.VerifyTermination(e, inMap(c, "contract"), inMap(c, "termination"), contracts.TerminationOpts{SpendTxid: inStr(c, "spend_txid", "")}))
	})
	Register("verdict", func(c *Case) Outcome {
		e := contractEnv(c)
		return FromCode(contracts.VerifyVerdict(e, inMap(c, "contract"), inMap(c, "verdict"), contracts.VerdictOpts{AnchorTxid: inStr(c, "anchor_txid", ""), PrevVerdict: inMap(c, "prev_verdict")}))
	})
}

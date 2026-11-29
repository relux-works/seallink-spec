package runner

import (
	"seallink-cleanroom/internal/chain"
	"seallink-cleanroom/internal/contracts"
	"seallink-cleanroom/internal/journal"
	"seallink-cleanroom/internal/logs"
	"seallink-cleanroom/internal/names"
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

// historical_rereg (RUNNERS.md §4.4): from ONE ChainView, the new holder resolves (ADMIT),
// the old holder is no longer the live holder (NAME_OWNER_MISMATCH), the historical eternal
// credential anchored while registration #1 was live admits, and a credential anchored after
// expiry of registration #1 refuses NAME_EXPIRED (SL-LDGR-002, SL-CONT-010).
func runHistoricalRereg(c *Case) Outcome {
	g := NewCfg(c)
	v := chain.New(c.Inputs["chain"])
	if v == nil {
		return Refuse("CHAIN_UNHEALTHY")
	}
	if v.Network() != g.PinnedNetwork || v.Genesis() != g.PinnedGenesis {
		return Refuse("CHAIN_MISMATCH")
	}
	name := inStr(c, "name", "")
	base := names.Opts{MaxHistorySteps: g.MaxHistorySteps, RequireWriter: g.RequireWriter, RequireHistory: g.RequireHistory, Profile: profileOf(v)}
	// 1. new holder
	o := base
	o.ExpectedRegistration, o.ExpectedOwnerPolicy = inMap(c, "new_registration"), inMap(c, "new_owner_policy")
	if _, code := names.Resolve(v, name, o); code != "" {
		return Outcome{Verdict: "REFUSE", Refusal: code, Detail: "new holder"}
	}
	// 2. old holder at tip: the live registration is no longer (old_registration, old_owner_policy)
	o = base
	o.ExpectedOwnerPolicy = inMap(c, "old_owner_policy")
	res, code := names.Resolve(v, name, o)
	if code == "" && res != nil && namesRegEq(res.Registration, inMap(c, "old_registration")) {
		return Outcome{Verdict: "REFUSE", Refusal: "POSTCONDITION", Detail: "old holder still live"}
	}
	if code == "" {
		code = "NAME_OWNER_MISMATCH"
	}
	if code != "NAME_OWNER_MISMATCH" {
		return Outcome{Verdict: "REFUSE", Refusal: "POSTCONDITION", Detail: "old holder live: " + code}
	}
	// 3/4. historical eternal credentials
	x := &logs.Ctx{V: v, J: journal.FromDict(inMap(c, "journal")), OperatorMinDepth: g.OperatorMinDepth, MaxSteps: g.MaxTotal0x14Steps,
		MaxHistorySteps: g.MaxHistorySteps, RequireWriter: g.RequireWriter, Profile: profileOf(v), Modules: g.Modules,
		PinNet: g.PinnedNetwork, PinGenesis: g.PinnedGenesis}
	doc := logs.DocOpts{AllowReinstatement: g.AllowReinstatement, TrustedPins: g.TrustedOriginPins, MaxAutomatonSteps: g.MaxAutomatonSteps}
	doc.AnchorTxid = inStr(c, "old_anchor_txid", "")
	if code := x.VerifyCredential(c.Inputs["old_credential"], doc); code != "" {
		return Outcome{Verdict: "REFUSE", Refusal: code, Detail: "old credential"}
	}
	doc.AnchorTxid = inStr(c, "post_expiry_anchor_txid", "")
	if code := x.VerifyCredential(c.Inputs["post_expiry_credential"], doc); code != "NAME_EXPIRED" {
		return Outcome{Verdict: "REFUSE", Refusal: "POSTCONDITION", Detail: "post-expiry credential: " + code}
	}
	return Admit()
}

func namesRegEq(a, b map[string]any) bool {
	av, _ := chain.I(a, "vout")
	bv, _ := chain.I(b, "vout")
	return chain.S(a, "txid") == chain.S(b, "txid") && av == bv
}

func init() { Register("historical_rereg", runHistoricalRereg) }

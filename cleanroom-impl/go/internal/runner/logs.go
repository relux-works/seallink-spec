package runner

import (
	"seallink-cleanroom/internal/chain"
	"seallink-cleanroom/internal/journal"
	"seallink-cleanroom/internal/logs"
)

// logCtx builds the per-case 0x14 verifier context (RUNNERS.md §2 defaults).
func logCtx(c *Case) (*logs.Ctx, *Cfg) {
	g := NewCfg(c)
	v := chain.New(c.Inputs["chain"])
	x := &logs.Ctx{V: v, J: journal.FromDict(inMap(c, "journal")), OperatorMinDepth: g.OperatorMinDepth,
		RequiredDepth: inInt(c, "required_depth", 0), MaxSteps: g.MaxTotal0x14Steps, MaxHistorySteps: g.MaxHistorySteps,
		RequireWriter: g.RequireWriter, Profile: profileOf(v), Modules: g.Modules, PinNet: g.PinnedNetwork, PinGenesis: g.PinnedGenesis}
	return x, g
}

// docOpts maps the shared credential / notary / release runner inputs.
func docOpts(c *Case, g *Cfg) logs.DocOpts {
	o := logs.DocOpts{AnchorTxid: inStr(c, "anchor_txid", ""), LogCtx: inMap(c, "log_ctx"), ExpectedLogID: inStr(c, "expected_log_id", ""),
		AllowReinstatement: g.AllowReinstatement, OriginBundle: inMap(c, "origin_bundle"), TrustedPins: g.TrustedOriginPins,
		MaxAutomatonSteps: g.MaxAutomatonSteps, WithdrawalDoc: inMap(c, "withdrawal_doc"),
		ExpectedNotaryName: inStr(c, "expected_notary_name", ""), ExpectedChild: inMap(c, "expected_child_binding"),
		ContractObj: inMap(c, "contract_obj")}
	_, o.HasLogCtx = c.Inputs["log_ctx"]
	if _, ok := c.Inputs["heartbeat_max_blocks"]; ok {
		o.Heartbeat, o.HasHeartbeat = inInt(c, "heartbeat_max_blocks", 0), true
	}
	if sk, ok := c.Inputs["supported_kinds"].([]any); ok {
		o.HasSupported = true
		for _, k := range sk {
			if s, ok := k.(string); ok {
				o.SupportedKinds = append(o.SupportedKinds, s)
			}
		}
	}
	if an, ok := c.Inputs["allowed_notaries"].([]any); ok {
		o.AllowedNotaries, o.HasAllowed = an, true
	}
	return o
}

func postFail(d string) Outcome {
	return Outcome{Verdict: "REFUSE", Refusal: "POSTCONDITION", Detail: d}
}

func init() {
	Register("credential", func(c *Case) Outcome {
		x, g := logCtx(c)
		return FromCode(x.VerifyCredential(c.Inputs["credential"], docOpts(c, g)))
	})
	Register("notary_act", func(c *Case) Outcome {
		x, g := logCtx(c)
		n, ok := c.Inputs["notary"]
		if !ok {
			n = c.Inputs["notary_act"]
		}
		return FromCode(x.VerifyNotary(n, docOpts(c, g)))
	})
	Register("release", func(c *Case) Outcome {
		x, g := logCtx(c)
		return FromCode(x.VerifyRelease(c.Inputs["release"], docOpts(c, g)))
	})
	Register("artifact_ticket", func(c *Case) Outcome {
		x, g := logCtx(c)
		return FromCode(x.VerifyTicket(c.Inputs["ticket"], logs.TicketOpts{Policy: inMap(c, "policy"),
			Provisional: arrOf(c.Inputs["provisional_revocations"]), BundlesByOID: inMap(c, "origin_bundles_by_oid"), ObsCfg: g.Obs(0)}))
	})
	Register("log_fraud", func(c *Case) Outcome {
		x, g := logCtx(c)
		_, code := x.VerifyFraud(c.Inputs["fraud"])
		writes, closures := 0, 0
		if x.J != nil {
			writes = x.J.Writes
			for _, e := range x.J.Entries {
				if e["kind"] == "closure" {
					closures++
				}
			}
		}
		if inBool(c, "expect_zero_writes", false) && writes != 0 {
			return postFail("journal writes")
		}
		if inBool(c, "expect_zero_closures", false) && closures != 0 {
			return postFail("closures")
		}
		if code != "" {
			return Refuse(code)
		}
		if t := inMap(c, "post_fraud_ticket"); t != nil {
			return FromCode(x.VerifyTicket(t, logs.TicketOpts{Policy: inMap(c, "post_fraud_policy"), ObsCfg: g.Obs(0)}))
		}
		if r := inMap(c, "post_fraud_release"); r != nil {
			o := docOpts(c, g)
			o.LogCtx = inMap(c, "post_fraud_log_ctx")
			return FromCode(x.VerifyRelease(r, o))
		}
		return Admit()
	})
	Register("log_checkpoint", func(c *Case) Outcome {
		x, _ := logCtx(c)
		if x.V == nil {
			return Refuse("CHAIN_UNHEALTHY")
		}
		o := logs.CPOpts{IsHead: inBool(c, "is_head", true), Prev: inMap(c, "prev_checkpoint"), PrevTxid: inStr(c, "prev_checkpoint_txid", ""),
			GenesisSeal: inMap(c, "genesis_seal"), PredTerminal: inMap(c, "predecessor_terminal_checkpoint"), Journal: true}
		if pc, ok := c.Inputs["predecessor_chain"]; ok {
			o.PredChain, _ = pc.([]any)
			o.HasPredChain = true
			if o.PredChain == nil {
				return Refuse("CHAIN_FRAME_INVALID")
			}
		}
		cp, code := x.VerifyCheckpoint(c.Inputs["checkpoint"], inStr(c, "checkpoint_txid", ""), o)
		out := FromCode(code)
		if n, ok := c.Inputs["expect_journal_writes"]; ok {
			want := inInt(c, "expect_journal_writes", -1)
			got := 0
			if x.J != nil {
				got = x.J.Writes
			}
			_ = n
			if int64(got) != want {
				return postFail("journal writes")
			}
		}
		if inBool(c, "expect_closure_written", false) {
			if x.J == nil || x.J.Writes == 0 || cp == nil {
				return postFail("closure not written")
			}
			if _, ok := x.J.Closed("log", cp.LogID); !ok {
				return postFail("closure not written")
			}
		}
		if t := inStr(c, "expect_log_head_txid", ""); t != "" {
			if x.J == nil || cp == nil || x.J.LogHeads[cp.LogID] == nil || x.J.LogHeads[cp.LogID]["checkpoint_txid"] != t {
				return postFail("log head txid")
			}
		}
		if inBool(c, "replay_restart_check", false) && code == "" {
			if !logs.ReplayCheck(x.J) {
				return postFail("replay")
			}
			if x.J != nil && cp != nil && x.J.LogHeads[cp.LogID] == nil {
				return postFail("log head not persisted")
			}
		}
		return out
	})
}

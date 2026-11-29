package runner

import (
	"seallink-cleanroom/internal/chain"
	"seallink-cleanroom/internal/journal"
	"seallink-cleanroom/internal/origin"
)

func gateOpts(c *Case, g *Cfg, j *journal.Journal) origin.GateOpts {
	o := origin.GateOpts{TrustedPins: g.TrustedOriginPins, Bundle: inMap(c, "origin_bundle"), BundlesByOID: inMap(c, "origin_bundles_by_oid"),
		Journal: j, OperatorMinDepth: g.OperatorMinDepth, MaxAutomatonSteps: g.MaxAutomatonSteps, MaxHistorySteps: g.MaxHistorySteps,
		HistoricalOnly: inBool(c, "historical_existence_only", false), AtTime: inInt(c, "at_time", 0)}
	if _, ok := c.Inputs["at_height"]; ok {
		h := inInt(c, "at_height", 0)
		o.AtHeight = &h
	}
	return o
}

func init() {
	Register("origin_status", func(c *Case) Outcome {
		g := NewCfg(c)
		v := chain.New(c.Inputs["chain"])
		j := journal.FromDict(inMap(c, "journal"))
		ctx, code := origin.Run(v, inMap(c, "origin_bundle"), gateOpts(c, g, j))
		if code != "" {
			return Refuse(code)
		}
		if id := inStr(c, "assert_binding_id", ""); id != "" && id != ctx.ActiveBindingID {
			return Outcome{Verdict: "REFUSE", Refusal: "RECOVERY_FORBIDDEN", Detail: "active binding " + ctx.ActiveBindingID}
		}
		if b, ok := c.Inputs["expect_recovery_burned"].(bool); ok && b != ctx.RecoveryBurned {
			return Outcome{Verdict: "REFUSE", Refusal: "POSTCONDITION", Detail: "recovery_burned"}
		}
		if s := inStr(c, "expect_recovery_outcome", ""); s != "" && s != ctx.RecoveryOutcome {
			return Outcome{Verdict: "REFUSE", Refusal: "POSTCONDITION", Detail: "recovery_outcome=" + ctx.RecoveryOutcome}
		}
		if s := inStr(c, "expect_rebind_outcome", ""); s != "" && s != ctx.RebindOutcome {
			return Outcome{Verdict: "REFUSE", Refusal: "POSTCONDITION", Detail: "rebind_outcome=" + ctx.RebindOutcome}
		}
		if s := inStr(c, "expect_active_name", ""); s != "" && s != ctx.St.EffectiveName {
			return Outcome{Verdict: "REFUSE", Refusal: "POSTCONDITION", Detail: "active_name=" + ctx.St.EffectiveName}
		}
		return Outcome{Verdict: ctx.St.Verdict()}
	})
}

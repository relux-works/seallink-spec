package runner

import (
	"seallink-cleanroom/internal/authz"
	"seallink-cleanroom/internal/chain"
)

func init() {
	Register("issuer_role", func(c *Case) Outcome {
		g := NewCfg(c)
		v := chain.New(c.Inputs["chain"])
		h := inInt(c, "anchor_height", 0)
		_, code := authz.VerifyIssuerRole(v, inMap(c, "issuer_pin"), inMap(c, "envelope"), inStr(c, "role", ""), &h,
			authz.IssuerOpts{MaxHistorySteps: g.MaxHistorySteps, Profile: profileOf(v), RequireWriter: g.RequireWriter, ResolveAtTip: inBool(c, "resolve_at_tip", false), VerifyEnvelope: true})
		return FromCode(code)
	})
}

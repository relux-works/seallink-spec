package runner

import (
	"seallink-cleanroom/internal/chain"
	"seallink-cleanroom/internal/names"
)

func profileOf(v *chain.View) chain.Profile {
	if v == nil {
		return chain.Profiles["main"]
	}
	if p, ok := chain.Profiles[v.Network()]; ok {
		return p
	}
	return chain.Profiles["main"]
}

func nameOpts(c *Case, g *Cfg, v *chain.View) names.Opts {
	o := names.Opts{
		ExpectedRegistration: inMap(c, "expected_registration"),
		ExpectedOwnerPolicy:  inMap(c, "expected_owner_policy"),
		MaxHistorySteps:      g.MaxHistorySteps,
		RequireWriter:        g.RequireWriter,
		RequireHistory:       g.RequireHistory,
		Profile:              profileOf(v),
	}
	if _, ok := c.Inputs["at_height"]; ok {
		h := inInt(c, "at_height", 0)
		o.AtHeight = &h
	}
	if _, ok := c.Inputs["origin_bundle"]; ok {
		o.HasOriginBundle = true
	}
	return o
}

// JournalManifestHeads extracts manifest_heads from a journal dict.
func JournalManifestHeads(j map[string]any) []map[string]any {
	var out []map[string]any
	for _, x := range arrOf(j["manifest_heads"]) {
		if m, ok := x.(map[string]any); ok {
			out = append(out, m)
		}
	}
	return out
}

func arrOf(v any) []any { a, _ := v.([]any); return a }

func init() {
	Register("name_resolve", func(c *Case) Outcome {
		g := NewCfg(c)
		v := chain.New(c.Inputs["chain"])
		res, code := names.Resolve(v, inStr(c, "name", ""), nameOpts(c, g, v))
		if code != "" {
			return Refuse(code)
		}
		if role := inStr(c, "check_role", ""); role != "" {
			var rh *int64
			if _, ok := c.Inputs["recent_block_height"]; ok {
				h := inInt(c, "recent_block_height", 0)
				rh = &h
			}
			if _, code := res.RolePolicy(role, inMap(c, "presented_role_policy"), rh); code != "" {
				return Refuse(code)
			}
		}
		if inBool(c, "check_manifest", false) {
			if _, code := res.Manifest(v, inMap(c, "manifests"), JournalManifestHeads(inMap(c, "journal"))); code != "" {
				return Refuse(code)
			}
		}
		return Admit()
	})
}

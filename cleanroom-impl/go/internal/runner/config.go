package runner

import (
	"encoding/hex"
	"encoding/json"

	"seallink-cleanroom/internal/chain"
)

// Cfg is the fresh verifier configuration for one case (RUNNERS.md §2).
type Cfg struct {
	PinnedNetwork          string
	PinnedGenesis          string
	OperatorMinDepth       int64
	AllowWindowOnly        bool
	TrustedOriginPins      []any
	MaxHistorySteps        int64
	MaxAutomatonSteps      int64
	MaxTotal0x14Steps      int64
	RequireBracket         bool
	AllowedFido2Origins    []string
	AllowReinstatement     bool
	IsForeignService       bool
	RiskClass              int
	RequireWriter          bool
	RequireHistory         bool
	Mode                   string
	ExpectedProvAuthAlg    string
	MinimumChainwork       string
	RequireWitness         bool
	WriteTokenActive       bool
	Modules                map[string]bool
}

func in(c *Case, k string) (any, bool) { v, ok := c.Inputs[k]; return v, ok }

func inStr(c *Case, k, def string) string {
	if s, ok := c.Inputs[k].(string); ok {
		return s
	}
	return def
}

func inInt(c *Case, k string, def int64) int64 {
	if n, ok := c.Inputs[k].(json.Number); ok {
		if i, err := n.Int64(); err == nil {
			return i
		}
	}
	return def
}

func inBool(c *Case, k string, def bool) bool {
	if b, ok := c.Inputs[k].(bool); ok {
		return b
	}
	return def
}

func inMap(c *Case, k string) map[string]any { m, _ := c.Inputs[k].(map[string]any); return m }

func inHex(c *Case, k string) []byte {
	b, _ := hex.DecodeString(inStr(c, k, ""))
	return b
}

// NewCfg builds the default configuration overridden by case inputs.
func NewCfg(c *Case) *Cfg {
	g := &Cfg{
		PinnedNetwork:       inStr(c, "pinned_network", "main"),
		PinnedGenesis:       inStr(c, "pinned_genesis", chain.MainGenesis),
		OperatorMinDepth:    inInt(c, "operator_min_depth", 1),
		AllowWindowOnly:     inBool(c, "allow_window_only", false),
		MaxHistorySteps:     inInt(c, "max_history_steps", 4096),
		MaxAutomatonSteps:   inInt(c, "max_automaton_steps", 1024),
		MaxTotal0x14Steps:   inInt(c, "max_total_0x14_steps", 16384),
		RequireBracket:      inBool(c, "require_observation_bracket", true),
		AllowReinstatement:  inBool(c, "allow_reinstatement", true),
		IsForeignService:    inBool(c, "is_foreign_service", false),
		RiskClass:           int(inInt(c, "risk_class", 1)),
		RequireWriter:       inBool(c, "require_writer", true),
		RequireHistory:      inBool(c, "require_history", true),
		Mode:                inStr(c, "mode", "activate"),
		ExpectedProvAuthAlg: inStr(c, "expected_provisional_auth_alg", "bip340"),
		MinimumChainwork:    "0",
		RequireWitness:      inBool(c, "require_witness", true),
		WriteTokenActive:    inBool(c, "write_token_active", true),
		Modules:             Modules(c),
	}
	if p, ok := c.Inputs["trusted_origin_issuer_pins"].([]any); ok {
		g.TrustedOriginPins = p
	}
	if a, ok := c.Inputs["allowed_fido2_origins"].([]any); ok {
		for _, x := range a {
			if s, ok := x.(string); ok {
				g.AllowedFido2Origins = append(g.AllowedFido2Origins, s)
			}
		}
	}
	return g
}

// Obs returns the observation configuration for risk class rc (0 = configured default).
func (g *Cfg) Obs(rc int) chain.ObsConfig {
	if rc == 0 {
		rc = g.RiskClass
	}
	return chain.ObsConfig{PinnedNetwork: g.PinnedNetwork, PinnedGenesis: g.PinnedGenesis, RequireBracket: g.RequireBracket, RiskClass: rc}
}

// EffDepth returns max(required, operator_min_depth, 1).
func (g *Cfg) EffDepth(required int64) int64 {
	d := required
	if g.OperatorMinDepth > d {
		d = g.OperatorMinDepth
	}
	if d < 1 {
		d = 1
	}
	return d
}

package chain

import "regexp"

// ObsConfig is the local verifier configuration consulted by observation checks.
type ObsConfig struct {
	PinnedNetwork  string
	PinnedGenesis  string
	RequireBracket bool
	RiskClass      int
}

var hex64 = regexp.MustCompile(`^[0-9a-f]{64}$`)

func tipRefEq(r map[string]any, hash string, height int64) bool {
	h, ok := I(r, "height")
	return ok && S(r, "hash") == hash && h == height
}

// CheckBracket implements Step 4a (CHAIN_OBSERVATION_VOID).
func (v *View) CheckBracket(require bool) string {
	ob, present := v.M["observation_bracket"]
	if !present {
		if require {
			return "CHAIN_OBSERVATION_VOID"
		}
		return ""
	}
	obm, ok := ob.(map[string]any)
	if !ok {
		return "CHAIN_OBSERVATION_VOID"
	}
	if c, _ := B(obm, "consistent"); !c {
		return "CHAIN_OBSERVATION_VOID"
	}
	st, en := Mp(obm, "start"), Mp(obm, "end")
	if st == nil || en == nil {
		return "CHAIN_OBSERVATION_VOID"
	}
	sh, _ := I(st, "height")
	eh, _ := I(en, "height")
	if S(st, "hash") != S(en, "hash") || sh != eh {
		return "CHAIN_OBSERVATION_VOID"
	}
	if !tipRefEq(st, v.TipHash(), v.TipHeight()) {
		return "CHAIN_OBSERVATION_VOID"
	}
	if rt, ok := v.M["rebracket_tip"]; ok {
		rtm, _ := rt.(map[string]any)
		if !tipRefEq(rtm, v.TipHash(), v.TipHeight()) {
			return "CHAIN_OBSERVATION_VOID"
		}
	}
	return ""
}

// CheckChainID implements Step 4b (CHAIN_MISMATCH): registered profile and local pins.
func (v *View) CheckChainID(pinNet, pinGenesis string) string {
	p, ok := Profiles[v.Network()]
	if !ok {
		return "CHAIN_MISMATCH"
	}
	if pinNet != "" && v.Network() != pinNet {
		return "CHAIN_MISMATCH"
	}
	if pinGenesis != "" && v.Genesis() != pinGenesis {
		return "CHAIN_MISMATCH"
	}
	if p.Genesis != "" && v.Genesis() != p.Genesis {
		return "CHAIN_MISMATCH"
	}
	return ""
}

// CheckHealth implements Step 4c (CHAIN_UNHEALTHY).
func (v *View) CheckHealth() string {
	bh, ok1 := I(v.M, "best_header_height")
	ibd, ok2 := B(v.M, "in_ibd")
	txi, ok3 := B(v.M, "txindex")
	nr, ok4 := B(v.M, "node_reachable")
	if !ok1 || !ok2 || !ok3 || !ok4 {
		return "CHAIN_UNHEALTHY"
	}
	if !nr || ibd || !txi {
		return "CHAIN_UNHEALTHY"
	}
	if bh-v.TipHeight() > Lag {
		return "CHAIN_UNHEALTHY"
	}
	return ""
}

// CheckPeers implements Step 4d (CHAIN_UNHEALTHY / CHAIN_NODE_DISAGREEMENT).
func (v *View) CheckPeers() string {
	peers, ok := v.M["comparison_peers"].([]any)
	if !ok || len(peers) == 0 {
		return "CHAIN_UNHEALTHY"
	}
	healthy := 0
	disagree := false
	for _, p := range peers {
		pm, ok := p.(map[string]any)
		if !ok {
			return "CHAIN_UNHEALTHY"
		}
		if h, _ := B(pm, "healthy"); !h {
			continue
		}
		ht, okh := I(pm, "height")
		hash := S(pm, "hash_at_tip")
		if !okh || !hex64.MatchString(hash) {
			return "CHAIN_UNHEALTHY"
		}
		healthy++
		if ht > v.TipHeight() || hash != v.TipHash() {
			disagree = true
		}
	}
	if healthy == 0 {
		return "CHAIN_UNHEALTHY"
	}
	if disagree {
		return "CHAIN_NODE_DISAGREEMENT"
	}
	return ""
}

// CheckClock implements Step 4e (CHAIN_CLOCK_ERROR) for decision clock now.
func (v *View) CheckClock(now int64, haveNow bool) string {
	wm, ok1 := I(v.M, "clock_watermark")
	_, ok2 := I(v.M, "tip_first_sight")
	if !haveNow || !ok1 || !ok2 {
		return "CHAIN_CLOCK_ERROR"
	}
	if p, ok := Profiles[v.Network()]; ok && !p.IsRegtest {
		if S(v.M, "clock_source") == "regtest_deterministic" {
			return "CHAIN_CLOCK_ERROR"
		}
	}
	if now < wm {
		return "CHAIN_CLOCK_ERROR"
	}
	if v.HeaderTime()-now > FutureBoundS {
		return "CHAIN_CLOCK_ERROR"
	}
	return ""
}

// Cutoff returns the tip-age cutoff for a risk class.
func Cutoff(rc int) int64 {
	if rc == 2 {
		return 5400
	}
	return 3600
}

// CheckStale implements Step 4f (CHAIN_TIP_STALE).
func (v *View) CheckStale(now int64, rc int) string {
	fs, _ := I(v.M, "tip_first_sight")
	age := now - v.HeaderTime()
	if a2 := now - fs; a2 > age {
		age = a2
	}
	if age > Cutoff(rc) {
		return "CHAIN_TIP_STALE"
	}
	return ""
}

// CheckObservation runs Steps 4a-4f in strict order.
func (v *View) CheckObservation(c ObsConfig) string {
	if v == nil {
		return "CHAIN_UNHEALTHY"
	}
	if r := v.CheckBracket(c.RequireBracket); r != "" {
		return r
	}
	if r := v.CheckChainID(c.PinnedNetwork, c.PinnedGenesis); r != "" {
		return r
	}
	if r := v.CheckHealth(); r != "" {
		return r
	}
	if r := v.CheckPeers(); r != "" {
		return r
	}
	now, haveNow := I(v.M, "now")
	if r := v.CheckClock(now, haveNow); r != "" {
		return r
	}
	return v.CheckStale(now, c.RiskClass)
}

// CheckRebracket runs the pre-effect recheck variant using rebracket_tip.
func (v *View) CheckRebracket(c ObsConfig) string {
	if v == nil {
		return "CHAIN_UNHEALTHY"
	}
	if r := v.CheckBracket(c.RequireBracket); r != "" {
		return r
	}
	rt, ok := v.M["rebracket_tip"].(map[string]any)
	if !ok {
		if c.RequireBracket {
			return "CHAIN_OBSERVATION_VOID"
		}
	} else if !tipRefEq(rt, v.TipHash(), v.TipHeight()) {
		return "CHAIN_OBSERVATION_VOID"
	}
	if r := v.CheckChainID(c.PinnedNetwork, c.PinnedGenesis); r != "" {
		return r
	}
	if r := v.CheckHealth(); r != "" {
		return r
	}
	if r := v.CheckPeers(); r != "" {
		return r
	}
	now, haveNow := I(v.M, "now")
	ht, fs := v.HeaderTime(), int64(0)
	fs, _ = I(v.M, "tip_first_sight")
	if rt != nil {
		if n, ok := I(rt, "now"); ok {
			now, haveNow = n, true
		}
		// SPEC-GAP: vectors carry rebracket_tip.header_time / first_sight although
		// ChainViewTipRef (chainview.schema.json) only allows hash/height/now.
		if h, ok := I(rt, "header_time"); ok {
			ht = h
		}
		if f, ok := I(rt, "first_sight"); ok {
			fs = f
		}
	}
	if r := v.CheckClock(now, haveNow); r != "" {
		return r
	}
	if ht-now > FutureBoundS {
		return "CHAIN_CLOCK_ERROR"
	}
	age := now - ht
	if a2 := now - fs; a2 > age {
		age = a2
	}
	if age > Cutoff(c.RiskClass) {
		return "CHAIN_TIP_STALE"
	}
	return ""
}

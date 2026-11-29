package main

import (
	"bytes"
	"encoding/asn1"
	"encoding/hex"
	"encoding/json"
	"math/big"
	"reflect"
	"strconv"
	"strings"
)

const coreMainGenesis = "000000000062b72c5e2ceb45fbc8587e807c155b0da735e6483dfba2f0a9c770"

func coreMap(v any) map[string]any { m, _ := v.(map[string]any); return m }
func coreList(v any) []any         { a, _ := v.([]any); return a }
func coreStr(v any) string         { s, _ := v.(string); return s }
func coreInt(v any, missing int64) int64 {
	var n int64
	switch v := v.(type) {
	case json.Number:
		i, e := v.Int64()
		if e != nil {
			return missing
		}
		n = i
	case int:
		n = int64(v)
	case int64:
		n = v
	default:
		return missing
	}
	if n < 0 || n > 9007199254740991 {
		return missing
	}
	return n
}
func coreHex(v any, n int) bool {
	s := coreStr(v)
	if len(s) != 2*n || strings.ToLower(s) != s {
		return false
	}
	_, err := hex.DecodeString(s)
	return err == nil
}
func coreAddr(v any) string { return hex.EncodeToString(wireSHA(wireJCS(v))) }
func coreCopy(m map[string]any) map[string]any {
	c := map[string]any{}
	for k, v := range m {
		c[k] = v
	}
	return c
}
func coreResult(code string) (string, bool) {
	if code == "" {
		return "ADMIT", true
	}
	return code, true
}

func coreObserve(in map[string]any) string {
	c := coreMap(in["chain"])
	net, gen := in["pinned_network"], in["pinned_genesis"]
	if net == nil {
		net = "main"
	}
	if gen == nil {
		gen = coreMainGenesis
	}
	if (net != "main" && net != "regtest") || net != c["network"] || !coreHex(gen, 32) || gen != c["genesis"] || net == "main" && gen != coreMainGenesis {
		return "CHAIN_MISMATCH"
	}
	height := coreInt(c["tip_height"], -1)
	hash := coreStr(c["tip_hash"])
	matches := func(v any) bool {
		p := coreMap(v)
		return height >= 0 && coreHex(hash, 32) && p["hash"] == hash && coreInt(p["height"], -1) == height
	}
	br := coreMap(c["observation_bracket"])
	again := coreMap(c["rebracket_tip"])
	if c["observation_bracket"] != nil || in["require_observation_bracket"] != false {
		if br["consistent"] != true || !matches(br["start"]) || !matches(br["end"]) {
			return "CHAIN_OBSERVATION_VOID"
		}
	}
	if again != nil && !matches(again) {
		return "CHAIN_OBSERVATION_VOID"
	}
	if height < 0 || !coreHex(hash, 32) || c["node_reachable"] != true || c["in_ibd"] != false || c["txindex"] != true {
		return "CHAIN_UNHEALTHY"
	}
	headers := coreInt(c["best_header_height"], -1)
	if headers < 0 || headers-height > 1 {
		return "CHAIN_UNHEALTHY"
	}
	healthy := false
	for _, v := range coreList(c["comparison_peers"]) {
		p := coreMap(v)
		if p["healthy"] != true {
			continue
		}
		ph := coreInt(p["height"], -1)
		if ph < 0 || !coreHex(p["hash_at_tip"], 32) || coreStr(p["id"]) == "" {
			return "CHAIN_UNHEALTHY"
		}
		healthy = true
		if ph > height || p["hash_at_tip"] != hash {
			return "CHAIN_NODE_DISAGREEMENT"
		}
	}
	if !healthy {
		return "CHAIN_UNHEALTHY"
	}
	now := coreInt(c["now"], -1)
	sight := coreInt(c["tip_first_sight"], -1)
	header := coreInt(c["tip_header_time"], -1)
	mark := coreInt(c["clock_watermark"], -1)
	ageAllowed := int64(3600)
	if coreInt(in["risk_class"], 1) == 2 {
		ageAllowed = 5400
	}
	clockCheck := func() string {
		if now < 0 || header < 0 || sight < 0 || mark < 0 || now < mark || header-now > 600 {
			return "CHAIN_CLOCK_ERROR"
		}
		if now-header > ageAllowed || now-sight > ageAllowed {
			return "CHAIN_TIP_STALE"
		}
		return ""
	}
	if net != "regtest" && c["clock_source"] != nil && c["clock_source"] != "operational_utc" && c["clock_source"] != "operational_memory" && c["clock_source"] != "operational_persisted" {
		return "CHAIN_CLOCK_ERROR"
	}
	if code := clockCheck(); code != "" {
		return code
	}
	if in["rebracket"] == true && again != nil {
		prev := now
		for k, p := range map[string]*int64{"now": &now, "first_sight": &sight, "header_time": &header} {
			if v, ok := again[k]; ok {
				*p = coreInt(v, -1)
			}
		}
		if now < prev {
			return "CHAIN_CLOCK_ERROR"
		}
		return clockCheck()
	}
	return ""
}

// A height-only fixture cannot demonstrate active-chain inclusion (SPEC-02 §4).
func coreTxDepth(c, tx map[string]any) (int64, bool) {
	h := coreInt(tx["confirmed_height"], -1)
	tip := coreInt(c["tip_height"], -1)
	if h < 0 || tip < h {
		return 0, true
	}
	hash := coreStr(tx["block_hash"])
	if hash == "" {
		return tip - h + 1, false
	}
	if !coreHex(hash, 32) || coreInt(coreMap(c["blocks"])[hash], -1) != h {
		return 0, true
	}
	return tip - h + 1, true
}
func coreDER(s any) bool {
	b, e := hex.DecodeString(coreStr(s))
	if e != nil || len(b) < 9 || len(b) > 73 || b[len(b)-1] != 1 {
		return false
	}
	var p struct{ R, S *big.Int }
	rest, e := asn1.Unmarshal(b[:len(b)-1], &p)
	if e != nil || len(rest) > 0 || p.R == nil || p.S == nil || p.R.Sign() <= 0 || p.S.Sign() <= 0 {
		return false
	}
	canon, e := asn1.Marshal(p)
	return e == nil && bytes.Equal(canon, b[:len(b)-1])
}
func coreSeal(in map[string]any, once bool) (string, bool) {
	if code := coreObserve(in); code != "" {
		return code, true
	}
	seal := coreMap(in["seal"])
	pol := coreMap(seal["script_policy"])
	spk, wscript, code := ledgerCompile(pol)
	if code != "" || once && pol["template"] != "single_use_1_of_2" {
		return "CHAIN_SCRIPT_UNSUPPORTED", true
	}
	c := coreMap(in["chain"])
	txs := coreMap(c["txs"])
	id := coreStr(seal["txid"])
	idx := coreInt(seal["vout"], -1)
	tx := coreMap(txs[id])
	out := coreMap(coreMap(tx["outputs"])[strconv.FormatInt(idx, 10)])
	floor := max(coreInt(in["operator_min_depth"], 1), coreInt(in["required_depth"], 1), int64(1))
	d, anchored := coreTxDepth(c, tx)
	if d < floor || out == nil {
		return "SEAL_UNAVAILABLE", true
	}
	if coreStr(out["script_pubkey_hex"]) != hex.EncodeToString(spk) {
		return "CHAIN_SCRIPT_UNSUPPORTED", true
	}
	var spend, spentInput map[string]any
	var spendID string
	for k, v := range txs {
		t := coreMap(v)
		dep, active := coreTxDepth(c, t)
		if dep == 0 && t["mempool"] != true && t["in_mempool"] != true {
			continue
		}
		for _, v := range coreList(t["inputs"]) {
			input := coreMap(v)
			if input["prev_txid"] != id || coreInt(input["prev_vout"], -2) != idx {
				continue
			}
			if spend != nil || (!active && dep > 0) {
				return "", false
			}
			spend = t
			spentInput = input
			spendID = k
		}
	}
	if hint := coreStr(out["spent_by_txid"]); hint != "" && hint != spendID {
		return "", false
	}
	if once {
		if spend == nil {
			if out["absent_from_utxo"] == true {
				return "SEAL_SPENT", true
			}
			return "SEAL_UNAVAILABLE", true
		}
		wit := coreList(spentInput["witness"])
		if len(wit) != 3 || wit[1] != "" || coreStr(wit[2]) != hex.EncodeToString(wscript) || !coreDER(wit[0]) {
			return "SEAL_SPENT", true
		}
		frame, code := coreTxFrame(spend, nil)
		if code != "" || frame["action"] != "0x11" || frame["commitment"] != in["invocation_content_addr"] || spendID != in["use_txid"] {
			return "SEAL_SPENT", true
		}
		if dep, _ := coreTxDepth(c, spend); dep < floor {
			return "CHAIN_DEPTH_INSUFFICIENT", true
		}
	} else if spend != nil || out["absent_from_utxo"] == true {
		return "SEAL_SPENT", true
	}
	if !anchored {
		return "", false
	}
	return "ADMIT", true
}
func coreTxFrame(tx map[string]any, h *uint64) (map[string]any, string) {
	entries := coreList(tx["opreturns"])
	if entries == nil && tx["opreturn_hex"] != nil {
		entries = []any{map[string]any{"script_pubkey_hex": tx["opreturn_hex"], "value_sat": 0}}
	}
	var result map[string]any
	for _, v := range entries {
		out := coreMap(v)
		script, e := hex.DecodeString(coreStr(out["script_pubkey_hex"]))
		if e != nil {
			return nil, "CHAIN_FRAME_INVALID"
		}
		frame, code := ledgerFrame(script, coreInt(out["value_sat"], -1), h)
		if code != "" {
			return nil, code
		}
		if frame != nil {
			if result != nil {
				return nil, "CHAIN_FRAME_INVALID"
			}
			result = frame
		}
	}
	return result, ""
}

func corePin(v any) bool {
	p := coreMap(v)
	if !schemaValid("schemas/common.schema.json#/$defs/NamePin", p) {
		return false
	}
	reg := coreMap(p["registration"])
	if len(p) != 3 || coreStr(p["name"]) == "" || !coreHex(reg["txid"], 32) || len(reg) != 2 || coreInt(reg["vout"], -1) < 0 {
		return false
	}
	_, _, err := ledgerCompile(coreMap(p["owner_policy"]))
	return err == ""
}
func runCore(runner string, in map[string]any) (string, bool) {
	switch runner {
	case "init_verifier":
		net := in["pinned_network"]
		gen := in["pinned_genesis"]
		if net == nil {
			net = "main"
		}
		if gen == nil {
			gen = coreMainGenesis
		}
		if (net != "main" && net != "regtest") || !coreHex(gen, 32) || net == "main" && gen != coreMainGenesis {
			return "CHAIN_MISMATCH", true
		}
		if _, present := in["trusted_origin_issuer_pins"]; present && coreList(in["trusted_origin_issuer_pins"]) == nil {
			return "ORIGIN_UNVERIFIED", true
		}
		for _, v := range coreList(in["trusted_origin_issuer_pins"]) {
			if !corePin(v) {
				return "ORIGIN_UNVERIFIED", true
			}
		}
		return "ADMIT", true
	case "chain_obs":
		return coreResult(coreObserve(in))
	case "seal", "single_use_seal":
		return coreSeal(in, runner == "single_use_seal")
	case "name_resolve":
		_, code := coreName(in)
		return coreResult(code)
	}
	return runCoreObjects(runner, in)
}
func coreEqual(a, b any) bool { return reflect.DeepEqual(a, b) }

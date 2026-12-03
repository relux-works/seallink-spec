package seallink

import (
	"bytes"
	"encoding/hex"
	"strconv"
)

const logBadFrame = "CHAIN_FRAME_INVALID"

// A scalar opreturn_hex alone contains neither an output position nor an
// amount. Corroborate both with an indexed output or positional opreturns.
func logFrameAtZero(tx M) (M, string) {
	outputs := Obj(tx["outputs"])
	var frame M
	var script string
	var knownZeroValue bool
	check := func(index int64, out M) string {
		b, err := hex.DecodeString(Str(out["script_pubkey_hex"]))
		if err != nil {
			return logBadFrame
		}
		f, code := DecodeFrame(b)
		if code != "" {
			return code
		}
		if f == nil {
			if index == 0 {
				return logBadFrame
			}
			return ""
		}
		if index != 0 || f["action"] != "0x14" {
			return logBadFrame
		}
		if script != "" && script != Str(out["script_pubkey_hex"]) {
			return logBadFrame
		}
		script = Str(out["script_pubkey_hex"])
		frame = f
		if v, ok := out["value_sat"]; ok {
			if lNum(v) != 0 {
				return logBadFrame
			}
			knownZeroValue = true
		}
		return ""
	}
	for k, v := range outputs {
		idx, err := strconv.ParseUint(k, 10, 32)
		if err != nil || strconv.FormatUint(idx, 10) != k {
			return nil, logBadFrame
		}
		if c := check(int64(idx), Obj(v)); c != "" {
			return nil, c
		}
	}
	seen := false
	for _, v := range Arr(tx["opreturns"]) {
		o := Obj(v)
		b, err := hex.DecodeString(Str(o["script_pubkey_hex"]))
		if err != nil {
			return nil, logBadFrame
		}
		f, c := DecodeFrame(b)
		if c != "" {
			return nil, c
		}
		if f == nil {
			continue
		}
		if seen {
			return nil, logBadFrame
		}
		seen = true
		idx := lNum(o["vout"])
		if idx < 0 && script != "" && script == Str(o["script_pubkey_hex"]) {
			idx = 0
		}
		if c := check(idx, o); c != "" {
			return nil, c
		}
	}
	if s, ok := tx["opreturn_hex"]; ok && s != script {
		return nil, logBadFrame
	}
	if frame == nil || !knownZeroValue || Obj(outputs["0"])["script_pubkey_hex"] != script || lNum(Obj(outputs["0"])["value_sat"]) != 0 {
		return nil, logBadFrame
	}
	return frame, ""
}

func logSpends(tx M, out M) bool {
	for _, v := range Arr(tx["inputs"]) {
		input := Obj(v)
		if Str(input["prev_txid"]) == Str(out["txid"]) && lNum(input["prev_vout"]) == lNum(out["vout"]) {
			return true
		}
	}
	return false
}

func logOutputPolicy(tx M, index string, policy M) bool {
	o := Obj(Obj(tx["outputs"])[index])
	spk, _, code := CompilePolicy(policy)
	return code == "" && hex.EncodeToString(spk) == Str(o["script_pubkey_hex"]) && Str(o["script_pubkey_hex"]) != "51024e73"
}

func logAnchor(chain, env M, txid string, depth int64) (logCandidate, string) {
	if n := Int(Obj(env["payload"])["seq"]); n < 1 || n > 4096 {
		return logCandidate{}, logBadFrame
	}
	return logAnchorEvidence(chain, env, txid, depth, false)
}

// A terminal Mode 4 predecessor can itself commit an illegal continuation.
// Authenticate its frame, spend and signature before evaluating that fact.
func logAnchorEvidence(chain, env M, txid string, depth int64, terminalEvidence bool) (logCandidate, string) {
	p := Obj(env["payload"])
	var empty logCandidate
	tx := Obj(Obj(chain["txs"])[txid])
	if tx == nil || tx["confirmed_height"] == nil {
		return empty, "CRED_ANCHOR_MISSING"
	}
	if !activeRecord(chain, tx) {
		return empty, "CHAIN_UNHEALTHY"
	}
	h := Int(tx["confirmed_height"])
	if Int(chain["tip_height"])-h+1 < depth {
		return empty, "CHAIN_DEPTH_INSUFFICIENT"
	}
	if c := CheckWitness(chain, tx); c != "" {
		return empty, c
	}
	f, code := logFrameAtZero(tx)
	if code != "" {
		return empty, code
	}
	addr, err := logJCSHash(env)
	if err != nil || f["commitment"] != addr {
		return empty, logBadFrame
	}
	if !logSpends(tx, Obj(p["prev_log_outpoint"])) {
		return empty, logBadFrame
	}
	outputs := Obj(tx["outputs"])
	if p["terminal"] == false {
		if !logOutputPolicy(tx, "1", Obj(p["next_log_policy"])) {
			return empty, logBadFrame
		}
	} else if policy := Obj(p["handover_next_policy"]); policy != nil {
		if !logOutputPolicy(tx, "1", policy) {
			return empty, logBadFrame
		}
	} else if !terminalEvidence {
		for k := range outputs {
			if k != "0" && k != "1" && k != "2" {
				return empty, logBadFrame
			}
		}
		if outputs["1"] != nil || outputs["2"] != nil {
			if Str(Obj(outputs["1"])["script_pubkey_hex"]) != "51024e73" {
				return empty, logBadFrame
			}
		}
	}
	c, err := logNewCandidate(env, txid, Str(tx["block_hash"]), h)
	if err != nil {
		return empty, "WIRE_MEMBER"
	}
	return c, ""
}

func logFresh(chain M, c logCandidate, depth int64, cutoffs ...int64) string {
	p := c.payload
	if p["terminal"] == true && p["handover_next_policy"] == nil {
		return ""
	}
	txs := Obj(chain["txs"])
	o := Obj(Obj(Obj(txs[c.txid])["outputs"])["1"])
	if o == nil {
		return logBadFrame
	}
	outpoint := M{"txid": c.txid, "vout": 1}
	id := Str(o["spent_by_txid"])
	for key, v := range txs {
		if !logSpends(Obj(v), outpoint) {
			continue
		}
		if id != "" && id != key {
			return logBadFrame
		}
		id = key
	}
	if id == "" {
		if o["absent_from_utxo"] == true {
			return logBadFrame
		}
		return ""
	}
	tx := Obj(txs[id])
	if tx == nil || !logSpends(tx, outpoint) {
		return logBadFrame
	}
	if len(cutoffs) > 0 && cutoffs[0] >= 0 {
		if activeRecord(chain, tx) && Int(tx["confirmed_height"]) >= cutoffs[0] || tx["confirmed_height"] == nil && (tx["in_mempool"] == true || tx["mempool"] == true) {
			return ""
		}
	}
	if _, err := logFrameAtZero(tx); err != "" {
		return logBadFrame
	}
	if code := CheckWitness(chain, tx); code != "" {
		return code
	}
	if h, ok := tx["confirmed_height"]; ok {
		if !activeRecord(chain, tx) || Int(chain["tip_height"])-Int(h)+1 >= depth {
			return logBadFrame
		}
	} else if tx["in_mempool"] != true && tx["mempool"] != true {
		return logBadFrame
	}
	return ""
}

// A local genesis-seal pin can additionally bind the expected script policy.
func logPinnedGenesis(chain, p, seal M) bool {
	if seal == nil {
		return true
	}
	point := Obj(p["genesis_seal_outpoint"])
	if !samePoint(point, seal) {
		return false
	}
	policy := Obj(seal["script_policy"])
	if policy == nil {
		return false
	}
	spk, _, c := CompilePolicy(policy)
	if c != "" {
		return false
	}
	found := false
	for _, v := range Obj(chain["txs"]) {
		for _, w := range Arr(Obj(v)["inputs"]) {
			input := Obj(w)
			if input["prev_txid"] != point["txid"] || lNum(input["prev_vout"]) != lNum(point["vout"]) {
				continue
			}
			program, ok := inputPrevout(chain, input)
			if !ok || !bytes.Equal(program, spk) {
				return false
			}
			found = true
		}
	}
	return found
}

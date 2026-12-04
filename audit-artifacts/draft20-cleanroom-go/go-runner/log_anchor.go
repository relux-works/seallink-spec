package seallink

import (
	"bytes"
	"encoding/hex"
)

const logBadFrame = "CHAIN_FRAME_INVALID"

// A scalar hint contains neither position nor amount. Extract by ChainView
// precedence and bind the chosen 0x14 commitment to indexed zero-value vout 0.
func logFrameAtZero(tx M) (M, string) {
	f, code := txFrame(tx)
	if code != "" {
		return nil, code
	}
	if f["action"] != "0x14" {
		return nil, logBadFrame
	}
	o := Obj(Obj(tx["outputs"])["0"])
	if lNum(o["value_sat"]) != 0 {
		return nil, logBadFrame
	}
	b, ok := lBytes(o["script_pubkey_hex"])
	if !ok {
		return nil, logBadFrame
	}
	indexed, code := DecodeFrame(b)
	if code != "" || !logEqual(indexed, f) {
		return nil, logBadFrame
	}
	for _, row := range Arr(tx["opreturns"]) {
		o := Obj(row)
		raw, ok := lBytes(o["script_pubkey_hex"])
		if !ok {
			return nil, logBadFrame
		}
		frame, c := DecodeFrame(raw)
		if c != "" {
			return nil, c
		}
		if pos, present := o["vout"]; frame != nil && present && lNum(pos) != 0 {
			return nil, logBadFrame
		}
	}
	return f, ""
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
	if n := Int(Obj(env["payload"])["seq"]); n < 1 || n > 4096 || n == 4096 && Obj(env["payload"])["terminal"] != true {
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
	if tx == nil || tx["confirmed_height"] == nil || tx["block_hash"] == nil {
		return empty, "CRED_ANCHOR_MISSING"
	}
	if !activeRecord(chain, tx) {
		return empty, "CHAIN_UNHEALTHY"
	}
	h := Int(tx["confirmed_height"])
	if Int(chain["tip_height"])-h+1 < depth {
		return empty, "CHAIN_DEPTH_INSUFFICIENT"
	}
	if Int(p["seq"]) == 1 && samePoint(Obj(p["prev_log_outpoint"]), Obj(p["genesis_seal_outpoint"])) {
		gen := Obj(p["genesis_seal_outpoint"])
		fund := Obj(Obj(chain["txs"])[Str(gen["txid"])])
		if !activeRecord(chain, fund) || Int(fund["confirmed_height"]) > h {
			return empty, "CRED_ANCHOR_MISSING"
		}
		if c := CheckWitness(chain, fund); c != "" {
			return empty, c
		}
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

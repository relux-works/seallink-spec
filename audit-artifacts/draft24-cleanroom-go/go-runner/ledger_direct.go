package seallink

import (
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"math/big"
	"sort"
	"strconv"
)

func lTag(tag string, parts ...[]byte) []byte {
	h := sha256.New()
	t := sha256.Sum256([]byte(tag))
	h.Write(t[:])
	h.Write(t[:])
	for _, p := range parts {
		h.Write(p)
	}
	return h.Sum(nil)
}
func batchTree(items []any) ([]string, string) {
	unique := map[string]bool{}
	for _, x := range items {
		if !hex32(x) {
			return nil, ""
		}
		unique[lStr(x)] = true
	}
	if len(unique) == 0 || len(unique) > 65536 {
		return nil, ""
	}
	ordered := make([]string, 0, len(unique))
	for x := range unique {
		ordered = append(ordered, x)
	}
	sort.Strings(ordered)
	level := make([][]byte, len(ordered))
	for i, x := range ordered {
		raw, _ := lBytes(x)
		level[i] = lTag("seallink-merkle-leaf/1", raw)
	}
	for len(level) > 1 {
		next := make([][]byte, 0, (len(level)+1)/2)
		for i := 0; i < len(level); i += 2 {
			v := level[i]
			if i+1 < len(level) {
				v = lTag("seallink-merkle-node/1", v, level[i+1])
			}
			next = append(next, v)
		}
		level = next
	}
	return ordered, lHex(level[0])
}
func validBatchProof(p M, anchor string) bool {
	if p["root"] != anchor || !hex32(p["leaf_digest"]) {
		return false
	}
	leaf, _ := lBytes(p["leaf_digest"])
	cur := lTag("seallink-merkle-leaf/1", leaf)
	steps := lList(p["steps"])
	if steps == nil || len(steps) > 16 {
		return false
	}
	for _, v := range steps {
		m := lMap(v)
		other, ok := lBytes(m["hash"])
		if !ok || len(other) != 32 {
			return false
		}
		switch m["side"] {
		case "L":
			cur = lTag("seallink-merkle-node/1", other, cur)
		case "R":
			cur = lTag("seallink-merkle-node/1", cur, other)
		default:
			return false
		}
	}
	return lHex(cur) == anchor
}

func mainRetarget(height, prevBits, previousTime, ancestorTime int64) (int64, uint32) {
	if height <= 0 || height%2016 != 0 || prevBits < 0 || prevBits > 0xffffffff {
		return -1, 0
	}
	ancestor := height - 2016
	if height-1 >= 19200 && height > 2016 {
		ancestor--
	}
	exp := int(prevBits >> 24)
	mant := prevBits & 0x7fffff
	if prevBits&0x800000 != 0 || mant == 0 || exp > 32 {
		return -1, 0
	}
	target := big.NewInt(mant)
	if exp >= 3 {
		target.Lsh(target, uint(8*(exp-3)))
	} else {
		target.Rsh(target, uint(8*(3-exp)))
	}
	target.Mul(target, big.NewInt(max(int64(302400), min(int64(4838400), previousTime-ancestorTime))))
	target.Quo(target, big.NewInt(1209600))
	limit := new(big.Int).Lsh(big.NewInt(1), 224)
	limit.Sub(limit, big.NewInt(1))
	if target.Cmp(limit) > 0 {
		target.Set(limit)
	}
	size := (target.BitLen() + 7) / 8
	var compact uint32
	if size <= 3 {
		compact = uint32(target.Uint64()) << uint(8*(3-size))
	} else {
		compact = uint32(target.Rsh(target, uint(8*(size-3))).Uint64())
	}
	if compact&0x800000 != 0 {
		compact >>= 8
		size++
	}
	return ancestor, compact | uint32(size)<<24
}
func lEqual(a, b any) bool {
	x, e := json.Marshal(a)
	y, f := json.Marshal(b)
	return e == nil && f == nil && string(x) == string(y)
}
func lAssert(id string, ok bool, have any) Result {
	r := Result{ID: id, Verdict: "PASS"}
	if !ok {
		r.Verdict = "FAIL"
		r.Detail = fmt.Sprintf("observed %v", have)
	}
	return r
}
func ledgerAssertion(id string, ok bool, have any, code string) Result {
	r := lAssert(id, ok, have)
	r.observePrimitive(code)
	return r
}
func LedgerDirect(section string, value any, root string) ([]Result, bool) {
	var res []Result
	switch section {
	case "cast_to_bool_checks":
		for _, v := range lList(value) {
			r := lMap(v)
			b, ok := lBytes(r["item_hex"])
			got := castToBool(b)
			res = append(res, lAssert(lStr(r["id"]), ok && got == r["expected_bool"], got))
		}
	case "namecoin_prefix_scripts":
		for _, group := range []string{"consensus_raw_positive", "negative", "positive"} {
			for _, v := range lList(lMap(value)[group]) {
				r := lMap(v)
				raw, _ := lBytes(r["script_hex"])
				id := section + "." + group + "#" + lStr(r["id"])
				if group == "consensus_raw_positive" {
					m, _ := parseConsensusName(raw)
					matched := m != nil && m["op"] == r["expected_op"] && lHex([]byte(Str(m["name"]))) == r["expected_name_hex"] && lHex([]byte(Str(m["value"]))) == r["expected_value_hex"] && m["trailing_script_pubkey"] == r["expected_trailing_spk_hex"]
					res = append(res, lAssert(id, matched, m))
					continue
				}
				parsed, c := ParseNameScript(raw)
				ok := c == lStr(r["expected_refusal"]) && lEqual(parsed, r["parsed"])
				res = append(res, ledgerAssertion(id, ok, []any{parsed, c}, c))
			}
		}
	case "script_policies_negative":
		for _, v := range lList(value) {
			r := lMap(v)
			_, _, c := CompilePolicy(lMap(r["policy"]))
			res = append(res, ledgerAssertion(lStr(r["id"]), c != "" && r["expected_refusal"] == c, c, c))
		}
	case "script_policies", "bip68_csv_golden":

		for _, v := range lList(value) {
			r := lMap(v)
			spk, ws, c := CompilePolicy(lMap(r["policy"]))
			ok := c == "" && r["script_pubkey_hex"] == lHex(spk) && r["witness_script_hex"] == lHex(ws)
			if section == "bip68_csv_golden" {
				ok = ok && lHex(lScriptNum(lNum(r["delay_blocks"]))) == r["script_int_hex"]
			} else {
				ok = ok && len(spk) == int(lNum(r["script_pubkey_bytes"]))
			}
			res = append(res, lAssert(lStr(r["id"]), ok, []any{lHex(spk), lHex(ws), c}))
		}
	case "cpfp_anchor":
		r := lMap(value)
		raw, _ := lBytes(r["p2a_script_pubkey_hex"])
		ok := witnessProgram(raw) && lHex(raw) == "51024e73" && lNum(r["p2a_bytes"]) == 4 && r["forbidden_bare_op_true_hex"] == "51" && lNum(r["p2a_dust_floor_base_units"]) == 240 && lNum(r["nc28_minrelaytxfee_base_units_per_kvb"]) == 100000 && lNum(r["truc_version"]) == 3
		res = append(res, lAssert(section, ok, lHex(raw)))
	case "opreturn_frames", "opreturn_criticality", "opreturn_negative", "opreturn_ignored":
		for _, v := range lList(value) {
			r := lMap(v)
			raw, _ := lBytes(r["script_hex"])
			m, c := DecodeFrame(raw)
			ok := lEqual(m, r["decoded"]) && c == lStr(r["expected_refusal"])
			if section == "opreturn_frames" {
				encoded, code := EncodeFrame(lMap(r["decoded"]))
				ok = ok && code == "" && lHex(encoded) == r["script_hex"] && lNum(r["script_bytes"]) == int64(len(raw)) && lStr(m["action"]) == lStr(r["action"])
			}
			res = append(res, ledgerAssertion(lStr(r["id"]), ok, []any{m, c}, c))
		}
	case "merkle_batch_0x02":
		r := lMap(value)
		sorted, root := batchTree(lList(r["unsorted_input_digests"]))
		raw, _ := lBytes(r["opreturn_hex"])
		f, c := DecodeFrame(raw)
		ok := lEqual(sorted, r["sorted_digests"]) && c == "" && f["action"] == "0x02" && r["merkle_root"] == root && f["commitment"] == root
		proofs := lList(r["proofs"])
		ok = ok && len(sorted) == len(proofs)
		res = append(res, lAssert(section+"#root", ok, root))
		for i, p := range proofs {
			m := lMap(p)
			matched := i < len(sorted) && m["leaf_digest"] == sorted[i] && validBatchProof(m, root)
			res = append(res, lAssert(fmt.Sprintf("%s#proof-%d", section, i), matched, m))
		}
		code := ""
		if !validBatchProof(lMap(r["negative_tampered_proof"]), root) {
			code = badFrame
		}
		res = append(res, ledgerAssertion(section+"#negative_tampered_proof", code == badFrame, code, code))
	case "namecoin_consensus_retargets":
		for _, v := range lList(lMap(value)["mainnet_archival"]) {
			r := lMap(v)
			height := lNum(r["height"])
			prev, e := strconv.ParseInt(lStr(r["prev_bits_hex"]), 16, 64)
			a, b := mainRetarget(height, prev, lNum(r["prev_block_time"]), lNum(r["epoch_start_time"]))
			got := fmt.Sprintf("%08x", b)
			res = append(res, lAssert(fmt.Sprintf("%s#%d", section, height), e == nil && a == lNum(r["ancestor_height"]) && got == r["expected_next_bits_hex"], []any{a, got}))
		}
	default:
		return nil, false
	}
	return res, true
}

package main

import (
	"bytes"
	"crypto/sha256"
	"fmt"
	"sort"
	"strconv"
)

func ledgerTag(tag string, payload ...[]byte) []byte {
	t := sha256.Sum256([]byte(tag))
	h := sha256.New()
	h.Write(t[:])
	h.Write(t[:])
	for _, p := range payload {
		h.Write(p)
	}
	return h.Sum(nil)
}

func ledgerBatch(values []any) (sorted []string, root []byte) {
	seen := make(map[string]bool)
	for _, v := range values {
		data := ledgerBytes(v)
		if len(data) != 32 {
			return nil, nil
		}
		s := ledgerHex(data)
		if !seen[s] {
			seen[s] = true
			sorted = append(sorted, s)
		}
	}
	if len(sorted) < 1 || len(sorted) > 65536 {
		return nil, nil
	}
	sort.Strings(sorted)
	level := make([][]byte, len(sorted))
	for i, s := range sorted {
		level[i] = ledgerTag("seallink-merkle-leaf/1", ledgerBytes(s))
	}
	for len(level) > 1 {
		next := make([][]byte, 0, (len(level)+1)/2)
		for i := 0; i < len(level); i += 2 {
			v := level[i]
			if i+1 < len(level) {
				v = ledgerTag("seallink-merkle-node/1", v, level[i+1])
			}
			next = append(next, v)
		}
		level = next
	}
	return sorted, level[0]
}
func ledgerBatchProof(proof map[string]any, commit []byte) bool {
	leaf := ledgerBytes(proof["leaf_digest"])
	if len(leaf) != 32 {
		return false
	}
	cur := ledgerTag("seallink-merkle-leaf/1", leaf)
	steps, ok := proof["steps"].([]any)
	if !ok || len(steps) > 16 {
		return false
	}
	for _, step := range steps {
		m, _ := step.(map[string]any)
		sibling := ledgerBytes(m["hash"])
		if len(sibling) != 32 {
			return false
		}
		switch m["side"] {
		case "L":
			cur = ledgerTag("seallink-merkle-node/1", sibling, cur)
		case "R":
			cur = ledgerTag("seallink-merkle-node/1", cur, sibling)
		default:
			return false
		}
	}
	return bytes.Equal(cur, commit) && bytes.Equal(cur, ledgerBytes(proof["root"]))
}

func runLedger(suite map[string]any, record func(id string, got, want any)) {
	for _, group := range []string{"script_policies", "bip68_csv_golden"} {
		for _, entry := range suite[group].([]any) {
			item := entry.(map[string]any)
			policy := item["policy"].(map[string]any)
			spk, wit, code := ledgerCompile(policy)
			got := []any{ledgerHex(spk), ledgerHex(wit)}
			want := []any{item["script_pubkey_hex"], item["witness_script_hex"]}
			if group == "script_policies" {
				got = append(got, ledgerNumber(int64(len(spk))))
				want = append(want, item["script_pubkey_bytes"])
			} else {
				d, _ := ledgerInt(item["delay_blocks"])
				got = append(got, ledgerHex(ledgerScriptNum(d)))
				want = append(want, item["script_int_hex"])
			}
			if code != "" {
				got = []any{code}
			}
			record(item["id"].(string), got, want)
		}
	}
	for _, group := range []string{"opreturn_frames", "opreturn_criticality", "opreturn_ignored", "opreturn_negative"} {
		for _, entry := range suite[group].([]any) {
			v := entry.(map[string]any)
			id := v["id"].(string)
			script := ledgerBytes(v["script_hex"])
			frame, code := ledgerFrame(script, 0, nil)
			switch group {
			case "opreturn_negative":
				record(id, code, v["expected_refusal"])
			case "opreturn_ignored":
				record(id, frame == nil && code == "", true)
			case "opreturn_frames":
				record(id, []any{frame, ledgerNumber(int64(len(script)))}, []any{v["decoded"], v["script_bytes"]})
			default:
				record(id, frame, v["decoded"])
			}
		}
	}
	names := suite["namecoin_prefix_scripts"].(map[string]any)
	for _, group := range []string{"positive", "negative"} {
		for _, entry := range names[group].([]any) {
			v := entry.(map[string]any)
			name, code := ledgerName(ledgerBytes(v["script_hex"]))
			id := v["id"].(string)
			if group == "positive" {
				record(id, name, v["parsed"])
			} else {
				record(id, code, v["expected_refusal"])
			}
		}
	}
	cpfp := suite["cpfp_anchor"].(map[string]any)
	p2a := []byte{0x51, 2, 0x4e, 0x73}
	name, code := ledgerName(p2a)
	record("cpfp_anchor", []any{ledgerHex(p2a), ledgerNumber(int64(len(p2a))), ledgerNumber(3), ledgerNumber(240), ledgerNumber(100000), "51", name == nil && code == ""}, []any{cpfp["p2a_script_pubkey_hex"], cpfp["p2a_bytes"], cpfp["truc_version"], cpfp["p2a_dust_floor_base_units"], cpfp["nc28_minrelaytxfee_base_units_per_kvb"], cpfp["forbidden_bare_op_true_hex"], true})
	merkle := suite["merkle_batch_0x02"].(map[string]any)
	sorted, root := ledgerBatch(merkle["unsorted_input_digests"].([]any))
	frame, fault := ledgerFrame(ledgerBytes(merkle["opreturn_hex"]), 0, nil)
	committed := ledgerBytes(frame["commitment"])
	normalized := make([]any, len(sorted))
	for i, s := range sorted {
		normalized[i] = s
	}
	record("merkle_batch_0x02", []any{ledgerHex(root), normalized, bytes.Equal(root, committed) && fault == "" && frame["action"] == "0x02"}, []any{merkle["merkle_root"], merkle["sorted_digests"], true})
	for i, p := range merkle["proofs"].([]any) {
		record(fmt.Sprintf("merkle_batch_0x02/proofs/%d", i), ledgerBatchProof(p.(map[string]any), committed), true)
	}
	record("merkle_batch_0x02/negative_tampered_proof", ledgerBatchProof(merkle["negative_tampered_proof"].(map[string]any), committed), false)
	for _, entry := range suite["namecoin_consensus_retargets"].(map[string]any)["mainnet_archival"].([]any) {
		v := entry.(map[string]any)
		h, _ := ledgerInt(v["height"])
		start, _ := ledgerInt(v["epoch_start_time"])
		end, _ := ledgerInt(v["prev_block_time"])
		bits, _ := strconv.ParseUint(v["prev_bits_hex"].(string), 16, 32)
		record(fmt.Sprintf("namecoin_consensus_retargets/%d", h), []any{ledgerNumber(int64(ledgerRetargetAncestor(uint64(h)))), fmt.Sprintf("%08x", ledgerNextBits(uint32(bits), uint64(h), start, end, "main"))}, []any{v["ancestor_height"], v["expected_next_bits_hex"]})
	}
}

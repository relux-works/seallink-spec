package main

import (
	"encoding/hex"
	"strconv"
)

// Advance the governed 0x0c seal along the exact registration lineage. A
// voluntary rebind or a concurrent emancipation needs the full interleaved
// automaton, so those paths explicitly remain unverified.
func coreRecovery(in, b, origin map[string]any, at int64) (string, bool) {
	current := coreMap(b["name_binding"])
	if current == nil {
		return "", true
	}
	c := coreMap(in["chain"])
	r := coreMap(origin["name_recovery"])
	seal := coreMap(r["recovery_seal"])
	if r["mode"] != "dual_party_delayed" {
		return "", true
	}
	txs := coreMap(c["txs"])
	delay := coreInt(r["delay_blocks"], 0)
	originalPolicy := coreMap(seal["script_policy"])
	spk, wscript, err := ledgerCompile(originalPolicy)
	if err != "" {
		return err, true
	}
	keys := coreMap(originalPolicy["keys"])
	left, right := r["disposer_pk"], r["arbiter_pk"]
	if string(wireJCS(left)) > string(wireJCS(right)) {
		left, right = right, left
	}
	if originalPolicy["template"] != "both_of_2" || !coreEqual(keys["a"], left) || !coreEqual(keys["b"], right) {
		return "CHAIN_SCRIPT_UNSUPPORTED", true
	}
	observe := func() (string, bool) {
		result := coreMap(in["__recovery_result"])
		if result == nil {
			return "", true
		}
		for _, txid := range []any{b["origin_anchor_txid"], b["name_binding_txid"], coreMap(r["recovery_seal"])["txid"], seal["txid"]} {
			t := coreMap(txs[coreStr(txid)])
			depth, valid := coreTxDepth(c, t)
			if depth <= 0 || !valid || coreInt(t["confirmed_height"], at+1) > at {
				return "", false
			}
		}
		result["binding_id"] = coreAddr(current)
		result["seal"] = corePoint(seal)
		return "", true
	}
	for steps := int64(0); ; steps++ {
		out := coreOut(c, seal)
		if out == nil {
			return "ORIGIN_STATUS_INCOMPLETE", true
		}
		if out["script_pubkey_hex"] != hex.EncodeToString(spk) {
			return "CHAIN_SCRIPT_UNSUPPORTED", true
		}
		sid := coreStr(out["spent_by_txid"])
		if sid == "" {
			if out["absent_from_utxo"] == true {
				return "ORIGIN_STATUS_INCOMPLETE", true
			}
			return observe()
		}
		if steps >= coreInt(in["max_automaton_steps"], 1024) {
			return "ORIGIN_STATUS_INCOMPLETE", true
		}
		tx := coreMap(txs[sid])
		h := coreInt(tx["confirmed_height"], -1)
		if h > at {
			return observe()
		}
		if h < 0 {
			return "ORIGIN_STATUS_INCOMPLETE", true
		}
		oldLine := coreLineage(c, current)
		if oldLine == nil || oldLine["history_truncated"] == true {
			return "ORIGIN_STATUS_INCOMPLETE", true
		}
		end := h + delay
		var prev map[string]any
		cancelled := false
		f, code := coreTxFrame(tx, nil)
		if code != "" || f["action"] != "0x0c" {
			return "", false
		}
		for _, v := range coreList(oldLine["updates"]) {
			u := coreMap(v)
			height := coreInt(u["confirmed_height"], at+1)
			if height > at {
				break
			}
			if coreNameAuth(u, prev) {
				hh := uint64(height)
				event, code := coreTxFrame(u, &hh)
				if code != "" {
					return code, true
				}
				if event["action"] == "0x13" {
					return "", false
				}
				if event["action"] == "0x10" && event["commitment"] == f["commitment"] && height >= h && height < end {
					if b["capacity_record"] != nil {
						return "", false
					}
					T := coreInt(b["opened_majority_unix"], -1)
					mt := coreInt(u["block_time"], -1)
					if T < 0 || mt >= 0 && mt < T {
						cancelled = true
					}
				}
			}
			prev = u
		}
		var candidate map[string]any
		for _, v := range coreList(b["recovery_bindings"]) {
			x := coreMap(v)
			if coreAddr(x) == f["commitment"] {
				candidate = x
				break
			}
		}
		if candidate != nil {
			if code := coreObject(in, candidate, "seallink-name-binding/1"); code != "" {
				return code, true
			}
			if candidate["binding_mode"] != "recovery" || candidate["origin_id"] != coreAddr(origin) || candidate["supersedes_binding_id"] != coreAddr(current) || coreInt(candidate["seq"], 0) != coreInt(current["seq"], 0)+1 {
				return "", false
			}
			line := coreLineage(c, candidate)
			if line == nil || line["history_truncated"] == true || len(coreList(line["updates"])) == 0 {
				return "ORIGIN_STATUS_INCOMPLETE", true
			}
			first := coreMap(coreList(line["updates"])[0])
			v, code := coreNameValue(first, coreStr(candidate["name"]))
			if code != "" || first["op"] != "NAME_FIRSTUPDATE" || !coreSamePoint(first, coreMap(candidate["registration"])) || coreInt(first["confirmed_height"], at+1) > h || !coreEqual(first["owner_policy"], candidate["owner_policy"]) || coreMap(v["link"])["origin"] != candidate["origin_id"] {
				return "ORIGIN_BINDING_INVALID", true
			}
			if !coreEqual(originalPolicy, candidate["next_recovery_policy"]) {
				return "", false
			}
		}
		// The ChainView may omit inputs/hashes in synthetic fixtures; never infer
		// an authenticated 0x0c from the output annotation alone.
		if len(coreList(tx["inputs"])) == 0 {
			return "", false
		}
		found := false
		for _, v := range coreList(tx["inputs"]) {
			input := coreMap(v)
			if input["script_sig_hex"] != "" {
				return "CHAIN_TX_CONSTRUCTION", true
			}
			if input["prev_txid"] != seal["txid"] || coreInt(input["prev_vout"], -1) != coreInt(seal["vout"], -2) {
				return "", false
			}
			w := coreList(input["witness"])
			if len(w) < 2 || coreStr(w[len(w)-1]) != hex.EncodeToString(wscript) || found {
				return "CHAIN_TX_CONSTRUCTION", true
			}
			keys := coreMap(originalPolicy["keys"])
			if coreMap(keys["a"]) != nil || coreMap(keys["b"]) != nil {
				return "", false
			}
			if len(w) != 4 || w[0] != "" || !coreDER(w[1]) || !coreDER(w[2]) {
				return "CHAIN_TX_CONSTRUCTION", true
			}
			found = true
		}
		if !found {
			return "CHAIN_TX_CONSTRUCTION", true
		}
		if depth, ok := coreTxDepth(c, tx); !ok || depth <= 0 {
			return "", false
		}
		next := -1
		for k, v := range coreMap(tx["outputs"]) {
			o := coreMap(v)
			if o["script_pubkey_hex"] == hex.EncodeToString(spk) {
				idx, e := strconv.Atoi(k)
				if e != nil || next >= 0 {
					return "", false
				}
				next = idx
			}
		}
		if next < 0 || candidate != nil && int64(next) != coreInt(candidate["next_recovery_vout"], -1) {
			return "", false
		}
		if !cancelled {
			if candidate == nil {
				return "ORIGIN_STATUS_INCOMPLETE", true
			}
			if at < end {
				return "RECOVERY_FORBIDDEN", true
			}
			current = candidate
		}
		seal = map[string]any{"txid": sid, "vout": next, "script_policy": originalPolicy}
	}
}
func coreLineage(c, binding map[string]any) map[string]any {
	name := coreStr(binding["name"])
	reg := coreMap(binding["registration"])
	live := coreMap(coreMap(c["names"])[name])
	if coreSamePoint(reg, coreMap(live["registration"])) {
		return live
	}
	for _, v := range coreList(coreMap(c["name_registrations"])[name]) {
		l := coreMap(v)
		if coreSamePoint(reg, coreMap(l["registration"])) {
			return l
		}
	}
	return nil
}

// Check the consent transaction on voluntary moves by an initially autonomous
// actor. Joint recovery and subsequent promotions require verified predecessor
// state; they are left unverified when that state is unavailable.
func coreConsent(in, b, p map[string]any, at int64) (string, bool) {
	if p["guardian_policy"] != nil || b["capacity_record"] != nil || b["end_record"] != nil {
		return "", true
	}
	c := coreMap(in["chain"])
	old := coreMap(b["name_binding"])
	line := coreLineage(c, old)
	if line == nil {
		return "", true
	}
	if line["history_truncated"] == true {
		return "ORIGIN_STATUS_INCOMPLETE", true
	}
	var prev map[string]any
	for _, v := range coreList(line["updates"]) {
		u := coreMap(v)
		h := coreInt(u["confirmed_height"], at+1)
		if h > at {
			break
		}
		last := prev
		prev = u
		if last == nil || !coreNameAuth(u, last) {
			continue
		}
		hh := uint64(h)
		f, code := coreTxFrame(u, &hh)
		if code != "" {
			return code, true
		}
		if f["action"] != "0x13" {
			continue
		}
		var candidate map[string]any
		for _, v := range coreList(b["voluntary_rebind_bindings"]) {
			obj := coreMap(v)
			if coreAddr(obj) == f["commitment"] {
				candidate = obj
				break
			}
		}
		if candidate == nil {
			// An absent preimage may be cancelled or intercepted in the same block.
			// Defer to the state machine when the subsequent timeline is nonempty.
			if at == h && len(coreList(b["recovery_bindings"])) == 0 {
				for _, v := range coreList(line["updates"]) {
					other := coreMap(v)
					if coreInt(other["confirmed_height"], -1) != at {
						continue
					}
					frame, _ := coreTxFrame(other, &hh)
					if frame["action"] == "0x10" && frame["commitment"] == f["commitment"] {
						return "", false
					}
				}
				return "ORIGIN_STATUS_INCOMPLETE", true
			}
			return "", false
		}
		if code := coreObject(in, candidate, "seallink-name-binding/1"); code != "" {
			return code, true
		}
		r := coreMap(p["name_recovery"])
		minDelay := max(int64(144), coreInt(r["delay_blocks"], 0))
		d := coreInt(candidate["delay_blocks"], 0)
		if candidate["binding_mode"] != "voluntary" || candidate["origin_id"] != coreAddr(p) || candidate["supersedes_binding_id"] != coreAddr(old) || coreInt(candidate["seq"], 0) != coreInt(old["seq"], 0)+1 || d < minDelay || d > 35000 {
			return "", false
		}
		target := coreLineage(c, candidate)
		if target == nil || target["history_truncated"] == true {
			return "ORIGIN_STATUS_INCOMPLETE", true
		}
		consent := coreMap(candidate["consent_outpoint"])
		policy := coreMap(candidate["owner_policy"])
		spk, wscript, err := ledgerCompile(policy)
		if err != "" {
			return err, true
		}
		out := coreOut(c, consent)
		if out["script_pubkey_hex"] != hex.EncodeToString(spk) {
			return "", false
		}
		tx := coreMap(coreMap(c["txs"])[coreStr(u["txid"])])
		if tx == nil {
			return "", false
		}
		if coreInt(tx["version"], -1) != 0x7100 || coreInt(u["version"], -1) != 0x7100 {
			return "", false
		}
		var src, dest int
		for _, v := range coreList(tx["inputs"]) {
			ip := coreMap(v)
			if ip["prev_txid"] == last["txid"] && coreEqual(ip["prev_vout"], last["vout"]) {
				src++
			}
			if ip["prev_txid"] != consent["txid"] || !coreEqual(ip["prev_vout"], consent["vout"]) {
				continue
			}
			dest++
			if ip["script_sig_hex"] != "" {
				return "", false
			}
			w := coreList(ip["witness"])
			if policy["kind"] == "key" {
				if len(w) != 2 || w[1] != policy["pk"] || !coreDER(w[0]) {
					return "", false
				}
			} else if len(w) < 2 || coreStr(w[len(w)-1]) != hex.EncodeToString(wscript) {
				return "", false
			}
		}
		if src != 1 || dest != 1 {
			return "", false
		}
		return "", false
	}
	return "", true
}

// Verify the two distinct name operations in an ordinary capacity handover:
// transfer to the independent subject policy, then the subject's own signed
// update. A calendar boundary alone cannot authenticate that second operation.
func coreHandover(in, b, p map[string]any, at int64) (string, bool) {
	if p["guardian_policy"] == nil || b["end_record"] != nil {
		return "", true
	}
	ch := coreMap(in["chain"])
	binding := coreMap(b["name_binding"])
	line := coreLineage(ch, binding)
	if line == nil || line["history_truncated"] == true {
		return "", false
	}
	nr := coreMap(p["name_recovery"])
	out := coreOut(ch, coreMap(nr["recovery_seal"]))
	if out["spent_by_txid"] != nil || out["absent_from_utxo"] == true {
		return "", true
	}
	cap := coreMap(b["capacity_record"])
	want := coreMap(wirePayload(cap)["subject_new_owner_policy"])
	trigger := int64(-1)
	T := coreInt(b["opened_majority_unix"], -1)
	if cap != nil {
		anchor := coreStr(coreOut(ch, coreMap(p["status_seal"]))["spent_by_txid"])
		tx := coreMap(coreMap(ch["txs"])[anchor])
		h := coreInt(tx["confirmed_height"], -1)
		frame, code := coreTxFrame(tx, nil)
		if code != "" || h < 0 || h > at || frame["action"] != "0x09" || frame["commitment"] != coreAddr(cap) {
			return "", false
		}
		if _, active := coreTxDepth(ch, tx); !active {
			return "", false
		}
		trigger = h
	}
	times := coreList(ch["credible_utc_interval"])
	major := T >= 0 && len(times) == 2 && coreInt(times[0], -1) >= T
	if trigger < 0 && !major {
		return "", true
	}
	prohibited := map[string]bool{}
	for _, k := range coreOwnerKeys(coreMap(coreMap(p["claims"])["intended_owner_policy"])) {
		prohibited[k] = true
	}
	var prev map[string]any
	transferred := false
	selfAuthored := false
	for _, v := range coreList(line["updates"]) {
		u := coreMap(v)
		h := coreInt(u["confirmed_height"], -1)
		if h < 0 {
			return "", false
		}
		if h > at {
			break
		}
		policy := coreMap(u["owner_policy"])
		if trigger < 0 || h < trigger {
			if mt := coreInt(u["block_time"], -1); mt < 0 || T < 0 || mt < T {
				for _, k := range coreOwnerKeys(policy) {
					prohibited[k] = true
				}
			}
		}
		if prev != nil && trigger >= 0 && h >= trigger {
			if !coreEqual(policy, prev["owner_policy"]) {
				transferred = coreEqual(want, policy)
				selfAuthored = false
			} else if transferred && coreNameAuth(u, prev) {
				selfAuthored = true
			}
		}
		if prev != nil && coreNameAuth(u, prev) {
			hh := uint64(h)
			frame, code := coreTxFrame(u, &hh)
			if code != "" {
				return code, true
			}
			if frame["action"] == "0x13" {
				return "", false
			}
		}
		prev = u
	}
	if !selfAuthored {
		return "GUARDIAN_TRANSFER_PENDING", true
	}
	for _, k := range coreOwnerKeys(want) {
		if prohibited[k] {
			return "GUARDIAN_TRANSFER_PENDING", true
		}
	}
	// Positive autonomy also depends on the authenticated initial binding and its
	// traversed on-chain status records. The fixture often omits their block hashes.
	return "", false
}

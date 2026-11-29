package main

// coreInitialState covers an unchanged initial binding and unspent status
// spine. Rebinds, emancipation, and recovery require their own transitions.
func coreInitialState(in, b, p map[string]any, at int64) (string, bool) {
	chain := object(in["chain"])
	anchored := func(id any) bool {
		tx := contractTx(in, id)
		depth, hasHash := coreTxDepth(chain, tx)
		return hasHash && depth > 0 && coreInt(tx["confirmed_height"], at+1) <= at
	}
	if !anchored(b["origin_anchor_txid"]) {
		return "", false
	}
	bind := object(b["name_binding"])
	if bind == nil {
		return "", false
	}
	if !anchored(b["name_binding_txid"]) {
		return "", false
	}
	issuer := object(p["issuer"])
	issuerLine := object(object(chain["names"])[str(issuer["name"])])
	if !coreSamePoint(object(issuerLine["registration"]), object(issuer["registration"])) {
		return "", false
	}
	guard := object(p["guardian_policy"])
	rec := object(p["name_recovery"])
	seals := []obj{object(p["binding_seal"]), object(p["status_seal"])}
	if g := object(guard["roster_seal"]); g != nil {
		seals = append(seals, g)
	}
	if g := object(rec["recovery_seal"]); g != nil {
		seals = append(seals, g)
	}
	both := func(a, b any) obj {
		if string(wireJCS(a)) > string(wireJCS(b)) {
			a, b = b, a
		}
		return obj{"kind": "branch", "template": "both_of_2", "keys": obj{"a": a, "b": b}}
	}
	for _, x := range list(guard["slots"]) {
		slot := object(x)
		seal := shallow(object(slot["vacant_utxo"]))
		seal["script_policy"] = both(guard["disposer_pk"], guard["arbiter_pk"])
		seals = append(seals, seal)
	}
	seen := map[string]bool{}
	for _, s := range seals {
		key := coreRegKey(s)
		if seen[key] {
			return "ORIGIN_UNVERIFIED", true
		}
		seen[key] = true
		if !anchored(s["txid"]) {
			return "", false
		}
		if !contractMatchesScript(contractOutput(in, s), object(s["script_policy"])) {
			return "CHAIN_SCRIPT_UNSUPPORTED", true
		}
	}
	// Require a real spend witness for the binding seal and independently
	// compare its key/script with the committed witness program.
	tx := contractTx(in, b["name_binding_txid"])
	bindingSeal := object(p["binding_seal"])
	checked := false
	for _, x := range list(tx["inputs"]) {
		ip := object(x)
		if ip["script_sig_hex"] != "" {
			return "CHAIN_TX_CONSTRUCTION", true
		}
		w := list(ip["witness"])
		if len(w) == 0 {
			return "CHAIN_TX_CONSTRUCTION", true
		}
		if ip["prev_txid"] != bindingSeal["txid"] || !coreEqual(ip["prev_vout"], bindingSeal["vout"]) {
			return "", false
		}
		pol := object(bindingSeal["script_policy"])
		if pol["kind"] != "key" {
			return "", false
		}
		if len(w) != 2 || w[1] != pol["pk"] || !coreDER(w[0]) || checked {
			return "CHAIN_TX_CONSTRUCTION", true
		}
		checked = true
	}
	if !checked {
		return "CHAIN_TX_CONSTRUCTION", true
	}
	if bind["binding_mode"] != "initial" || len(list(b["voluntary_rebind_bindings"])) != 0 || len(list(b["recovery_bindings"])) != 0 || b["capacity_record"] != nil || b["end_record"] != nil {
		return "", false
	}
	if in["historical_existence_only"] == true {
		return "", false
	}
	for _, s := range []obj{object(p["status_seal"]), object(rec["recovery_seal"]), object(guard["roster_seal"])} {
		if s == nil {
			continue
		}
		out := contractOutput(in, s)
		if out == nil || out["spent_by_txid"] != nil || out["absent_from_utxo"] == true {
			return "", false
		}
	}
	args := corePinInputs(in, bind)
	args["at_height"] = in["at_height"]
	value, code := coreName(args)
	if code != "" {
		return code, true
	}
	if object(value["link"])["origin"] != coreAddr(p) {
		return "", false
	}
	if wanted := in["expect_active_name"]; wanted != nil && wanted != bind["name"] {
		return "ASSERTION_FAILED", true
	}
	if expected := in["assert_binding_id"]; expected != nil && expected != coreAddr(bind) {
		return "ASSERTION_FAILED", true
	}
	for _, k := range []string{"expect_rebind_outcome", "expect_recovery_outcome", "expect_recovery_burned"} {
		if in[k] != nil {
			return "", false
		}
	}
	if guard != nil {
		if t, ok := ledgerInt(b["opened_majority_unix"]); ok {
			times := list(chain["credible_utc_interval"])
			if len(times) != 2 || coreInt(times[1], t) >= t || coreInt(chain["tip_median_time_past"], t) >= t {
				return "", false
			}
		}
		return "ADMIT_WARD", true
	}
	return "ADMIT_AUTONOMOUS", true
}

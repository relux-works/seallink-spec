package main

import (
	"encoding/hex"
	"fmt"
	"math/big"
	"reflect"
	"strconv"
)

type quotaKey struct{ kind, resource, unit, window string }

func grantQuota(q obj) quotaKey {
	return quotaKey{str(q["kind"]), str(q["resource"]), str(q["unit"]), str(q["window"])}
}
func amount(v any) *big.Int {
	n, ok := new(big.Int).SetString(str(v), 10)
	if !ok || n.Sign() < 0 {
		return new(big.Int)
	}
	return n
}

// The pooling rule multiplies each template's sum by its number of rows.
func poolTotals(p obj) (map[quotaKey]*big.Int, string) {
	d := object(p["delegate"])
	totals := map[quotaKey]*big.Int{}
	pools := map[quotaKey]*big.Int{}
	root := map[quotaKey]*big.Int{}
	for _, v := range list(d["pools"]) {
		q := object(v)
		pools[grantQuota(q)] = amount(q["max"])
	}
	for _, c := range list(p["capabilities"]) {
		for _, v := range list(object(c)["quotas"]) {
			q := object(v)
			k := grantQuota(q)
			if root[k] == nil {
				root[k] = new(big.Int)
			}
			root[k].Add(root[k], amount(q["max"]))
		}
	}
	for _, v := range list(d["groups"]) {
		g := object(v)
		var rows uint64
		for _, v := range list(g["ranges"]) {
			rows += num(object(v)["count"])
		}
		for _, c := range list(object(g["template"])["capabilities"]) {
			for _, v := range list(object(c)["quotas"]) {
				q := object(v)
				k := grantQuota(q)
				if totals[k] == nil {
					totals[k] = new(big.Int)
				}
				totals[k].Add(totals[k], new(big.Int).Mul(new(big.Int).SetUint64(rows), amount(q["max"])))
			}
		}
	}
	for k, t := range totals {
		if !t.IsUint64() || pools[k] == nil || pools[k].Cmp(t) < 0 || root[k] != nil && pools[k].Cmp(root[k]) > 0 {
			return totals, "GRANT_CHILD_WIDER"
		}
	}
	return totals, ""
}

type coinRange struct {
	id         string
	start, end uint64
}

func rowRanges(p obj) ([]coinRange, string) {
	var ranges []coinRange
	s := object(object(p["revocation"])["seal"])
	if s != nil {
		start := num(s["vout"])
		ranges = append(ranges, coinRange{str(s["txid"]), start, start + 2})
	}
	for _, v := range list(object(p["delegate"])["groups"]) {
		for _, v := range list(object(v)["ranges"]) {
			r := object(v)
			n := num(r["count"])
			for _, k := range []struct{ id, first string }{{"txid", "first"}, {"stop_txid", "stop_first"}} {
				id := str(r[k.id])
				if id == "" {
					continue
				}
				start := num(r[k.first])
				end := start + n
				if n == 0 || end > 1<<32 {
					return nil, "GRANT_ROW_INVALID"
				}
				for _, prev := range ranges {
					if id == prev.id && start < prev.end && prev.start < end {
						return nil, "GRANT_ROW_INVALID"
					}
				}
				ranges = append(ranges, coinRange{id, start, end})
			}
		}
	}
	return ranges, ""
}
func presentAtLeast(x, y any) bool {
	rank := map[string]int{"": 0, "up": 2, "uv": 3}
	return rank[str(x)] >= rank[str(y)]
}
func childGrant(in, p, c, childEnv, path obj) (string, bool) {
	d := object(p["delegate"])
	if d == nil || c["delegate"] != nil || object(c["revocation"])["mode"] != "seal" {
		return "GRANT_NOT_DELEGABLE", true
	}
	if object(c["parent"])["grant_id"] != digest(wireJCS(p)) {
		return "GRANT_NOT_DELEGABLE", true
	}
	if _, code := poolTotals(p); code != "" {
		return code, true
	}
	if _, code := rowRanges(p); code != "" {
		return code, true
	}
	ord := num(object(c["parent"])["ordinal"])
	var template, rng obj
	for _, v := range list(d["groups"]) {
		g := object(v)
		for _, v := range list(g["ranges"]) {
			r := object(v)
			if ord > 0 && ord <= num(r["count"]) {
				rng = r
				template = object(g["template"])
				break
			}
			ord -= num(r["count"])
		}
		if rng != nil {
			break
		}
	}
	if rng == nil || object(c["parent"])["grant_id"] != digest(wireJCS(p)) {
		return "GRANT_ROW_INVALID", true
	}
	chain := object(in["chain"])
	tx := object(object(chain["txs"])[str(path["issuance_txid"])])
	linked := false
	for _, v := range list(tx["inputs"]) {
		a := object(v)
		if a["prev_txid"] == rng["txid"] && num(a["prev_vout"]) == num(rng["first"])+ord-1 {
			linked = true
		}
	}
	if !linked {
		return "GRANT_ROW_INVALID", true
	}
	rev := object(c["revocation"])
	sp := object(object(rev["seal"])["script_policy"])
	if sp["kind"] == "key" && sp["pk"] != d["child_seal_key"] || sp["kind"] == "branch" && object(sp["keys"])["issuer"] != d["child_seal_key"] {
		return "GRANT_CHILD_WIDER", true
	}
	if template["notary_mode"] == "required_act" && object(object(in["bundle"])["notary_act"]) == nil {
		return "NOTARY_REQUIRED", true
	}
	if !reflect.DeepEqual(object(childEnv["signatures"])["policy"], obj{"m": jNumber(1), "pks": []any{d["key"]}}) {
		return "WIRE_SIGNATURE", true
	}
	if c["genesis"] != p["genesis"] || c["contract_id"] != p["contract_id"] || !reflect.DeepEqual(c["executor"], template["executor"]) || num(c["not_before_height"]) < num(p["not_before_height"]) || num(c["not_after_height"]) > num(p["not_after_height"]) || coreInt(c["min_depth"], 1) < coreInt(p["min_depth"], 1) || p["not_after_unix"] != nil && (c["not_after_unix"] == nil || num(c["not_after_unix"]) > num(p["not_after_unix"])) {
		return "GRANT_CHILD_WIDER", true
	}
	for _, v := range list(c["capabilities"]) {
		found := false
		for _, t := range list(template["capabilities"]) {
			if capabilityNarrows(object(v), object(t)) {
				found = true
				break
			}
		}
		if !found {
			return "GRANT_CHILD_WIDER", true
		}
	}
	rec, rule := object(c["recipient"]), object(template["recipient_rule"])
	switch rule["mode"] {
	case "exact_key":
		if rec["mode"] != "key" || rec["key"] != rule["key"] || rec["alg"] != rule["alg"] || rec["rp_id"] != rule["rp_id"] || !presentAtLeast(rec["presence"], rule["presence"]) {
			return "GRANT_CHILD_WIDER", true
		}
	case "exact_name":
		if rec["mode"] != "name" || rec["name"] != rule["name"] || !reflect.DeepEqual(rec["registration"], rule["registration"]) || !reflect.DeepEqual(rec["owner_policy"], rule["owner_policy"]) || !presentAtLeast(rec["min_presence"], rule["min_presence"]) {
			return "GRANT_CHILD_WIDER", true
		}
	default:
		return "", false
	}
	return "", false // Row funding, optional notary and child seal authority also require chain authentication.
}

func invocationClosures(j obj, grants []any) string {
	closed := object(j["closures"])
	for _, v := range grants {
		g := payload(object(v))
		id := digest(wireJCS(g))
		rec := object(closed["grant:"+id])
		if rec == nil {
			rec = object(closed[id])
		}
		if rec != nil {
			if rec["cause"] == "SINGLE_USE_CONSUMED" {
				return "INVOKE_REPLAY"
			}
			return "GRANT_CLOSED"
		}
	}
	for _, v := range grants {
		g := payload(object(v))
		parent := object(g["parent"])
		if parent != nil {
			row := fmt.Sprintf("%s:%d", str(parent["grant_id"]), num(parent["ordinal"]))
			if closed[row] != nil || closed["row:"+row] != nil {
				return "GRANT_ROW_STOPPED"
			}
		}
		issuer := object(g["issuer"])
		reg := object(issuer["registration"])
		role := fmt.Sprintf("role:%s:%s:%d:grant:%s", str(issuer["name"]), str(reg["txid"]), num(reg["vout"]), digest(wireJCS(issuer["role_policy"])))
		if r := str(object(closed[role])["cause"]); r == "CRED_ISSUER_CLOSED" || r == "NAME_ROLE_CHANGED" {
			return r
		}
		s := object(object(g["revocation"])["seal"])
		if closed[fmt.Sprintf("%s:%d", str(s["txid"]), num(s["vout"]))] != nil || g["contract_id"] != nil && closed["contract:"+str(g["contract_id"])] != nil {
			return "SEAL_SPENT"
		}
	}
	return ""
}
func invocationRun(in obj) (string, bool) {
	env, cfg, chain, b := object(in["invocation"]), object(in["executor_cfg"]), object(in["chain"]), object(in["bundle"])
	if code := wireCheck(env, in, "seallink-invocation/1"); code != "" {
		return code, true
	}
	p := payload(env)
	now, tip := num(chain["now"]), num(chain["tip_height"])
	if now < num(p["iat"]) || now >= num(p["exp"]) {
		return "INVOKE_TIME_INVALID", true
	}
	ex := object(p["executor"])
	if ex["key"] != cfg["key"] || ex["name"] != cfg["name"] {
		return "GRANT_EXECUTOR_MISMATCH", true
	}
	grants, path := list(b["grants"]), list(p["proof_path"])
	if len(grants) == 0 || len(grants) != len(path) {
		return "WIRE_MEMBER", true
	}
	if len(grants) > 2 {
		return "GRANT_NOT_DELEGABLE", true
	}
	var docs []obj
	for idx, v := range grants {
		g := object(v)
		if code := wireCheck(g, in, "seallink-grant/1"); code != "" {
			return code, true
		}
		if digest(wireJCS(payload(g))) != object(path[idx])["grant_id"] {
			return "CHAIN_FRAME_INVALID", true
		}
		docs = append(docs, payload(g))
	}
	for _, k := range []string{"contract", "framework_contract", "recipient_manifest"} {
		if o := object(b[k]); o != nil {
			if code := wireCheck(o, in, ""); code != "" {
				return code, true
			}
			docs = append(docs, payload(o))
		}
	}
	root := docs[0]
	leaf := payload(object(grants[len(grants)-1]))
	rec := object(leaf["recipient"])
	pol := object(object(env["signatures"])["policy"])
	if rec["mode"] == "key" || rec["mode"] == "group" {
		want := object(rec["threshold"])
		if rec["mode"] == "key" {
			want = obj{"m": jNumber(1), "pks": []any{rec["key"]}}
			if a := str(rec["alg"]); a != "" && a != "bip340" {
				want["alg"] = a
			}
			if rp := rec["rp_id"]; rp != nil {
				want["rp_id"] = rp
			}
		}
		if !reflect.DeepEqual(want, pol) {
			return "WIRE_SIGNATURE", true
		}
		if pr := str(rec["presence"]); pr != "" {
			if c := cryptoVerifySet(tagged(str(p["type"]), wireJCS(p)), object(env["signatures"]), pr, stringList(in["allowed_fido2_origins"])); c != "" {
				return c, true
			}
		}
		if used := object(object(in["journal"])["nonces"])[str(p["nonce"])]; used != nil && used != digest(wireJCS(p)) {
			return "INVOKE_REPLAY", true
		}
		if code, found := stateCached(object(in["journal"]), digest(wireJCS(p)), str(p["nonce"])); found {
			return code, true
		}
	}
	s := shallow(in)
	act := schemaAction(str(p["action"]))
	if act != nil {
		s["risk_class"] = act["risk_class"]
	}
	if c := coreObserve(s); c != "" {
		return c, true
	}
	docs = append(docs, p)
	for _, doc := range docs {
		if doc["network"] != nil && doc["network"] != chain["network"] || doc["genesis"] != nil && doc["genesis"] != chain["genesis"] {
			return "CHAIN_MISMATCH", true
		}
	}
	j := object(in["journal"])
	if code := continuity(j); code != "" {
		return code, true
	}
	if code := invocationClosures(j, grants); code != "" {
		return code, true
	}
	issuer := object(root["issuer"])
	s["name"] = issuer["name"]
	s["expected_registration"] = issuer["registration"]
	s["expected_owner_policy"] = issuer["owner_policy"]
	if object(object(grants[0])["signatures"]) != nil {
		s["check_role"] = "grant"
	}
	s["presented_role_policy"] = issuer["role_policy"]
	s["recent_block_height"] = object(chain["blocks"])[str(root["recent_block"])]
	value, code := coreName(s)
	if code != "" {
		return code, true
	}
	s["origin_bundle"] = b["origin_bundle"]
	s["origin_bundles_by_oid"] = b["origin_bundles_by_oid"]
	if status, ok := coreOriginGate(s, value, object(object(grants[0])["signatures"]) != nil); !ok || status != "ADMIT" {
		return status, ok
	}
	if object(value["link"])["origin"] != nil || b["origin_bundle"] != nil {
		if b["origin_bundle"] == nil {
			return "ORIGIN_UNVERIFIED", true
		}
		return "", false
	}
	if code := coreBreakChecked(s, issuer, object(issuer["role_policy"]), "grant", tip, reflect.DeepEqual(object(object(grants[0])["signatures"])["policy"], issuer["role_policy"])); code != "" {
		return code, true
	}
	if !reflect.DeepEqual(object(object(grants[0])["signatures"])["policy"], issuer["role_policy"]) {
		return "WIRE_SIGNATURE", true
	}
	contract := object(b["contract"])
	if act["requires_contract"] == true && root["contract_id"] == nil {
		return "GRANT_CONTRACT_REQUIRED", true
	}
	if root["contract_id"] != nil {
		if contract == nil {
			return "CONTRACT_NOT_PRESENTED", true
		}
		if digest(wireJCS(payload(contract))) != root["contract_id"] {
			return "CONTRACT_ID_MISMATCH", true
		}
		return grantContract(in, root, b, contract)
	}
	if len(grants) == 2 {
		return childGrant(in, root, leaf, object(grants[1]), object(path[1]))
	}
	if tip < num(leaf["not_before_height"]) || tip >= num(leaf["not_after_height"]) || leaf["not_after_unix"] != nil && now >= num(leaf["not_after_unix"]) {
		return "GRANT_WINDOW_CLOSED", true
	}
	rev := object(leaf["revocation"])
	if rev["mode"] == "window_only" {
		if in["allow_window_only"] != true || act["require_seal"] == true {
			return "GRANT_SEAL_REQUIRED", true
		}
		return "", false
	}
	pkt := object(path[0])
	txs := object(chain["txs"])
	tx := object(txs[str(pkt["issuance_txid"])])
	h := num(tx["confirmed_height"])
	frame, c := coreTxFrame(tx, &h)
	if c != "" {
		return c, true
	}
	prep := obj{"type": "seallink-issuance/1", "genesis": root["genesis"], "grant_id": pkt["grant_id"], "grant_content_addr": digest(wireJCS(grants[0]))}
	if root["contract_id"] != nil {
		prep["contract_id"] = root["contract_id"]
	}
	dh := hex.EncodeToString(tagged("seallink-issuance/1", wireJCS(prep)))
	if frame["action"] == "0x02" {
		proof := object(pkt["batch_proof"])
		if proof["leaf_digest"] != dh || !ledgerBatchProof(proof, decodeHex(frame["commitment"])) {
			return "CHAIN_FRAME_INVALID", true
		}
	} else if frame["action"] != "0x01" || frame["commitment"] != dh {
		return "CHAIN_FRAME_INVALID", true
	}
	line := object(object(chain["names"])[str(issuer["name"])])
	var atIssue uint64
	for _, v := range list(line["updates"]) {
		u := object(v)
		if ht, ok := uintVal(u["confirmed_height"]); ok && ht <= h && ht > atIssue {
			atIssue = ht
		}
	}
	life := uint64(36000)
	if chain["network"] == "regtest" {
		life = 30
	}
	if atIssue > 0 && num(root["not_after_height"]) > atIssue+life {
		return "GRANT_WINDOW_CLOSED", true
	}
	recent, ok := uintVal(object(chain["blocks"])[str(root["recent_block"])])
	if !ok || h <= recent || h-recent > 432 {
		return "CHAIN_RECENCY_INVALID", true
	}
	seal := object(rev["seal"])
	fund := object(txs[str(seal["txid"])])
	link := false
	for _, v := range list(tx["inputs"]) {
		vin := object(v)
		if vin["prev_txid"] == seal["txid"] && num(vin["prev_vout"]) == num(seal["vout"])+1 {
			link = true
		}
	}
	if rev["construction"] != "W" || !link || len(list(fund["inputs"])) == 0 {
		return "CHAIN_TX_CONSTRUCTION", true
	}
	for which, transaction := range []obj{fund, tx} {
		for _, v := range list(transaction["inputs"]) {
			vin := object(v)
			funding := object(txs[str(vin["prev_txid"])])
			out := object(object(funding["outputs"])[strconv.FormatUint(num(vin["prev_vout"]), 10)])
			spk := decodeHex(out["script_pubkey_hex"])
			w := list(vin["witness"])
			if vin["script_sig_hex"] != "" || len(w) < 2 || !(len(spk) == 22 && spk[0] == 0 && spk[1] == 20 || len(spk) == 34 && spk[0] == 0 && spk[1] == 32) {
				return "CHAIN_TX_CONSTRUCTION", true
			}
			if len(spk) == 22 && (!coreDER(w[0]) || !validFundingKey(spk, w)) {
				return "CHAIN_TX_CONSTRUCTION", true
			}
			if len(spk) == 34 {
				return "", false
			}
			if which == 1 && vin["prev_txid"] != seal["txid"] && (funding["confirmed_height"] == nil || num(funding["confirmed_height"]) >= h) {
				return "CHAIN_TX_CONSTRUCTION", true
			}
		}
	}
	floor := max(coreInt(in["operator_min_depth"], 1), coreInt(leaf["min_depth"], 1))
	dep, proved := coreTxDepth(chain, tx)
	if dep < floor {
		return "CHAIN_DEPTH_INSUFFICIENT", true
	}
	if !proved {
		return "", false
	}
	s["seal"] = seal
	s["required_depth"] = floor
	s["invocation_content_addr"] = digest(wireJCS(env))
	if c, ok := coreSeal(s, rev["kind"] == "single_use"); !ok || c != "ADMIT" {
		return c, ok
	}
	return finishRoot(s, root, p, env, b, value)
}

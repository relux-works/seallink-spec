package seallink

import (
	"bytes"
	"crypto/sha256"
	"slices"
	"strconv"
)

const badConstruction = "CHAIN_TX_CONSTRUCTION"
const ledgerMainGenesis = "000000000062b72c5e2ceb45fbc8587e807c155b0da735e6483dfba2f0a9c770"

func hex32(v any) bool { b, ok := lBytes(v); return ok && len(b) == 32 }
func activeRecord(chain, tx M) bool {
	h := lNum(tx["confirmed_height"])
	bh := lStr(tx["block_hash"])
	return h >= 0 && hex32(bh) && h <= lNum(chain["tip_height"]) && lNum(lMap(chain["blocks"])[bh]) == h
}

// CheckConfirmedTransactions audits a snapshot without a domain claim.
func CheckConfirmedTransactions(chain M) string {
	return checkConfirmedTransactions(chain, nil)
}

// A verifier reports the applicable anchor refusal when the failed fact is
// the confirmation of the exact transaction presented by that request.
func inactiveAnchorCode(id string, request M) string {
	if origin, ok := request["_origin_observation"].(originObservation); ok && origin.missingProofBlock(id) {
		return originIncomplete
	}
	for _, hop := range Arr(docPayload(Obj(request["invocation"]))["proof_path"]) {
		if Obj(hop)["issuance_txid"] == id {
			return "CHAIN_DEPTH_INSUFFICIENT"
		}
	}
	if request["anchor_txid"] == id && (request["credential"] != nil || request["notary"] != nil || request["release"] != nil) {
		return "CRED_ANCHOR_MISSING"
	}
	return "CHAIN_OBSERVATION_VOID"
}

// A physical double spend only invalidates a *log path* when that path
// actually consumes the conflicting seal. Other observations stay void.
func conflictCode(chain, request M, firstID, secondID string, point bindingPoint) string {
	txs := Obj(chain["txs"])
	isCheckpoint := func(txid string) bool {
		tx := Obj(txs[txid])
		if !activeRecord(chain, tx) {
			return false
		}
		_, err := logFrameAtZero(tx)
		return err == ""
	}
	if firstID == secondID || !isCheckpoint(firstID) || !isCheckpoint(secondID) ||
		!originSpends(Obj(txs[firstID]), point) || !originSpends(Obj(txs[secondID]), point) {
		return "CHAIN_OBSERVATION_VOID"
	}

	var heads []string
	genesis := map[bindingPoint]bool{}
	add := func(carrier M, txKey, docKey string) {
		if id := Str(carrier[txKey]); id != "" {
			heads = append(heads, id)
			if op := originPoint(docPayload(Obj(carrier[docKey]))["genesis_seal_outpoint"]); op.Tx != "" {
				genesis[op] = true
			}
		}
	}
	add(request, "checkpoint_txid", "checkpoint")
	ctx := Obj(request["log_ctx"])
	add(ctx, "checkpoint_txid", "checkpoint")
	add(ctx, "head_checkpoint_txid", "head_checkpoint")
	fraud := Obj(request["fraud"])
	for _, name := range []string{"cp_a", "cp_b", "cp_prev", "cp_next"} {
		add(fraud, name+"_txid", name)
	}
	if op := originPoint(fraud["genesis_seal_outpoint"]); op.Tx != "" {
		genesis[op] = true
	}
	isSeal := func(id string, n int64) bool {
		raw, ok := lBytes(lOut(Obj(txs[id]), n)["script_pubkey_hex"])
		return ok && v0Program(raw)
	}
	if !isSeal(point.Tx, point.N) || (!genesis[point] && !(point.N == 1 && isCheckpoint(point.Tx))) {
		return "CHAIN_OBSERVATION_VOID"
	}
	seen := map[string]bool{}
	for len(heads) != 0 && len(seen) < 16384 {
		id := heads[len(heads)-1]
		heads = heads[:len(heads)-1]
		if seen[id] {
			continue
		}
		seen[id] = true
		if !isCheckpoint(id) {
			continue
		}
		tx := Obj(txs[id])
		if id == firstID || id == secondID {
			return badFrame
		}
		for _, item := range Arr(tx["inputs"]) {
			input := Obj(item)
			prevID := Str(input["prev_txid"])
			if lNum(input["prev_vout"]) == 1 && isSeal(prevID, 1) {
				heads = append(heads, prevID)
			}
		}
	}
	return "CHAIN_OBSERVATION_VOID"
}

func checkConfirmedTransactions(chain, request M) string {
	txs := lMap(chain["txs"])
	blocks := lMap(chain["blocks"])
	if txs == nil || blocks == nil {
		return "CHAIN_UNHEALTHY"
	}
	tip := lNum(chain["tip_height"])
	hash := lStr(chain["tip_hash"])
	if tip < 0 || !hex32(hash) {
		return "CHAIN_UNHEALTHY"
	}
	if lNum(blocks[hash]) != tip {
		return "CHAIN_OBSERVATION_VOID"
	}
	for _, raw := range lList(chain["absent_txids"]) {
		id := lStr(raw)
		if !hex32(id) {
			return "CHAIN_UNHEALTHY"
		}
		if _, known := txs[id]; known {
			return "CHAIN_OBSERVATION_VOID"
		}
	}
	spent := make(map[bindingPoint]string)
	for _, id := range orderedKeys(txs) {
		tx := lMap(txs[id])
		if !hex32(id) || tx == nil {
			return "CHAIN_UNHEALTHY"
		}
		if _, ok := tx["confirmed_height"]; ok {
			if tx["in_mempool"] == true {
				return "CHAIN_OBSERVATION_VOID"
			}
			// A missing block hash for the presented 0x14 is resolved at the
			// anchor step after observation, journal and local epoch policy.
			pendingAnchor := request["checkpoint"] != nil && request["checkpoint_txid"] == id && tx["block_hash"] == nil
			if !pendingAnchor && !activeRecord(chain, tx) {
				return inactiveAnchorCode(id, request)
			}
		} else if _, ok := tx["block_hash"]; ok {
			return "CHAIN_OBSERVATION_VOID"
		}
		if tx["confirmed_height"] != nil || tx["in_mempool"] == true || tx["mempool"] == true {
			for _, raw := range lList(tx["inputs"]) {
				in := lMap(raw)
				point := bindingPoint{lStr(in["prev_txid"]), lNum(in["prev_vout"])}
				if !hex32(point.Tx) || point.N < 0 || point.N > 0xffffffff {
					return "CHAIN_UNHEALTHY"
				}
				parent := lMap(txs[point.Tx])
				if tx["confirmed_height"] != nil && parent != nil {
					parentHeight := lNum(parent["confirmed_height"])
					if parentHeight < 0 || parentHeight > lNum(tx["confirmed_height"]) {
						if isMigrationPredecessorHint(request, point, id) {
							return badMigration
						}
						return badConstruction
					}
				}
				parentOutput := lOut(parent, point.N)
				if declared := lStr(parentOutput["spent_by_txid"]); declared != "" && declared != id {
					return conflictCode(chain, request, id, declared, point)
				}
				if prior, ok := spent[point]; ok {
					return conflictCode(chain, request, id, prior, point)
				}
				spent[point] = id
			}
		}

	}
	heights := make(map[int64]bool, len(blocks))
	for hash, height := range blocks {
		h := lNum(height)
		if !hex32(hash) || h < 0 || h > tip || heights[h] {
			return "CHAIN_OBSERVATION_VOID"
		}
		heights[h] = true
	}

	return ""
}
func strictSig(s []byte) bool {
	// BIP-66 includes the final hash type in the 9..73 byte envelope limit.
	if len(s) < 9 || len(s) > 73 || s[len(s)-1] != 1 || s[0] != 0x30 || int(s[1]) != len(s)-3 || s[2] != 2 {
		return false
	}
	r := int(s[3])
	if r == 0 || r+6 >= len(s) || s[4]&128 != 0 || r > 1 && s[4] == 0 && s[5]&128 == 0 || s[4+r] != 2 {
		return false
	}
	n := int(s[5+r])
	return n > 0 && r+n+7 == len(s) && s[6+r]&128 == 0 && !(n > 1 && s[6+r] == 0 && s[7+r]&128 == 0)
}
func inputPrevout(chain, input M) ([]byte, bool) {
	txid := lStr(input["prev_txid"])
	if !hex32(txid) || lNum(input["prev_vout"]) < 0 || lNum(input["prev_vout"]) > 0xffffffff {
		return nil, false
	}
	var v any
	if tx, ok := lMap(chain["txs"])[txid]; ok {
		v = lOut(lMap(tx), input["prev_vout"])["script_pubkey_hex"]
		if explicit, ok := input["prevout_script_pubkey_hex"]; ok && lStr(v) != lStr(explicit) {
			return nil, false
		}
	} else {
		v = input["prevout_script_pubkey_hex"]
	}
	b, ok := lBytes(v)
	if !ok {
		return nil, false
	}
	if !witnessProgram(b) {
		p, _ := parseConsensusName(b)
		if p == nil {
			return nil, false
		}
		return lBytes(p["trailing_script_pubkey"])
	}
	return b, true
}

// Witness Profile W accepts either a materialized previous output or the
// adapter's explicit prevout script. Strict burial of *every* funding input
// is an additional grant-construction predicate, not a generic W rule.
func CheckWitness(chain, tx M) string {
	h := lNum(tx["confirmed_height"])
	if h < 0 && tx["in_mempool"] != true && tx["mempool"] != true {
		return badConstruction
	}
	return witnessStack(chain, tx)
}

func witnessAt(chain, tx M, anchorHeight int64) string {
	if code := witnessStack(chain, tx); code != "" {
		return code
	}
	for _, item := range lList(tx["inputs"]) {
		if !confirmedFundingBefore(chain, lMap(item), anchorHeight) {
			return badConstruction
		}
	}
	return ""
}

func witnessStack(chain, tx M) string {
	h := lNum(tx["confirmed_height"])
	if h >= 0 {
		for _, arg := range Arr(tx["inputs"]) {
			p := Obj(Obj(chain["txs"])[Str(Obj(arg)["prev_txid"])])
			if p != nil && (!activeRecord(chain, p) || Int(p["confirmed_height"]) > h) {
				return badConstruction
			}
		}
	}

	inputs := lList(tx["inputs"])
	if len(inputs) == 0 {
		return badConstruction
	}
	for _, v := range inputs {
		in := lMap(v)
		wit := lList(in["witness"])
		if in["script_sig_hex"] != "" || len(wit) < 2 || len(wit) > 100 {
			return badConstruction
		}
		prev, ok := inputPrevout(chain, in)
		if !ok || !v0Program(prev) {
			return badConstruction
		}
		last, ok := lBytes(wit[len(wit)-1])
		if !ok {
			return badConstruction
		}
		if len(prev) == 22 {
			if len(wit) != 2 || !lPubkey(last) || !bytes.Equal(lHash160(last), prev[2:]) || !strictSigBytes(wit[0]) {
				return badConstruction
			}
		} else {
			h := sha256.Sum256(last)
			if !bytes.Equal(h[:], prev[2:]) || !matchWitnessScript(last, wit[:len(wit)-1], lNum(in["sequence"])) {
				return badConstruction
			}
		}

	}
	return ""
}

func defaultNum(m M, k string, d int64) int64 {
	if _, ok := m[k]; ok {
		return lNum(m[k])
	}
	return d
}
func defaultStr(m M, k, d string) string {
	if _, ok := m[k]; ok {
		return lStr(m[k])
	}
	return d
}

// Cross-check the second observation against the initial block and its durable clock.
func checkRebracketClock(ch M, requireBracket bool) string {
	sameTip := func(v M) bool { return v["hash"] == ch["tip_hash"] && lNum(v["height"]) == lNum(ch["tip_height"]) }
	br := Obj(ch["observation_bracket"])
	if (requireBracket || br != nil) && (br["consistent"] != true || !sameTip(Obj(br["start"])) || !sameTip(Obj(br["end"]))) {
		return "CHAIN_OBSERVATION_VOID"
	}
	raw, present := ch["rebracket_tip"]
	if !present {
		return ""
	}
	rb := Obj(raw)
	if rb == nil {
		return "CHAIN_CLOCK_ERROR"
	}
	now := defaultNum(rb, "now", lNum(ch["now"]))
	header := defaultNum(rb, "header_time", lNum(ch["tip_header_time"]))
	first := defaultNum(rb, "first_sight", lNum(ch["tip_first_sight"]))
	if now < lNum(ch["now"]) || now < lNum(ch["clock_watermark"]) || header-now > 600 || first-now > 600 {
		return "CHAIN_CLOCK_ERROR"
	}
	if !sameTip(rb) || header != lNum(ch["tip_header_time"]) || first != lNum(ch["tip_first_sight"]) {
		return "CHAIN_OBSERVATION_VOID"
	}
	return ""
}
func checkBlockTimes(chain M) string {
	mtp, now := lNum(chain["tip_median_time_past"]), lNum(chain["now"])
	times := map[int64]int64{}
	for k, raw := range Obj(chain["block_times"]) {
		h, err := strconv.ParseInt(k, 10, 64)
		if err != nil || strconv.FormatInt(h, 10) != k {
			h = lNum(Obj(chain["blocks"])[k])
		}
		if h < 0 || h > Int(chain["tip_height"]) {
			return "CHAIN_OBSERVATION_VOID"
		}
		t := lNum(raw)
		if old, ok := times[h]; ok && old != t {
			return "CHAIN_OBSERVATION_VOID"
		}
		if t < 0 {
			return "CHAIN_OBSERVATION_VOID"
		}
		times[h] = t
	}
	heights := make([]int64, 0, len(times))
	for h := range times {
		heights = append(heights, h)
	}
	slices.Sort(heights)
	last := int64(-1)
	for _, h := range heights {
		t := times[h]
		if mtp >= 0 && t > mtp || t > now+600 || t < last {
			return "CHAIN_CLOCK_ERROR"
		}
		last = t
	}
	return ""
}
func migrationSpendHint(in M, point bindingPoint) string {
	key := point.Tx + ":" + strconv.FormatInt(point.N, 10)
	if h := Str(Obj(in["predecessor_seal_spend_hints"])[key]); h != "" {
		return h
	}
	return Str(Obj(Obj(in["export_bundle"])["predecessor_seal_spend_hints"])[key])
}
func isMigrationPredecessorHint(in M, point bindingPoint, txid string) bool {
	if in["migration"] == nil || migrationSpendHint(in, point) != txid {
		return false
	}
	fence := docPayload(Obj(Obj(in["export_bundle"])["fencing_statement"]))
	for _, seal := range Arr(Obj(fence["subject"])["predecessor_grant_seals"]) {
		if originPoint(seal) == point {
			return true
		}
	}
	return false
}
func migrationPredecessorSpent(in, seal M) bool {
	ch := Obj(in["chain"])
	txs := Obj(ch["txs"])
	pt := originPoint(seal)
	creator := Obj(txs[pt.Tx])
	out := lOut(creator, pt.N)
	if !activeRecord(ch, creator) || out == nil || out["script_pubkey_hex"] != originScriptHex(seal["script_policy"]) || CheckWitness(ch, creator) != "" {
		return false
	}
	tip, created, depth := Int(ch["tip_height"]), Int(creator["confirmed_height"]), max(int64(1), Int(in["operator_min_depth"]))
	if out["absent_from_utxo"] == true && tip-created >= depth {
		return true
	}
	for _, candidate := range []string{Str(out["spent_by_txid"]), migrationSpendHint(in, pt)} {
		tx := Obj(txs[candidate])
		if activeRecord(ch, tx) && Int(tx["confirmed_height"]) >= created && tip-Int(tx["confirmed_height"])+1 >= depth && originSpends(tx, pt) && CheckWitness(ch, tx) == "" {
			return true
		}
	}
	return false
}
func ObserveChain(chain, options M) string {
	network := defaultStr(options, "pinned_network", "main")
	genesis := defaultStr(options, "pinned_genesis", ledgerMainGenesis)

	h := lNum(chain["tip_height"])
	hash := lStr(chain["tip_hash"])
	if !hex32(hash) || h < 0 {
		return "CHAIN_UNHEALTHY"
	}
	if code := checkRebracketClock(chain, options["require_observation_bracket"] != false); code != "" {
		return code
	}
	recheck, hasRecheck := chain["rebracket_tip"]
	r := Obj(recheck)
	if v, ok := lMap(chain["blocks"])[hash]; ok && lNum(v) != h {
		return "CHAIN_OBSERVATION_VOID"
	}
	if (network != "main" && network != "regtest") || !hex32(genesis) || network == "main" && genesis != ledgerMainGenesis || chain["network"] != network || chain["genesis"] != genesis {
		return "CHAIN_MISMATCH"
	}
	best := lNum(chain["best_header_height"])
	if chain["node_reachable"] != true || chain["in_ibd"] != false || chain["txindex"] != true || best < 0 || best-h > 1 {
		return "CHAIN_UNHEALTHY"
	}
	if c := checkBlockTimes(chain); c != "" {
		return c
	}
	if c := checkConfirmedTransactions(chain, options); c != "" {
		return c
	}
	healthy := false
	for _, v := range lList(chain["comparison_peers"]) {
		p := lMap(v)
		if p["healthy"] == true {
			ph := lNum(p["height"])
			if ph < 0 || !hex32(p["hash_at_tip"]) || lStr(p["id"]) == "" {
				return "CHAIN_UNHEALTHY"
			}
			healthy = true
			if ph > h || lStr(p["hash_at_tip"]) != hash {
				return "CHAIN_NODE_DISAGREEMENT"
			}
		}
	}
	if !healthy {
		return "CHAIN_UNHEALTHY"
	}
	now := lNum(chain["now"])
	first := lNum(chain["tip_first_sight"])
	header := lNum(chain["tip_header_time"])
	watermark := lNum(chain["clock_watermark"])
	if network != "regtest" && chain["clock_source"] == "regtest_deterministic" {
		return "CHAIN_CLOCK_ERROR"
	}
	cutoff := int64(3600)
	if lNum(options["risk_class"]) == 2 {
		cutoff = 5400
	}
	checkTime := func() string {
		if min(now, first, header, watermark) < 0 || now < watermark || header-now > 600 || first-now > 600 {
			return "CHAIN_CLOCK_ERROR"
		}
		if now-min(header, first) > cutoff {
			return "CHAIN_TIP_STALE"
		}
		return ""
	}
	if c := checkTime(); c != "" {
		return c
	}
	if options["rebracket"] == true && hasRecheck {
		prior := now
		now = defaultNum(r, "now", now)
		header = defaultNum(r, "header_time", header)
		first = defaultNum(r, "first_sight", first)
		if now < prior {
			return "CHAIN_CLOCK_ERROR"
		}
		return checkTime()
	}
	return ""
}

// Indexed outputs authenticate amount and position. Inventory and legacy hints
// can reference the same frame, but cannot introduce another SLNK output.
func txFrame(tx M) (M, string) {
	var indexed M
	var script string
	var index int64
	for k, raw := range Obj(tx["outputs"]) {
		pos, e := strconv.ParseUint(k, 10, 32)
		if e != nil || strconv.FormatUint(pos, 10) != k {
			return nil, badFrame
		}
		row := Obj(raw)
		b, _ := lBytes(row["script_pubkey_hex"])
		f, c := DecodeFrame(b)
		if c != "" {
			return nil, c
		}
		if f == nil {
			continue
		}
		if indexed != nil || lNum(row["value_sat"]) != 0 {
			return nil, badFrame
		}
		indexed, script, index = f, Str(row["script_pubkey_hex"]), int64(pos)
	}
	if c := checkFrameHints(tx, script, index); c != "" {
		return nil, c
	}
	return indexed, ""
}

func checkFrameHints(tx M, script string, index int64) string {
	list := Arr(tx["opreturns"])
	if _, c := scanFrameOutputs(list); c != "" {
		return c
	}
	for _, v := range list {
		row := Obj(v)
		b, _ := lBytes(row["script_pubkey_hex"])
		f, _ := DecodeFrame(b)
		if f != nil && (row["script_pubkey_hex"] != script || row["vout"] != nil && lNum(row["vout"]) != index) {
			return badFrame
		}
	}
	if hint := tx["opreturn_hex"]; hint != nil {
		b, ok := lBytes(hint)
		if !ok {
			return badFrame
		}
		f, c := DecodeFrame(b)
		if c != "" {
			return c
		}
		if f != nil && hint != script {
			return badFrame
		}
	}
	return ""
}
func nameFrame(chain, update M) (M, string) {
	tx := Obj(Obj(chain["txs"])[Str(update["txid"])])
	frame, c := txFrame(tx)
	if c != "" {
		return nil, c
	}
	var script string
	var index int64
	if frame != nil {
		for k, raw := range Obj(tx["outputs"]) {
			b, _ := lBytes(Obj(raw)["script_pubkey_hex"])
			if f, _ := DecodeFrame(b); f != nil {
				index, _ = strconv.ParseInt(k, 10, 64)
				script = lHex(b)
				break
			}
		}
	}
	// A name-history projection supplies name-output evidence. Its frame hints
	// must still refer to an actual zero-valued indexed transaction output.
	if c := checkFrameHints(update, script, index); c != "" {
		return nil, c
	}
	return frame, ""
}
func scanFrameOutputs(elems []any) (M, string) {
	var frame M
	for _, v := range elems {
		out := lMap(v)
		b, ok := lBytes(out["script_pubkey_hex"])
		if !ok {
			return nil, badFrame
		}
		f, code := DecodeFrame(b)
		if code != "" {
			return nil, code
		}
		if f == nil {
			continue
		}
		if lNum(out["value_sat"]) != 0 || frame != nil {
			return nil, badFrame
		}
		frame = f
	}
	return frame, ""
}

func confirmedFundingBefore(chain, input M, anchorHeight int64) bool {
	fund := lMap(lMap(chain["txs"])[lStr(input["prev_txid"])])
	return activeRecord(chain, fund) && lNum(fund["confirmed_height"]) < anchorHeight && lOut(fund, input["prev_vout"]) != nil
}

// An optional output-side index accelerates discovery. Inputs of observed
// active transactions also prove a spend when the index field is absent.
func observedSpender(chain M, id string, vout int64) string {
	txs := lMap(chain["txs"])
	if hint := lStr(lOut(lMap(txs[id]), vout)["spent_by_txid"]); hint != "" {
		return hint
	}
	for spendID, raw := range txs {
		spend := lMap(raw)
		if spend["confirmed_height"] == nil && spend["in_mempool"] != true && spend["mempool"] != true {
			continue
		}
		for _, item := range lList(spend["inputs"]) {
			input := lMap(item)
			if input["prev_txid"] == id && lNum(input["prev_vout"]) == vout {
				return spendID
			}
		}
	}
	return ""
}
func sealCode(in M, single bool) string {
	return sealCodeAt(in, single, -1)
}

func sealCodeAt(in M, single bool, anchorHeight int64) string {
	ch := lMap(in["chain"])
	if c := ObserveChain(ch, in); c != "" {
		return c
	}
	seal := lMap(in["seal"])
	policy := lMap(seal["script_policy"])
	spk, ws, c := CompilePolicy(policy)
	if c != "" || single != (policy["template"] == "single_use_1_of_2") {
		return badScript
	}
	txs := lMap(ch["txs"])
	id := lStr(seal["txid"])
	tx := lMap(txs[id])
	floor := max(int64(1), defaultNum(in, "required_depth", 1), defaultNum(in, "operator_min_depth", 1))
	tip := lNum(ch["tip_height"])
	h := lNum(tx["confirmed_height"])
	if h < 0 || tip-h+1 < floor {
		return "SEAL_UNAVAILABLE"
	}
	out := lOut(tx, seal["vout"])
	if out == nil {
		return "SEAL_UNAVAILABLE"
	}
	if out["script_pubkey_hex"] != lHex(spk) {
		return "SEAL_UNAVAILABLE"
	}
	if anchorHeight >= 0 && h > anchorHeight {
		return badConstruction
	}
	witnessCode := CheckWitness(ch, tx)
	if anchorHeight >= 0 {
		witnessCode = witnessAt(ch, tx, h)
	}
	if c := witnessCode; c != "" {
		return c
	}
	spendID := observedSpender(ch, id, lNum(seal["vout"]))
	if spendID == "" {
		if out["absent_from_utxo"] == true {
			return "SEAL_SPENT"
		}
		if single {
			return "SEAL_UNAVAILABLE"
		}
		return ""
	}
	spend := lMap(txs[spendID])
	if !single && out["absent_from_utxo"] == true {
		return "SEAL_SPENT"
	}
	sh := lNum(spend["confirmed_height"])
	if sh < 0 && spend["in_mempool"] != true && spend["mempool"] != true {
		return "SEAL_UNAVAILABLE"
	}
	var input M
	for _, v := range lList(spend["inputs"]) {
		i := lMap(v)
		if i["prev_txid"] == id && lNum(i["prev_vout"]) == lNum(seal["vout"]) {
			input = i
			break
		}
	}
	if input == nil {
		return "SEAL_UNAVAILABLE"
	}
	if !single {
		return "SEAL_SPENT"
	}
	frame, c := granteeUseFrame(ch, spend, input, ws)
	if c != "" {
		return c
	}
	if frame["commitment"] != lStr(in["invocation_content_addr"]) || in["use_txid"] != spendID {
		return "SEAL_SPENT"
	}
	if sh < 0 || tip-sh+1 < floor {
		return "CHAIN_DEPTH_INSUFFICIENT"
	}
	return ""
}

// SPEC-02 §6.2. A valid grantee 0x11 for a different invocation
// is a non-closing refusal. An issuer spend or invalid spend revokes the grant.
func granteeUseFrame(chain, spend, input M, script []byte) (M, string) {
	witness := Arr(input["witness"])
	if len(witness) != 3 || input["script_sig_hex"] != "" || !selectorIs(witness[1], false) || witness[2] != lHex(script) || !strictSigBytes(witness[0]) {
		return nil, "SEAL_SPENT"
	}
	if code := CheckWitness(chain, spend); code != "" {
		return nil, code
	}
	frame, code := txFrame(spend)
	if code != "" || frame["action"] != "0x11" {
		return nil, "SEAL_SPENT"
	}
	return frame, ""
}

func foreignSingleUse(chain, seal M, spendID, useID, address string) bool {
	if spendID == "" {
		return false
	}
	spend := Obj(Obj(chain["txs"])[spendID])
	_, ws, code := CompilePolicy(Obj(seal["script_policy"]))
	if code != "" {
		return false
	}
	for _, raw := range Arr(spend["inputs"]) {
		input := Obj(raw)
		if input["prev_txid"] == seal["txid"] && lNum(input["prev_vout"]) == lNum(seal["vout"]) {
			frame, code := granteeUseFrame(chain, spend, input, ws)
			return code == "" && (useID != spendID || address != Str(frame["commitment"]))
		}
	}
	return false
}
func strictSigBytes(v any) bool { b, ok := lBytes(v); return ok && strictSig(b) }
func ledgerVerdict(c string) Result {
	if c != "" {
		return Result{Verdict: "REFUSE", Refusal: c}
	}
	return Result{Verdict: "ADMIT"}
}
